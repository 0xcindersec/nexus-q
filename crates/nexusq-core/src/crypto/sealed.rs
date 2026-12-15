//! Sealed v1: anonymous public-key encryption for a recipient.
//!
//! Suite `0x0001` is exactly X-Wing (ML-KEM-768 || X25519) +
//! HKDF-SHA256 + AES-256-GCM, as frozen in issue #290. The artifact
//! magic is `NQSL`, format version `1`.
//!
//! # Guarantees and limitations
//!
//! - Confidentiality and integrity for the recipient, assuming the
//!   recipient public key was obtained authentically out of band.
//! - Fresh KEM encapsulation and a fresh random 96-bit AEAD nonce for
//!   every message. The shared secret and derived AEAD key never leave
//!   this module.
//! - The mandatory context is public, authenticated as AAD and bound
//!   into HKDF `info`; it must not contain secrets.
//! - **No sender authentication.** Anyone who knows the recipient
//!   public key can create a valid artifact. This format does not
//!   identify or authenticate the sender and provides no replay
//!   protection, forward secrecy for a compromised recipient key, or
//!   metadata hiding (context and lengths are visible).
//!
//! Unknown suites fail closed. There is no fallback, negotiation,
//! downgrade, or legacy interpretation in this module.

use zeroize::Zeroizing;

use super::aead::{self, Algorithm};
use super::hash::sha256;
use super::kdf::hkdf_sha256;
use super::kem::{KemError, hybrid};
use super::random::OsRandomSource;

/// Sealed artifact magic.
pub const MAGIC: &[u8; 4] = b"NQSL";
/// Sealed format version.
pub const VERSION: u8 = 1;
/// Registered suite: X-Wing + HKDF-SHA256 + AES-256-GCM v1.
pub const SUITE_ID: u16 = 0x0001;
/// Canonical registered suite name from issue #290.
pub const SUITE_NAME: &str = "NEXUSQ_SUITE_SEALED_XWING_HKDF_SHA256_AES256GCM_V1";
/// Recipient X-Wing public-key length (ML-KEM-768 || X25519).
pub const RECIPIENT_PUBLIC_KEY_LEN: usize = hybrid::PUBLIC_KEY_LEN;
/// X-Wing KEM ciphertext length (ML-KEM-768 || X25519 ephemeral).
pub const KEM_CIPHERTEXT_LEN: usize = hybrid::CIPHERTEXT_LEN;
/// AES-256-GCM nonce length.
pub const NONCE_LEN: usize = aead::NONCE_LEN;
/// AES-256-GCM tag length.
pub const TAG_LEN: usize = aead::TAG_LEN;
/// Minimum context length in UTF-8 bytes.
pub const MIN_CONTEXT_LEN: usize = 1;
/// Maximum context length in UTF-8 bytes.
pub const MAX_CONTEXT_LEN: usize = 1024;
/// Maximum plaintext length: 16 MiB.
pub const MAX_PLAINTEXT_LEN: usize = 16 * 1024 * 1024;
/// Fixed header bytes before the variable-length context.
pub const HEADER_PREFIX_LEN: usize = 1141;
/// Maximum complete artifact length.
pub const MAX_ARTIFACT_LEN: usize = 1157 + MAX_CONTEXT_LEN + MAX_PLAINTEXT_LEN;

const SALT_LABEL: &[u8] = b"nexusq-sealed-v1-salt";
const INFO_LABEL: &[u8] = b"nexusq-sealed-v1";

/// Errors returned by Sealed v1.
///
/// [`SealedError::code`] values are stable machine-readable codes.
/// Opening failures after structural and suite validation are generic:
/// wrong context, wrong recipient key, tampered header/ciphertext/tag,
/// and decapsulation failure are intentionally indistinguishable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SealedError {
    /// Context was empty, longer than 1024 UTF-8 bytes, or contained
    /// NUL or U+FEFF.
    #[error("invalid sealed context")]
    InvalidContext,
    /// Plaintext exceeded 16 MiB.
    #[error("sealed plaintext too large")]
    PlaintextTooLarge,
    /// Recipient public key had the wrong length or encoding.
    #[error("invalid sealed recipient public key")]
    InvalidRecipientPublicKey,
    /// Suite was unknown, reserved, or not allowed. No fallback occurs.
    #[error("unsupported sealed suite")]
    UnsupportedSuite,
    /// Artifact framing was structurally invalid.
    #[error("invalid sealed artifact")]
    InvalidArtifact,
    /// Generic opening failure after structural validation.
    #[error("sealed opening failed")]
    OpenFailed,
    /// Operating-system randomness was unavailable.
    #[error("sealed randomness failed")]
    Randomness,
    /// Encryption failed.
    #[error("sealed encryption failed")]
    EncryptionFailed,
}

impl SealedError {
    /// Stable machine-readable error code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidContext => "invalid_context",
            Self::PlaintextTooLarge => "plaintext_too_large",
            Self::InvalidRecipientPublicKey => "invalid_recipient_public_key",
            Self::UnsupportedSuite => "unsupported_suite",
            Self::InvalidArtifact => "invalid_artifact",
            Self::OpenFailed => "open_failed",
            Self::Randomness => "randomness_failed",
            Self::EncryptionFailed => "encryption_failed",
        }
    }
}

fn validate_context(context: &str) -> Result<(), SealedError> {
    if !(MIN_CONTEXT_LEN..=MAX_CONTEXT_LEN).contains(&context.len())
        || context.contains('\0')
        || context.contains('\u{feff}')
    {
        return Err(SealedError::InvalidContext);
    }
    Ok(())
}

fn derive_key(
    shared_secret: &[u8; 32],
    kem_ciphertext: &[u8],
    recipient_public_key: &[u8],
    context: &[u8],
) -> Result<Zeroizing<[u8; 32]>, SealedError> {
    let mut salt_preimage =
        Vec::with_capacity(SALT_LABEL.len() + kem_ciphertext.len() + recipient_public_key.len());
    salt_preimage.extend_from_slice(SALT_LABEL);
    salt_preimage.extend_from_slice(kem_ciphertext);
    salt_preimage.extend_from_slice(recipient_public_key);
    let salt = sha256(&salt_preimage);

    let context_len = u16::try_from(context.len()).map_err(|_| SealedError::InvalidContext)?;
    let mut info = Vec::with_capacity(INFO_LABEL.len() + 4 + context.len());
    info.extend_from_slice(INFO_LABEL);
    info.extend_from_slice(&SUITE_ID.to_be_bytes());
    info.extend_from_slice(&context_len.to_be_bytes());
    info.extend_from_slice(context);

    hkdf_sha256(shared_secret, Some(&salt), &info).map_err(|_| SealedError::EncryptionFailed)
}

fn build_header(kem_ciphertext: &[u8], nonce: &[u8; NONCE_LEN], context: &[u8]) -> Vec<u8> {
    let context_len = u16::try_from(context.len()).expect("validated context length");
    let mut header = Vec::with_capacity(HEADER_PREFIX_LEN + context.len());
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.extend_from_slice(&SUITE_ID.to_be_bytes());
    header.extend_from_slice(kem_ciphertext);
    header.extend_from_slice(nonce);
    header.extend_from_slice(&context_len.to_be_bytes());
    header.extend_from_slice(context);
    debug_assert_eq!(header.len(), HEADER_PREFIX_LEN + context.len());
    header
}

fn seal_with_shared_secret(
    recipient_public_key: &[u8],
    kem_ciphertext: &[u8],
    shared_secret: &[u8; 32],
    nonce: &[u8; NONCE_LEN],
    context: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealedError> {
    validate_context(context)?;
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(SealedError::PlaintextTooLarge);
    }
    if recipient_public_key.len() != RECIPIENT_PUBLIC_KEY_LEN {
        return Err(SealedError::InvalidRecipientPublicKey);
    }
    if kem_ciphertext.len() != KEM_CIPHERTEXT_LEN {
        return Err(SealedError::EncryptionFailed);
    }

    let key = derive_key(
        shared_secret,
        kem_ciphertext,
        recipient_public_key,
        context.as_bytes(),
    )?;
    let header = build_header(kem_ciphertext, nonce, context.as_bytes());
    let ciphertext = aead::encrypt(
        Algorithm::Aes256Gcm,
        key.as_ref(),
        nonce,
        &header,
        plaintext,
    )
    .map_err(|_| SealedError::EncryptionFailed)?;

    let mut artifact = Vec::with_capacity(header.len() + ciphertext.len());
    artifact.extend_from_slice(&header);
    artifact.extend_from_slice(&ciphertext);
    Ok(artifact)
}

/// Seals `plaintext` to an X-Wing recipient public key.
///
/// `recipient_public_key` is exactly 1216 bytes:
/// ML-KEM-768 encapsulation key (1184) || X25519 public key (32).
/// `context` is mandatory public UTF-8 of 1..=1024 bytes and must be
/// supplied byte-for-byte when opening. Plaintext is at most 16 MiB.
///
/// This provides no sender authentication.
///
/// # Errors
/// Returns a stable [`SealedError`] for invalid context/plaintext/key,
/// randomness failure, or encryption failure.
pub fn seal(
    recipient_public_key: &[u8],
    context: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealedError> {
    validate_context(context)?;
    if plaintext.len() > MAX_PLAINTEXT_LEN {
        return Err(SealedError::PlaintextTooLarge);
    }
    if recipient_public_key.len() != RECIPIENT_PUBLIC_KEY_LEN {
        return Err(SealedError::InvalidRecipientPublicKey);
    }

    let (kem_ciphertext, shared_secret) =
        hybrid::encapsulate(recipient_public_key).map_err(|error| match error {
            KemError::Randomness => SealedError::Randomness,
            _ => SealedError::InvalidRecipientPublicKey,
        })?;
    let nonce = aead::random_nonce(&OsRandomSource::new()).map_err(|_| SealedError::Randomness)?;

    seal_with_shared_secret(
        recipient_public_key,
        &kem_ciphertext,
        &shared_secret,
        &nonce,
        context,
        plaintext,
    )
}

struct Parsed<'a> {
    kem_ciphertext: &'a [u8],
    nonce: &'a [u8],
    context: &'a [u8],
    header: &'a [u8],
    ciphertext: &'a [u8],
}

fn parse(artifact: &[u8]) -> Result<Parsed<'_>, SealedError> {
    if artifact.len() < HEADER_PREFIX_LEN + MIN_CONTEXT_LEN + TAG_LEN
        || artifact.len() > MAX_ARTIFACT_LEN
    {
        return Err(SealedError::InvalidArtifact);
    }
    if &artifact[0..4] != MAGIC || artifact[4] != VERSION {
        return Err(SealedError::InvalidArtifact);
    }
    let suite_id = u16::from_be_bytes([artifact[5], artifact[6]]);
    if suite_id != SUITE_ID {
        return Err(SealedError::UnsupportedSuite);
    }

    let context_len = usize::from(u16::from_be_bytes([artifact[1139], artifact[1140]]));
    if !(MIN_CONTEXT_LEN..=MAX_CONTEXT_LEN).contains(&context_len) {
        return Err(SealedError::InvalidArtifact);
    }
    let header_len = HEADER_PREFIX_LEN + context_len;
    if artifact.len() < header_len + TAG_LEN {
        return Err(SealedError::InvalidArtifact);
    }
    let context = &artifact[HEADER_PREFIX_LEN..header_len];
    let context_str =
        core::str::from_utf8(context).map_err(|_| SealedError::InvalidArtifact)?;
    if context_str.contains('\0') || context_str.contains('\u{feff}') {
        return Err(SealedError::InvalidArtifact);
    }
    let ciphertext = &artifact[header_len..];
    if ciphertext.len() - TAG_LEN > MAX_PLAINTEXT_LEN {
        return Err(SealedError::InvalidArtifact);
    }

    Ok(Parsed {
        kem_ciphertext: &artifact[7..1127],
        nonce: &artifact[1127..1139],
        context,
        header: &artifact[..header_len],
        ciphertext,
    })
}

/// Opens a Sealed v1 artifact with the recipient X-Wing key pair.
///
/// `expected_context` must match the artifact context byte-for-byte.
/// Structural and unknown-suite errors are distinct; all subsequent
/// opening failures return generic [`SealedError::OpenFailed`].
///
/// This does not authenticate the sender.
///
/// # Errors
/// Returns [`SealedError::InvalidContext`],
/// [`SealedError::InvalidArtifact`], [`SealedError::UnsupportedSuite`],
/// or generic [`SealedError::OpenFailed`].
pub fn open(
    recipient: &hybrid::KeyPair,
    expected_context: &str,
    artifact: &[u8],
) -> Result<Zeroizing<Vec<u8>>, SealedError> {
    validate_context(expected_context)?;
    let parsed = parse(artifact)?;
    if parsed.context != expected_context.as_bytes() {
        return Err(SealedError::OpenFailed);
    }

    let shared_secret = hybrid::decapsulate(recipient, parsed.kem_ciphertext)
        .map_err(|_| SealedError::OpenFailed)?;
    let recipient_public_key = recipient.public_key_bytes();
    let key = derive_key(
        &shared_secret,
        parsed.kem_ciphertext,
        &recipient_public_key,
        parsed.context,
    )
    .map_err(|_| SealedError::OpenFailed)?;
    let plaintext = aead::decrypt(
        Algorithm::Aes256Gcm,
        key.as_ref(),
        parsed.nonce,
        parsed.header,
        parsed.ciphertext,
    )
    .map_err(|_| SealedError::OpenFailed)?;
    Ok(Zeroizing::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: &str = "nexusq-test-context";

    fn sealed() -> (hybrid::KeyPair, Vec<u8>) {
        let recipient = hybrid::generate();
        let artifact = seal(&recipient.public_key_bytes(), CONTEXT, b"hello sealed").unwrap();
        (recipient, artifact)
    }

    #[test]
    fn constants_match_frozen_suite() {
        assert_eq!(MAGIC, b"NQSL");
        assert_eq!(VERSION, 1);
        assert_eq!(SUITE_ID, 0x0001);
        assert_eq!(RECIPIENT_PUBLIC_KEY_LEN, 1216);
        assert_eq!(KEM_CIPHERTEXT_LEN, 1120);
        assert_eq!(HEADER_PREFIX_LEN, 1141);
        assert_eq!(MAX_ARTIFACT_LEN, 16_779_397);
    }

    #[test]
    fn roundtrip_and_layout() {
        let (recipient, artifact) = sealed();
        assert_eq!(&artifact[0..4], b"NQSL");
        assert_eq!(artifact[4], 1);
        assert_eq!(&artifact[5..7], &[0, 1]);
        assert_eq!(
            usize::from(u16::from_be_bytes([artifact[1139], artifact[1140]])),
            CONTEXT.len()
        );
        assert_eq!(&artifact[1141..1141 + CONTEXT.len()], CONTEXT.as_bytes());
        assert_eq!(artifact.len(), 1157 + CONTEXT.len() + 12);
        assert_eq!(
            open(&recipient, CONTEXT, &artifact).unwrap().as_slice(),
            b"hello sealed"
        );
    }

    #[test]
    fn empty_plaintext_roundtrip() {
        let recipient = hybrid::generate();
        let artifact = seal(&recipient.public_key_bytes(), "x", b"").unwrap();
        assert_eq!(artifact.len(), 1158);
        assert!(open(&recipient, "x", &artifact).unwrap().is_empty());
    }

    #[test]
    fn deterministic_composition_vector() {
        // Fixed-input composition vector for suite 0x0001. The KEM inputs
        // are synthetic fixed bytes; this freezes HKDF labels, header/AAD,
        // AES-GCM output and offsets independently of encapsulation.
        let recipient_public_key = [0x11u8; RECIPIENT_PUBLIC_KEY_LEN];
        let kem_ciphertext = [0x22u8; KEM_CIPHERTEXT_LEN];
        let mut shared_secret = [0u8; 32];
        for (index, byte) in shared_secret.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap();
        }
        let mut nonce = [0u8; NONCE_LEN];
        for (index, byte) in nonce.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap();
        }
        let artifact = seal_with_shared_secret(
            &recipient_public_key,
            &kem_ciphertext,
            &shared_secret,
            &nonce,
            "nexusq-vector",
            b"sealed v1 vector",
        )
        .unwrap();
        assert_eq!(artifact.len(), 1186);
        assert_eq!(
            hex::encode(sha256(&artifact)),
            "a61ed9e6284ca0224507faad2ad9318c17c88bed805b7402f982090c958b3099"
        );
        assert_eq!(
            hex::encode(&artifact[1154..]),
            "5c7c7b74c7a997ae7354741357f87a166fe4f4c377f3ce6f7940b2e104a4de3a"
        );
    }

    #[test]
    fn fresh_encapsulation_and_nonce() {
        let recipient = hybrid::generate();
        let public_key = recipient.public_key_bytes();
        let first = seal(&public_key, CONTEXT, b"same").unwrap();
        let second = seal(&public_key, CONTEXT, b"same").unwrap();
        assert_ne!(first[7..1127], second[7..1127]);
        assert_ne!(first[1127..1139], second[1127..1139]);
        assert_ne!(first, second);
    }

    #[test]
    fn context_limits_are_byte_limits() {
        let recipient = hybrid::generate();
        let public_key = recipient.public_key_bytes();
        assert_eq!(
            seal(&public_key, "", b"x").unwrap_err().code(),
            "invalid_context"
        );
        assert!(seal(&public_key, &"a".repeat(1024), b"x").is_ok());
        assert_eq!(
            seal(&public_key, &"a".repeat(1025), b"x").unwrap_err(),
            SealedError::InvalidContext
        );
        // 512 two-byte characters = exactly 1024 bytes.
        assert!(seal(&public_key, &"é".repeat(512), b"x").is_ok());
        assert_eq!(
            seal(&public_key, &"é".repeat(513), b"x").unwrap_err(),
            SealedError::InvalidContext
        );
    }

    #[test]
    fn plaintext_limit_rejected_before_encapsulation() {
        let recipient = hybrid::generate();
        let too_large = vec![0u8; MAX_PLAINTEXT_LEN + 1];
        assert_eq!(
            seal(&recipient.public_key_bytes(), CONTEXT, &too_large).unwrap_err(),
            SealedError::PlaintextTooLarge
        );
    }

    #[test]
    fn invalid_recipient_key_rejected() {
        assert_eq!(
            seal(&[0u8; 1215], CONTEXT, b"x").unwrap_err(),
            SealedError::InvalidRecipientPublicKey
        );
    }

    #[test]
    fn parser_rejects_magic_version_suite_and_truncation() {
        let (recipient, artifact) = sealed();

        let mut wrong_magic = artifact.clone();
        wrong_magic[0..4].copy_from_slice(b"NQS1");
        assert_eq!(
            open(&recipient, CONTEXT, &wrong_magic).unwrap_err(),
            SealedError::InvalidArtifact
        );

        let mut wrong_version = artifact.clone();
        wrong_version[4] = 2;
        assert_eq!(
            open(&recipient, CONTEXT, &wrong_version).unwrap_err(),
            SealedError::InvalidArtifact
        );

        for suite in [0x0000u16, 0x0002, 0x8000, 0xf000, 0xffff] {
            let mut unknown = artifact.clone();
            unknown[5..7].copy_from_slice(&suite.to_be_bytes());
            assert_eq!(
                open(&recipient, CONTEXT, &unknown).unwrap_err(),
                SealedError::UnsupportedSuite
            );
        }

        assert_eq!(
            open(&recipient, CONTEXT, &artifact[..artifact.len() - 1]).unwrap_err(),
            SealedError::OpenFailed
        );
        assert_eq!(
            open(&recipient, CONTEXT, &artifact[..100]).unwrap_err(),
            SealedError::InvalidArtifact
        );
        let mut oversized = artifact.clone();
        oversized.resize(MAX_ARTIFACT_LEN + 1, 0);
        assert_eq!(
            open(&recipient, CONTEXT, &oversized).unwrap_err(),
            SealedError::InvalidArtifact
        );
    }

    #[test]
    fn parser_rejects_context_framing() {
        let (recipient, artifact) = sealed();
        for context_len in [0u16, 1025] {
            let mut invalid = artifact.clone();
            invalid[1139..1141].copy_from_slice(&context_len.to_be_bytes());
            assert_eq!(
                open(&recipient, CONTEXT, &invalid).unwrap_err(),
                SealedError::InvalidArtifact
            );
        }

        let mut invalid_utf8 = artifact.clone();
        invalid_utf8[1141] = 0xff;
        assert_eq!(
            open(&recipient, CONTEXT, &invalid_utf8).unwrap_err(),
            SealedError::InvalidArtifact
        );
    }

    #[test]
    fn opening_failures_are_generic() {
        let (recipient, artifact) = sealed();
        let other = hybrid::generate();
        assert_eq!(
            open(&other, CONTEXT, &artifact).unwrap_err(),
            SealedError::OpenFailed
        );
        assert_eq!(
            open(&recipient, "different-context", &artifact).unwrap_err(),
            SealedError::OpenFailed
        );

        // Header (KEM ciphertext, nonce, context), ciphertext and tag
        // tampering all collapse to the same generic error.
        for offset in [
            7,
            1126,
            1127,
            1138,
            1141,
            artifact.len() - 17,
            artifact.len() - 1,
        ] {
            let mut tampered = artifact.clone();
            tampered[offset] ^= 1;
            assert_eq!(
                open(&recipient, CONTEXT, &tampered).unwrap_err(),
                SealedError::OpenFailed,
                "offset {offset}"
            );
        }
    }

    #[test]
    fn error_codes_are_stable() {
        assert_eq!(SealedError::UnsupportedSuite.code(), "unsupported_suite");
        assert_eq!(SealedError::OpenFailed.code(), "open_failed");
        assert_eq!(SealedError::InvalidArtifact.code(), "invalid_artifact");
    }
}
