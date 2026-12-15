//! Thin Sealed v1 wrapper over `nexusq-core`.
//!
//! All cryptographic composition, parsing, limits, and error policy live in
//! `nexusq_core::crypto::sealed` (suite `0x0001`, frozen in issue #290).
//! This module only owns the recipient key pair in Rust and forwards calls;
//! the X-Wing shared secret and derived AEAD key never leave core.

use nexusq_core::crypto::{kem::hybrid, sealed};
use zeroize::Zeroizing;

pub use sealed::{
    KEM_CIPHERTEXT_LEN, MAGIC, MAX_ARTIFACT_LEN, MAX_CONTEXT_LEN, MAX_PLAINTEXT_LEN,
    MIN_CONTEXT_LEN, NONCE_LEN, RECIPIENT_PUBLIC_KEY_LEN, SUITE_ID, SUITE_NAME, TAG_LEN, VERSION,
    SealedError,
};

/// Sealed v1 recipient key pair. Private material stays in Rust/WASM and
/// is never exported through this API.
pub struct SealedRecipientKeyPair {
    inner: hybrid::KeyPair,
}

impl SealedRecipientKeyPair {
    /// Generate a fresh X-Wing recipient key pair with the platform CSPRNG.
    ///
    /// # Errors
    /// Returns [`SealedError::Randomness`] if randomness is unavailable.
    pub fn generate() -> Result<Self, SealedError> {
        let inner = hybrid::try_generate().map_err(|_| SealedError::Randomness)?;
        Ok(Self { inner })
    }

    /// Encoded recipient public key: ML-KEM-768 (1184 bytes) || X25519
    /// (32 bytes), exactly 1216 bytes.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.inner.public_key_bytes()
    }

    /// Open a Sealed v1 artifact. `context` must match the artifact
    /// context byte-for-byte. This does not authenticate the sender.
    ///
    /// # Errors
    /// Returns the stable core [`SealedError`] unchanged; opening
    /// failures after structural/suite validation remain generic.
    pub fn open(&self, context: &str, artifact: &[u8]) -> Result<Zeroizing<Vec<u8>>, SealedError> {
        sealed::open(&self.inner, context, artifact)
    }
}

/// Seal `plaintext` to a 1216-byte X-Wing recipient public key.
///
/// `context` is mandatory public UTF-8 of 1..=1024 bytes; plaintext is at
/// most 16 MiB. This provides no sender authentication: anyone who knows
/// the recipient public key can create a valid artifact.
///
/// # Errors
/// Returns the stable core [`SealedError`] unchanged.
pub fn seal(
    recipient_public_key: &[u8],
    context: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>, SealedError> {
    sealed::seal(recipient_public_key, context, plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: &str = "nexusq-wasm-sealed-test";

    #[test]
    fn seal_open_round_trip_and_layout() {
        let recipient = SealedRecipientKeyPair::generate().unwrap();
        let public_key = recipient.public_key();
        assert_eq!(public_key.len(), RECIPIENT_PUBLIC_KEY_LEN);
        assert_eq!(RECIPIENT_PUBLIC_KEY_LEN, 1216);
        assert_eq!(KEM_CIPHERTEXT_LEN, 1120);
        assert_eq!(SUITE_ID, 0x0001);

        let artifact = seal(&public_key, CONTEXT, b"hello from wasm").unwrap();
        assert_eq!(&artifact[0..4], MAGIC);
        assert_eq!(artifact[4], VERSION);
        assert_eq!(&artifact[5..7], &SUITE_ID.to_be_bytes());
        assert_eq!(
            recipient.open(CONTEXT, &artifact).unwrap().as_slice(),
            b"hello from wasm"
        );
    }

    #[test]
    fn errors_are_stable_and_opening_failures_generic() {
        let recipient = SealedRecipientKeyPair::generate().unwrap();
        let public_key = recipient.public_key();
        assert_eq!(
            seal(&public_key, "", b"x").unwrap_err().code(),
            "invalid_context"
        );
        assert_eq!(
            seal(&public_key[..1215], CONTEXT, b"x")
                .unwrap_err()
                .code(),
            "invalid_recipient_public_key"
        );

        let artifact = seal(&public_key, CONTEXT, b"secret").unwrap();
        assert_eq!(
            recipient
                .open("different-context", &artifact)
                .unwrap_err()
                .code(),
            "open_failed"
        );

        let mut unknown_suite = artifact.clone();
        unknown_suite[5..7].copy_from_slice(&0x0002u16.to_be_bytes());
        assert_eq!(
            recipient.open(CONTEXT, &unknown_suite).unwrap_err().code(),
            "unsupported_suite"
        );

        let mut tampered = artifact;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(
            recipient.open(CONTEXT, &tampered).unwrap_err().code(),
            "open_failed"
        );
    }
}
