//! Hybrid TLS 1.3 termination for `nexusq-proxy` (issue #238).
//!
//! This mirrors the proven pattern of `nexusq-server`'s TLS module
//! (issue #236, interop-verified) instead of extracting shared code:
//! keeping `nexusq-server` untouched guarantees no regression there,
//! and the duplicated surface is small (group pinning, PEM loading,
//! key-permission check). If a third consumer appears, extract then.
//!
//! * TLS 1.3 only, ALPN `http/1.1` (HTTP/2 is out of scope for v1).
//! * Key-exchange groups pinned in code, hybrid first:
//!   `X25519MLKEM768`, `X25519`, `SECP256R1`, `SECP384R1`.
//! * `--hybrid-only` offers *only* `X25519MLKEM768`: fail-closed, no
//!   silent classical fallback.
//! * Operator-supplied PEM certificate/key (no ACME in v1). On Unix the
//!   key file must be `0400`/`0600`; key material is never logged.
//! * Certificate validation at parity with `nexusq-server`:
//!   classical leaf keys — Ed25519, ECDSA on P-256/P-384 only (named
//!   curve checked, so P-521/secp256k1/... are rejected), RSA >= 2048
//!   bits — optionally paired with an RFC 9763 related ML-DSA
//!   certificate (issue #243, [`load_dual_tls_config`]). A lone ML-DSA
//!   or RFC 10073 composite certificate is rejected for TLS. The
//!   check below is a
//!   deliberate duplicate of server's `check_leaf_key_algorithm` so
//!   server stays untouched; keep the two in sync.
//! * The negotiated group is read back from rustls after the handshake
//!   and classified `hybrid-pqc` vs `classical` for the connection log.
//!   Classical connections are never described as PQC-protected.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::NamedGroup;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::version::TLS13;
use x509_cert::der::{Decode, asn1::ObjectIdentifier};

/// Groups offered in normal mode, hybrid first.
pub fn kx_groups(hybrid_only: bool) -> Vec<&'static dyn SupportedKxGroup> {
    if hybrid_only {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ]
    }
}

/// Connection classification for logs. Only the hybrid group counts as
/// post-quantum; everything else is honestly `classical`.
pub fn classify(group: NamedGroup) -> &'static str {
    if group == NamedGroup::X25519MLKEM768 {
        "hybrid-pqc"
    } else {
        "classical"
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("cannot read TLS file {path}: {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("certificate file {path} contains no PEM certificate")]
    EmptyCertificateChain { path: PathBuf },
    #[error("cannot parse private key in {0}")]
    InvalidPrivateKey(PathBuf),
    #[error("cannot parse certificate in {0}: {1}")]
    InvalidCertificate(PathBuf, String),
    #[error(
        "private key file {path} has mode {mode:04o}; \
         it must be exactly 0600 or 0400"
    )]
    InsecureKeyPermissions { path: PathBuf, mode: u32 },
    #[error(
        "server certificate uses key algorithm {oid}, which is not accepted in v1; \
         use Ed25519, ECDSA P-256/P-384 or RSA-2048+"
    )]
    UnsupportedKeyAlgorithm { oid: String },
    #[error(
        "server certificate uses ECDSA curve {oid}, which is not accepted in v1; \
         use P-256 (1.2.840.10045.3.1.7) or P-384 (1.3.132.0.34)"
    )]
    UnsupportedEcCurve { oid: String },
    #[error(
        "server certificate uses ML-DSA ({oid}); ML-DSA certificates are not \
         supported in v1 because no standard client can verify them yet. \
         Use a classical Ed25519/ECDSA/RSA certificate instead"
    )]
    MlDsaCertificate { oid: String },
    #[error("RSA server key is only {bits} bits; at least {MIN_RSA_BITS} bits are required")]
    RsaKeyTooSmall { bits: usize },
    #[error("private key does not match the certificate")]
    KeyMismatch,
    #[error(
        "post-quantum certificate uses key algorithm {oid}; expected ML-DSA-44/65/87. \
         RFC 10073 composite certificates cannot be used for TLS yet"
    )]
    UnsupportedPqKeyAlgorithm { oid: String },
    #[error("dual certificates are not a valid RFC 9763 related pair: {0}")]
    InvalidDualPair(String),
    #[error("TLS configuration error: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Load the rustls server configuration from operator PEM files.
/// Fails fast on unreadable files, empty chains, unparsable or
/// mismatched keys, and (Unix) a key readable by other users.
pub fn load_tls_config(
    cert_path: &Path,
    key_path: &Path,
    hybrid_only: bool,
) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    check_key_permissions(key_path)?;
    let cert_bytes = fs::read(cert_path).map_err(|source| TlsError::ReadFile {
        path: cert_path.to_path_buf(),
        source,
    })?;
    let key_bytes = fs::read(key_path).map_err(|source| TlsError::ReadFile {
        path: key_path.to_path_buf(),
        source,
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<_, _>>()
        .map_err(|err| TlsError::InvalidCertificate(cert_path.to_path_buf(), err.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::EmptyCertificateChain {
            path: cert_path.to_path_buf(),
        });
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|_| TlsError::InvalidPrivateKey(key_path.to_path_buf()))?;
    check_leaf_key_algorithm(cert_path, &certs[0])?;
    let provider = CryptoProvider {
        kx_groups: kx_groups(hybrid_only),
        ..default_provider()
    };
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| match err {
            rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
                TlsError::KeyMismatch
            }
            other => TlsError::Rustls(other),
        })?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// Certificate selection policy for dual-certificate deployments
/// (issue #243). The classical certificate keeps existing clients
/// working; the post-quantum certificate is served only to clients
/// that explicitly offer its ML-DSA signature scheme. There is no
/// silent downgrade: `DualPqOnly` aborts the handshake for clients
/// that do not offer the PQ scheme instead of serving classical.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CertificateMode {
    /// Classical certificate only (previous behaviour).
    #[default]
    Classical,
    /// Prefer the PQ certificate when the client offers its scheme;
    /// otherwise serve the classical certificate.
    DualPreferPq,
    /// Serve only the PQ certificate; abort otherwise.
    DualPqOnly,
}

impl CertificateMode {
    /// Parse the operator-facing mode name.
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "classical" => Some(Self::Classical),
            "dual-prefer-pq" => Some(Self::DualPreferPq),
            "dual-pq-only" => Some(Self::DualPqOnly),
            _ => None,
        }
    }

    /// Operator-facing mode name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::DualPreferPq => "dual-prefer-pq",
            Self::DualPqOnly => "dual-pq-only",
        }
    }
}

/// Which certificate of a dual pair to serve. Pure selection logic,
/// separated from `ClientHello` so it is unit-testable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertificateChoice {
    Classical,
    PostQuantum,
}

/// Select a certificate from the client's offered signature schemes.
/// Returns `None` to abort the handshake (PQ-only mode and the client
/// did not offer the PQ scheme): never a silent classical fallback.
pub fn select_certificate(
    mode: CertificateMode,
    offered: &[rustls::SignatureScheme],
    pq_scheme: rustls::SignatureScheme,
) -> Option<CertificateChoice> {
    match mode {
        CertificateMode::Classical => Some(CertificateChoice::Classical),
        CertificateMode::DualPreferPq => {
            if offered.contains(&pq_scheme) {
                Some(CertificateChoice::PostQuantum)
            } else {
                Some(CertificateChoice::Classical)
            }
        }
        CertificateMode::DualPqOnly => {
            if offered.contains(&pq_scheme) {
                Some(CertificateChoice::PostQuantum)
            } else {
                None
            }
        }
    }
}

const OID_COMPOSITE_MLDSA65_ED25519: &str = "1.3.6.1.5.5.7.6.48";

fn pq_signature_scheme(oid: &str) -> Option<rustls::SignatureScheme> {
    match oid {
        OID_ML_DSA_44 => Some(rustls::SignatureScheme::ML_DSA_44),
        OID_ML_DSA_65 => Some(rustls::SignatureScheme::ML_DSA_65),
        OID_ML_DSA_87 => Some(rustls::SignatureScheme::ML_DSA_87),
        // RFC 10073 composite: no TLS signature scheme exists.
        OID_COMPOSITE_MLDSA65_ED25519 => None,
        _ => None,
    }
}

#[derive(Debug)]
struct DualCertResolver {
    classical: Arc<rustls::sign::CertifiedKey>,
    post_quantum: Arc<rustls::sign::CertifiedKey>,
    mode: CertificateMode,
    pq_scheme: rustls::SignatureScheme,
}

impl rustls::server::ResolvesServerCert for DualCertResolver {
    fn resolve(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        match select_certificate(self.mode, client_hello.signature_schemes(), self.pq_scheme)? {
            CertificateChoice::Classical => Some(self.classical.clone()),
            CertificateChoice::PostQuantum => Some(self.post_quantum.clone()),
        }
    }
}

fn load_chain_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), TlsError> {
    check_key_permissions(key_path)?;
    let cert_bytes = fs::read(cert_path).map_err(|source| TlsError::ReadFile {
        path: cert_path.to_path_buf(),
        source,
    })?;
    let key_bytes = fs::read(key_path).map_err(|source| TlsError::ReadFile {
        path: key_path.to_path_buf(),
        source,
    })?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<_, _>>()
        .map_err(|err| TlsError::InvalidCertificate(cert_path.to_path_buf(), err.to_string()))?;
    if certs.is_empty() {
        return Err(TlsError::EmptyCertificateChain {
            path: cert_path.to_path_buf(),
        });
    }
    let key = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|_| TlsError::InvalidPrivateKey(key_path.to_path_buf()))?;
    Ok((certs, key))
}

fn leaf_spki_oid(cert_path: &Path, leaf: &CertificateDer<'_>) -> Result<String, TlsError> {
    let cert = x509_cert::Certificate::from_der(leaf.as_ref())
        .map_err(|err| TlsError::InvalidCertificate(cert_path.to_path_buf(), err.to_string()))?;
    Ok(cert
        .tbs_certificate()
        .subject_public_key_info()
        .algorithm
        .oid
        .to_string())
}

/// Dual-certificate variant of [`load_tls_config`] (issue #243):
/// classical + RFC 9763 related ML-DSA pair, verified fail-closed,
/// selected per [`CertificateMode`] with no silent downgrade.
pub fn load_dual_tls_config(
    classical_cert_path: &Path,
    classical_key_path: &Path,
    pq_cert_path: &Path,
    pq_key_path: &Path,
    hybrid_only: bool,
    mode: CertificateMode,
) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    if mode == CertificateMode::Classical {
        return load_tls_config(classical_cert_path, classical_key_path, hybrid_only);
    }
    let (classical_certs, classical_key) =
        load_chain_and_key(classical_cert_path, classical_key_path)?;
    check_leaf_key_algorithm(classical_cert_path, &classical_certs[0])?;
    let (pq_certs, pq_key) = load_chain_and_key(pq_cert_path, pq_key_path)?;
    let pq_oid = leaf_spki_oid(pq_cert_path, &pq_certs[0])?;
    let pq_scheme =
        pq_signature_scheme(&pq_oid).ok_or(TlsError::UnsupportedPqKeyAlgorithm { oid: pq_oid })?;
    nexusq_x509::dual::verify_dual_pair(classical_certs[0].as_ref(), pq_certs[0].as_ref())
        .map_err(|e| TlsError::InvalidDualPair(e.to_string()))?;
    let provider = Arc::new(CryptoProvider {
        kx_groups: kx_groups(hybrid_only),
        ..default_provider()
    });
    let classical = rustls::sign::CertifiedKey::from_der(classical_certs, classical_key, &provider)
        .map_err(|err| match err {
            rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
                TlsError::KeyMismatch
            }
            other => TlsError::Rustls(other),
        })?;
    let post_quantum = rustls::sign::CertifiedKey::from_der(pq_certs, pq_key, &provider).map_err(
        |err| match err {
            rustls::Error::InconsistentKeys(rustls::InconsistentKeys::KeyMismatch) => {
                TlsError::KeyMismatch
            }
            other => TlsError::Rustls(other),
        },
    )?;
    let resolver = DualCertResolver {
        classical: Arc::new(classical),
        post_quantum: Arc::new(post_quantum),
        mode,
        pq_scheme,
    };
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])
        .map_err(TlsError::Rustls)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// OIDs accepted for the leaf certificate's subject public key
/// algorithm. Same allowlist as `nexusq-server` (see module docs).
const OID_ED25519: &str = "1.3.101.112";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
/// ML-DSA-44/65/87 SPKI OIDs; rejected in v1 on purpose.
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
/// Named curves accepted for ECDSA certificates: P-256 and P-384 only.
const OID_EC_P256: &str = "1.2.840.10045.3.1.7";
const OID_EC_P384: &str = "1.3.132.0.34";
/// Minimum RSA modulus size accepted (bits).
const MIN_RSA_BITS: usize = 2048;

/// Check the leaf certificate's subject public key algorithm, at
/// parity with `nexusq-server`: Ed25519, ECDSA P-256/P-384 (curve
/// checked explicitly), RSA >= 2048 bits; ML-DSA and everything else
/// rejected. Duplicate of server's check; keep in sync.
fn check_leaf_key_algorithm(cert_path: &Path, leaf: &CertificateDer<'_>) -> Result<(), TlsError> {
    let cert = x509_cert::Certificate::from_der(leaf.as_ref())
        .map_err(|err| TlsError::InvalidCertificate(cert_path.to_path_buf(), err.to_string()))?;
    let spki = cert.tbs_certificate().subject_public_key_info();
    let oid = spki.algorithm.oid.to_string();
    match oid.as_str() {
        OID_ED25519 => Ok(()),
        OID_EC_PUBLIC_KEY => check_ec_curve(spki),
        OID_RSA_ENCRYPTION => {
            let bits = rsa_modulus_bits(spki).ok_or_else(|| {
                TlsError::InvalidCertificate(
                    cert_path.to_path_buf(),
                    "cannot read RSA public key from certificate".to_string(),
                )
            })?;
            if bits < MIN_RSA_BITS {
                return Err(TlsError::RsaKeyTooSmall { bits });
            }
            Ok(())
        }
        OID_ML_DSA_44 | OID_ML_DSA_65 | OID_ML_DSA_87 => Err(TlsError::MlDsaCertificate { oid }),
        _ => Err(TlsError::UnsupportedKeyAlgorithm { oid }),
    }
}

/// Only P-256/P-384 named curves; any other curve, explicit
/// parameters, or missing parameters are rejected.
fn check_ec_curve(spki: &x509_cert::SubjectPublicKeyInfo) -> Result<(), TlsError> {
    let curve = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
        .map(|oid| oid.to_string());
    match curve.as_deref() {
        Some(OID_EC_P256) | Some(OID_EC_P384) => Ok(()),
        Some(oid) => Err(TlsError::UnsupportedEcCurve {
            oid: oid.to_string(),
        }),
        None => Err(TlsError::UnsupportedEcCurve {
            oid: "missing or explicit parameters (not a named curve)".to_string(),
        }),
    }
}

/// Bit length of an RSA modulus from the SPKI public key bytes
/// (DER `RSAPublicKey`). `None` if the bytes do not parse.
fn rsa_modulus_bits(spki: &x509_cert::SubjectPublicKeyInfo) -> Option<usize> {
    let bytes = spki.subject_public_key.as_bytes()?;
    let mut offset = 0;
    if bytes.get(offset)? != &0x30 {
        return None;
    }
    offset += 1;
    let (_, consumed) = read_der_length(&bytes[offset..])?;
    offset += consumed;
    if bytes.get(offset)? != &0x02 {
        return None;
    }
    offset += 1;
    let (len, consumed) = read_der_length(&bytes[offset..])?;
    offset += consumed;
    let mut modulus = bytes.get(offset..offset + len)?;
    while modulus.first() == Some(&0) {
        modulus = &modulus[1..];
    }
    if modulus.is_empty() {
        return None;
    }
    Some(modulus.len() * 8 - modulus[0].leading_zeros() as usize)
}

fn read_der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return None;
    }
    let mut length = 0usize;
    for byte in &bytes[1..1 + count] {
        length = (length << 8) | (*byte as usize);
    }
    Some((length, 1 + count))
}

/// Refuse to start unless the private key mode is exactly 0400 or
/// 0600 (Unix). Any other mode is rejected — group/other access,
/// execute bits and special bits (setuid/setgid/sticky) included —
/// so the enforced rule matches the documented one exactly.
/// No Windows ACL check, same rationale as `nexusq-server`: restrict
/// the file with ACLs there; see `docs/PROXY.md`.
#[cfg(unix)]
fn check_key_permissions(path: &Path) -> Result<(), TlsError> {
    use std::os::unix::fs::PermissionsExt;
    let metadata = fs::metadata(path).map_err(|source| TlsError::ReadFile {
        path: path.to_path_buf(),
        source,
    })?;
    // Permission + special bits only; file-type bits are not mode.
    let mode = metadata.permissions().mode() & 0o7777;
    if mode != 0o400 && mode != 0o600 {
        return Err(TlsError::InsecureKeyPermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(_path: &Path) -> Result<(), TlsError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_selection_never_downgrades_silently() {
        use rustls::SignatureScheme;
        assert_eq!(
            select_certificate(
                CertificateMode::DualPqOnly,
                &[SignatureScheme::ED25519],
                SignatureScheme::ML_DSA_65
            ),
            None
        );
        assert_eq!(
            select_certificate(
                CertificateMode::DualPreferPq,
                &[SignatureScheme::ML_DSA_65],
                SignatureScheme::ML_DSA_65
            ),
            Some(CertificateChoice::PostQuantum)
        );
    }

    #[test]
    fn groups_hybrid_first_and_hybrid_only_is_single() {
        let normal: Vec<NamedGroup> = kx_groups(false).iter().map(|g| g.name()).collect();
        assert_eq!(
            normal,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
        let only: Vec<NamedGroup> = kx_groups(true).iter().map(|g| g.name()).collect();
        assert_eq!(only, vec![NamedGroup::X25519MLKEM768]);
    }

    #[test]
    fn classification_is_honest() {
        assert_eq!(classify(NamedGroup::X25519MLKEM768), "hybrid-pqc");
        assert_eq!(classify(NamedGroup::X25519), "classical");
        assert_eq!(classify(NamedGroup::secp256r1), "classical");
    }

    fn write_cert(dir: &Path, algorithm: &'static rcgen::SignatureAlgorithm) {
        let key_pair = rcgen::KeyPair::generate_for(algorithm).unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key_pair).unwrap();
        std::fs::write(dir.join("cert.pem"), cert.pem()).unwrap();
        std::fs::write(dir.join("key.pem"), key_pair.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
    }

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "nexusq-proxy-tls-test-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Parity with nexusq-server: accepted algorithms load.
    #[test]
    fn accepted_certificates_load() {
        for (name, alg) in [
            ("ed25519", &rcgen::PKCS_ED25519),
            ("p256", &rcgen::PKCS_ECDSA_P256_SHA256),
            ("p384", &rcgen::PKCS_ECDSA_P384_SHA384),
            ("rsa", &rcgen::PKCS_RSA_SHA256),
        ] {
            let dir = test_dir(name);
            write_cert(&dir, alg);
            load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"), false)
                .unwrap_or_else(|e| panic!("{name} must load: {e}"));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// Parity with nexusq-server: P-521 is rejected by curve OID.
    #[test]
    fn ecdsa_p521_certificate_is_rejected() {
        let dir = test_dir("p521");
        write_cert(&dir, &rcgen::PKCS_ECDSA_P521_SHA512);
        let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"), false).unwrap_err();
        assert!(
            matches!(err, TlsError::UnsupportedEcCurve { ref oid } if oid == "1.3.132.0.35"),
            "got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Self-signed RSA-1024 fixture (rcgen generates 2048+ only):
    /// `openssl req -x509 -newkey rsa:1024 -nodes -subj /CN=localhost`.
    /// Parity with nexusq-server: below 2048 bits is rejected.
    const RSA1024_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICBDCCAW2gAwIBAgIUJRmgrgS2mNp5qhV/7WJo7xGHTGowDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxMjEyNTAyNFoXDTM2MTIw
OTEyNTAyNFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIGfMA0GCSqGSIb3DQEBAQUA
A4GNADCBiQKBgQDX7Qkqujjcnm99h7QN4dXQmCZt+dqsrwmIUhrfo7UP0Yto3X0C
+UCz92jZb1z4ggA7COVd4qxRdr+l4wIzlOxUxHb/Tujqpf0Kk6hSf5EgDDqBjqVQ
NUH81R32i7gaq/xG54LGNIC9dHfACoVQfgcfguzQeNXHu1/fGB2rtAmFuwIDAQAB
o1MwUTAdBgNVHQ4EFgQU75IszHUOIMDYquipGQA9EvZQLTYwHwYDVR0jBBgwFoAU
75IszHUOIMDYquipGQA9EvZQLTYwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B
AQsFAAOBgQAks3Z74ZhZ6brQmkLeS2sX/br5tB7GcYJ2RfBo0NfvHn7Eejfxw29a
HCpinZIze9WMIkU+5S/etQMGjQ4QEmSrBmtiWtZuMkrDvgSwc36euuWKUfeT2aaB
qJGJhuAP41LqKzL5XTvBCYbz2un35STvICc9vG81DcNu9bqcCmHX/Q==
-----END CERTIFICATE-----
";
    const RSA1024_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIICeAIBADANBgkqhkiG9w0BAQEFAASCAmIwggJeAgEAAoGBANftCSq6ONyeb32H
tA3h1dCYJm352qyvCYhSGt+jtQ/Ri2jdfQL5QLP3aNlvXPiCADsI5V3irFF2v6Xj
AjOU7FTEdv9O6Oql/QqTqFJ/kSAMOoGOpVA1QfzVHfaLuBqr/EbngsY0gL10d8AK
hVB+Bx+C7NB41ce7X98YHau0CYW7AgMBAAECgYBN1MQ0IZHzfCyF3A973YabvOxF
QgWfryxJdgb3y+OtAwQ0VXoFQ2EePbUOg0TI0ttQbEF5GQayCpLEMdKOU0ToEzo/
9Y/woXK4QNCvyxttYpEbO1/sxtuWbv0fwdXcqyIGFdjUiVNMPpulo45wNCY2eKXB
Y9DRv8g7JtdZjUGlqQJBAP2U0PXt+42iP2WxyCByNhft/1i190VC23c3GbSgDlQp
QFVMBDpiDALMw1brCkGYPVX6ZNrSpnfxInuqm5AVCY8CQQDZ/EY2Y9J7RSJKo1xZ
eOt4taZ/jFyPMo8gooGa1YagbIyzaIF5YR38xYCYYSfal9caDkgZObhYSzbRai7x
c/MVAkEA1uZrQD/y01EQ0SodJAImfZkgsRlk+Ll0LE/x5PVPr1tWPfMyEhhNfYHy
eZKvGm/eayLMnfWvRi6AvrUTKMPrWQJBANQr3XdhL+S2BMubN+8KaD9kp3usdgcX
UgKUyguX2+LX5RdXF/a51YNMBX/LyQvWERMWZYzQBqNCCkhIzwpLLoUCQQCJDZcn
cGdUUsxHjC3yb+eWrkIUIoqEAsnlEgP/eo6iU3TbZnJbHHXMJkK5Mf5V+h8zm+jP
4461cMO4HhOIt93U
-----END PRIVATE KEY-----
";

    #[test]
    fn rsa_1024_certificate_is_rejected() {
        let dir = test_dir("rsa1024");
        std::fs::write(dir.join("cert.pem"), RSA1024_CERT_PEM).unwrap();
        std::fs::write(dir.join("key.pem"), RSA1024_KEY_PEM).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join("key.pem"), std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let err = load_tls_config(&dir.join("cert.pem"), &dir.join("key.pem"), false).unwrap_err();
        assert!(
            matches!(err, TlsError::RsaKeyTooSmall { bits: 1024 }),
            "got {err:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[cfg(unix)]
    #[test]
    fn key_permissions_must_be_exactly_0400_or_0600() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nexusq-proxy-keyperm-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.pem");
        std::fs::write(&path, b"not a real key").unwrap();
        for mode in [0o400, 0o600] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(check_key_permissions(&path).is_ok(), "mode {mode:04o}");
        }
        for mode in [
            0o000, 0o200, 0o700, 0o500, 0o640, 0o644, 0o666, 0o777, 0o4600, 0o2600, 0o1600, 0o4400,
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    check_key_permissions(&path),
                    Err(TlsError::InsecureKeyPermissions { .. })
                ),
                "mode {mode:04o} must be rejected"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
