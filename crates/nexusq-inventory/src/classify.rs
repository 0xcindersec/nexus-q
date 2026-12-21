//! Algorithm classification by OID.
//!
//! The tables here are the single source of truth for what the
//! inventory considers classical, hybrid or post-quantum. An OID that
//! is not in the tables classifies as [`Classification::Unknown`] and
//! is reported with its OID for manual review — the inventory never
//! guesses.

use crate::model::Classification;

// --- Public-key / signature algorithm OIDs --------------------------------

pub(crate) const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
pub(crate) const OID_RSA_PSS: &str = "1.2.840.113549.1.1.10";
pub(crate) const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub(crate) const OID_ED25519: &str = "1.3.101.112";
pub(crate) const OID_ED448: &str = "1.3.101.113";
pub(crate) const OID_X25519: &str = "1.3.101.110";
pub(crate) const OID_X448: &str = "1.3.101.111";
pub(crate) const OID_DSA: &str = "1.2.840.10040.4.1";
pub(crate) const OID_DH: &str = "1.2.840.113549.1.3.1";

pub(crate) const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
pub(crate) const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
pub(crate) const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
pub(crate) const OID_ML_KEM_512: &str = "2.16.840.1.101.3.4.4.1";
pub(crate) const OID_ML_KEM_768: &str = "2.16.840.1.101.3.4.4.2";
pub(crate) const OID_ML_KEM_1024: &str = "2.16.840.1.101.3.4.4.3";

/// SLH-DSA parameter-set OIDs (FIPS 205): SHA2/SHAKE × 128/192/256 ×
/// small/fast, `2.16.840.1.101.3.4.3.20` through `.31`.
const OID_SLH_DSA_RANGE: (&str, u32, u32) = ("2.16.840.1.101.3.4.3.", 20, 31);

/// Composite ML-DSA-65 + Ed25519 signature profile used by
/// `nexusq-x509` (`id-MLDSA65-Ed25519-SHA512`). Only this exact profile
/// is claimed as hybrid; other composite OIDs classify as unknown
/// until their profiles are verified.
pub(crate) const OID_COMPOSITE_MLDSA65_ED25519: &str = "1.3.6.1.5.5.7.6.48";

// --- Named-curve OIDs ------------------------------------------------------

pub(crate) const OID_CURVE_P256: &str = "1.2.840.10045.3.1.7";
pub(crate) const OID_CURVE_P384: &str = "1.3.132.0.34";
pub(crate) const OID_CURVE_P521: &str = "1.3.132.0.35";
pub(crate) const OID_CURVE_SECP256K1: &str = "1.3.132.0.10";

// --- Signature algorithm OIDs ----------------------------------------------

const OID_SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
const OID_MD5_WITH_RSA: &str = "1.2.840.113549.1.1.4";
const OID_SHA224_WITH_RSA: &str = "1.2.840.113549.1.1.14";
const OID_SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
const OID_SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
const OID_SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
const OID_ECDSA_SHA1: &str = "1.2.840.10045.4.1";
const OID_ECDSA_SHA224: &str = "1.2.840.10045.4.3.1";
const OID_ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";
const OID_ECDSA_SHA384: &str = "1.2.840.10045.4.3.3";
const OID_ECDSA_SHA512: &str = "1.2.840.10045.4.3.4";
const OID_DSA_SHA1: &str = "1.2.840.10040.4.3";
const OID_DSA_SHA224: &str = "2.16.840.1.101.3.4.3.1";
const OID_DSA_SHA256: &str = "2.16.840.1.101.3.4.3.2";

/// Human name and classification for a public-key algorithm OID.
///
/// For EC keys the curve is part of the name and is supplied by the
/// caller, which reads it from the algorithm parameters.
#[must_use]
pub(crate) fn public_key_algorithm(oid: &str, curve_oid: Option<&str>) -> (String, Classification) {
    match oid {
        OID_RSA_ENCRYPTION => ("RSA".into(), Classification::Classical),
        OID_RSA_PSS => ("RSA-PSS".into(), Classification::Classical),
        OID_EC_PUBLIC_KEY => {
            let name = match curve_oid {
                Some(OID_CURVE_P256) => "ECDSA P-256".into(),
                Some(OID_CURVE_P384) => "ECDSA P-384".into(),
                Some(OID_CURVE_P521) => "ECDSA P-521".into(),
                Some(OID_CURVE_SECP256K1) => "ECDSA secp256k1".into(),
                Some(other) => format!("ECDSA (curve {other})"),
                None => "ECDSA (curve not declared)".into(),
            };
            (name, Classification::Classical)
        }
        OID_ED25519 => ("Ed25519".into(), Classification::Classical),
        OID_ED448 => ("Ed448".into(), Classification::Classical),
        OID_X25519 => ("X25519".into(), Classification::Classical),
        OID_X448 => ("X448".into(), Classification::Classical),
        OID_DSA => ("DSA".into(), Classification::Classical),
        OID_DH => ("Diffie-Hellman".into(), Classification::Classical),
        OID_ML_DSA_44 => ("ML-DSA-44".into(), Classification::PostQuantum),
        OID_ML_DSA_65 => ("ML-DSA-65".into(), Classification::PostQuantum),
        OID_ML_DSA_87 => ("ML-DSA-87".into(), Classification::PostQuantum),
        OID_ML_KEM_512 => ("ML-KEM-512".into(), Classification::PostQuantum),
        OID_ML_KEM_768 => ("ML-KEM-768".into(), Classification::PostQuantum),
        OID_ML_KEM_1024 => ("ML-KEM-1024".into(), Classification::PostQuantum),
        OID_COMPOSITE_MLDSA65_ED25519 => (
            "composite ML-DSA-65 + Ed25519".into(),
            Classification::Hybrid,
        ),
        other if is_slh_dsa_oid(other) => ("SLH-DSA".into(), Classification::PostQuantum),
        other => (
            format!("unknown algorithm {other}"),
            Classification::Unknown,
        ),
    }
}

/// Human name, classification and weakness flag for a signature
/// algorithm OID. `weak` marks MD5/SHA1-based signatures.
#[must_use]
pub(crate) fn signature_algorithm(oid: &str) -> (String, Classification, bool) {
    match oid {
        OID_MD5_WITH_RSA => (
            "md5WithRSAEncryption".into(),
            Classification::Classical,
            true,
        ),
        OID_SHA1_WITH_RSA => (
            "sha1WithRSAEncryption".into(),
            Classification::Classical,
            true,
        ),
        OID_SHA224_WITH_RSA => (
            "sha224WithRSAEncryption".into(),
            Classification::Classical,
            false,
        ),
        OID_SHA256_WITH_RSA => (
            "sha256WithRSAEncryption".into(),
            Classification::Classical,
            false,
        ),
        OID_SHA384_WITH_RSA => (
            "sha384WithRSAEncryption".into(),
            Classification::Classical,
            false,
        ),
        OID_SHA512_WITH_RSA => (
            "sha512WithRSAEncryption".into(),
            Classification::Classical,
            false,
        ),
        OID_RSA_PSS => ("RSASSA-PSS".into(), Classification::Classical, false),
        OID_ECDSA_SHA1 => ("ecdsa-with-SHA1".into(), Classification::Classical, true),
        OID_ECDSA_SHA224 => ("ecdsa-with-SHA224".into(), Classification::Classical, false),
        OID_ECDSA_SHA256 => ("ecdsa-with-SHA256".into(), Classification::Classical, false),
        OID_ECDSA_SHA384 => ("ecdsa-with-SHA384".into(), Classification::Classical, false),
        OID_ECDSA_SHA512 => ("ecdsa-with-SHA512".into(), Classification::Classical, false),
        OID_DSA_SHA1 => ("dsaWithSha1".into(), Classification::Classical, true),
        OID_DSA_SHA224 => ("dsaWithSha224".into(), Classification::Classical, false),
        OID_DSA_SHA256 => ("dsaWithSha256".into(), Classification::Classical, false),
        OID_ED25519 => ("Ed25519".into(), Classification::Classical, false),
        OID_ED448 => ("Ed448".into(), Classification::Classical, false),
        OID_ML_DSA_44 => ("ML-DSA-44".into(), Classification::PostQuantum, false),
        OID_ML_DSA_65 => ("ML-DSA-65".into(), Classification::PostQuantum, false),
        OID_ML_DSA_87 => ("ML-DSA-87".into(), Classification::PostQuantum, false),
        OID_COMPOSITE_MLDSA65_ED25519 => (
            "composite ML-DSA-65 + Ed25519".into(),
            Classification::Hybrid,
            false,
        ),
        other if is_slh_dsa_oid(other) => ("SLH-DSA".into(), Classification::PostQuantum, false),
        other => (
            format!("unknown signature algorithm {other}"),
            Classification::Unknown,
            false,
        ),
    }
}

fn is_slh_dsa_oid(oid: &str) -> bool {
    let (prefix, low, high) = OID_SLH_DSA_RANGE;
    oid.strip_prefix(prefix)
        .and_then(|rest| rest.parse::<u32>().ok())
        .is_some_and(|n| (low..=high).contains(&n))
}

/// Combine the classification of a certificate's public key and its
/// signature into one verdict. The weakest classical component wins:
/// a post-quantum key in a classically signed certificate is still
/// classical cryptography in use.
#[must_use]
pub(crate) fn combine(key: Classification, signature: Classification) -> Classification {
    use Classification::{Classical, Hybrid, PostQuantum, Unknown};
    match (key, signature) {
        (Classical, _) | (_, Classical) => Classical,
        (Unknown, _) | (_, Unknown) => Unknown,
        (Hybrid, _) | (_, Hybrid) => Hybrid,
        (PostQuantum, PostQuantum) => PostQuantum,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slh_dsa_range() {
        assert!(is_slh_dsa_oid("2.16.840.1.101.3.4.3.20"));
        assert!(is_slh_dsa_oid("2.16.840.1.101.3.4.3.31"));
        assert!(!is_slh_dsa_oid("2.16.840.1.101.3.4.3.19")); // ML-DSA-87
        assert!(!is_slh_dsa_oid("2.16.840.1.101.3.4.3.32"));
        assert!(!is_slh_dsa_oid("2.16.840.1.101.3.4.3.20.1"));
    }

    #[test]
    fn combine_weakest_wins() {
        use Classification::{Classical, Hybrid, PostQuantum, Unknown};
        assert_eq!(combine(PostQuantum, Classical), Classical);
        assert_eq!(combine(Classical, PostQuantum), Classical);
        assert_eq!(combine(PostQuantum, PostQuantum), PostQuantum);
        assert_eq!(combine(Hybrid, PostQuantum), Hybrid);
        assert_eq!(combine(PostQuantum, Unknown), Unknown);
    }
}
