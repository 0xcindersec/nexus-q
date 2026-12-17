//! RFC 9763 related-certificate (dual-certificate) support.
//!
//! A classical end-entity certificate (Cert A) and a post-quantum
//! end-entity certificate (Cert B) for the same identity are associated
//! by a non-critical `RelatedCertificate` extension
//! (`id-pe-relatedCert`, 1.3.6.1.5.5.7.1.36) in one of them, containing
//! the digest of the *entire* DER encoding of the other. The extension
//! alone does not authenticate anyone: a relying party must still do
//! RFC 5280 path validation for both certificates and verify proof of
//! possession of both private keys in the protocol. What this module
//! verifies is the association itself, fail-closed:
//!
//! * exactly one related-certificate extension, non-critical, in an
//!   end-entity certificate (BasicConstraints CA=false when present);
//! * the digest matches the other certificate byte-for-byte;
//! * both certificates carry the identical subject name and identical
//!   subjectAltName extension (identity is never inferred from CN);
//! * key-usage bits and extended-key-usage OIDs asserted by the
//!   certificate carrying the extension are also present in the
//!   related certificate (RFC 9763 Section 4.1);
//! * one certificate is classical and the other post-quantum
//!   (ML-DSA-44/65/87 or the RFC 10073 ML-DSA-65+Ed25519 composite).
//!
//! Issuance-side, the CA must only embed the extension for a related
//! certificate the requester proved possession of (RFC 9763
//! `relatedCertRequest` CSR attribute, or an equivalent RA check);
//! [`related_certificate_extension`] only encodes the extension and
//! cannot make that policy decision for the caller.

use der::{
    Decode, Encode,
    asn1::{ObjectIdentifier, OctetString},
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::{
    Certificate, TbsCertificate,
    builder::{Error as BuilderError, profile::BuilderProfile},
    ext::{
        Extension,
        pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    },
    name::Name,
    spki::AlgorithmIdentifierOwned,
};

/// `id-pe-relatedCert` (RFC 9763): 1.3.6.1.5.5.7.1.36.
pub const RELATED_CERT_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.36");

const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");

const OID_ED25519: &str = "1.3.101.112";
const OID_EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const OID_RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
const OID_ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
const OID_ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
const OID_ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
const OID_COMPOSITE_MLDSA65_ED25519: &str = "1.3.6.1.5.5.7.6.48";

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_SUBJECT_ALT_NAME: &str = "2.5.29.17";

/// Digest algorithm used in a `RelatedCertificate` extension.
/// SHA-256 is what this crate emits; SHA-384/SHA-512 are accepted
/// when verifying extensions issued by others. Weaker digests are
/// rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelatedDigest {
    Sha256,
    Sha384,
    Sha512,
}

impl RelatedDigest {
    fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Sha256 => OID_SHA256,
            Self::Sha384 => OID_SHA384,
            Self::Sha512 => OID_SHA512,
        }
    }

    fn from_oid(oid: ObjectIdentifier) -> Option<Self> {
        match oid {
            OID_SHA256 => Some(Self::Sha256),
            OID_SHA384 => Some(Self::Sha384),
            OID_SHA512 => Some(Self::Sha512),
            _ => None,
        }
    }

    fn digest(self, der: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(der).to_vec(),
            Self::Sha384 => Sha384::digest(der).to_vec(),
            Self::Sha512 => Sha512::digest(der).to_vec(),
        }
    }
}

/// Parsed `RelatedCertificate` extension value (RFC 9763 Section 4.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedCertificate {
    /// Digest algorithm identifying `hash_value`.
    pub digest: RelatedDigest,
    /// Digest of the entire DER encoding of the related certificate.
    pub hash_value: Vec<u8>,
}

/// Why a dual-certificate association was rejected. Every variant is
/// fail-closed: no partial acceptance, no fallback to name matching.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DualCertError {
    #[error("certificate does not parse: {0}")]
    Parse(String),
    #[error("no RelatedCertificate extension present")]
    MissingExtension,
    #[error("both certificates carry a RelatedCertificate extension; association is ambiguous")]
    AmbiguousExtension,
    #[error("multiple RelatedCertificate extensions present")]
    DuplicateExtension,
    #[error("multiple {0} extensions present; certificate is ambiguous")]
    DuplicateProfileExtension(&'static str),
    #[error("RelatedCertificate extension is marked critical")]
    CriticalExtension,
    #[error("RelatedCertificate extension value is malformed")]
    MalformedExtension,
    #[error("unsupported related-certificate digest algorithm {0}")]
    UnsupportedDigest(String),
    #[error("related-certificate digest does not match the other certificate")]
    DigestMismatch,
    #[error("certificates do not carry the identical subject name")]
    SubjectMismatch,
    #[error("certificates do not carry identical subjectAltName extensions")]
    SanMismatch,
    #[error("related certificate is a CA certificate, not end-entity")]
    NotEndEntity,
    #[error("related certificate lacks key-usage/EKU asserted by the referencing certificate")]
    UsageNotSubset,
    #[error("pair is not one classical and one post-quantum certificate")]
    NotDualPair,
    #[error("a certificate cannot be related to itself")]
    SelfReference,
}

/// Encode the non-critical `RelatedCertificate` extension referencing
/// `related_der` (the complete DER of Cert A), for embedding in the
/// certificate being issued (Cert B). SHA-256, parameters absent.
pub fn related_certificate_extension(related_der: &[u8]) -> Result<Extension, der::Error> {
    let value = encode_related_value(RelatedDigest::Sha256, related_der)?;
    Ok(Extension {
        extn_id: RELATED_CERT_OID,
        critical: false,
        extn_value: OctetString::new(value)?,
    })
}

fn encode_related_value(digest: RelatedDigest, related_der: &[u8]) -> Result<Vec<u8>, der::Error> {
    // RelatedCertificate ::= SEQUENCE { hashAlgorithm, hashValue }
    let alg = AlgorithmIdentifierOwned {
        oid: digest.oid(),
        parameters: None,
    };
    let hash = OctetString::new(digest.digest(related_der))?;
    let mut body = alg.to_der()?;
    body.extend_from_slice(&hash.to_der()?);
    der_sequence(&body)
}

fn der_sequence(body: &[u8]) -> Result<Vec<u8>, der::Error> {
    let mut out = vec![0x30];
    encode_der_length(body.len(), &mut out);
    out.extend_from_slice(body);
    Ok(out)
}

fn encode_der_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.extend_from_slice(&[0x81, len as u8]);
    } else {
        out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]);
    }
}

/// Extract and strictly parse the `RelatedCertificate` extension of a
/// certificate. `Ok(None)` means the extension is absent.
pub fn parse_related_certificate(
    cert: &Certificate,
) -> Result<Option<RelatedCertificate>, DualCertError> {
    let extensions = cert.tbs_certificate().extensions();
    let mut found: Option<&Extension> = None;
    if let Some(extensions) = extensions {
        for ext in extensions {
            if ext.extn_id == RELATED_CERT_OID {
                if found.is_some() {
                    return Err(DualCertError::DuplicateExtension);
                }
                found = Some(ext);
            }
        }
    }
    let Some(ext) = found else {
        return Ok(None);
    };
    if ext.critical {
        return Err(DualCertError::CriticalExtension);
    }
    parse_related_value(ext.extn_value.as_bytes()).map(Some)
}

fn parse_related_value(bytes: &[u8]) -> Result<RelatedCertificate, DualCertError> {
    // Strict DER: SEQUENCE { AlgorithmIdentifier, OCTET STRING }, no
    // trailing data, digest parameters absent or NULL (RFC 5754).
    let (body, rest) = read_tlv(bytes, 0x30).ok_or(DualCertError::MalformedExtension)?;
    if !rest.is_empty() {
        return Err(DualCertError::MalformedExtension);
    }
    let (alg_body, rest) = read_tlv(body, 0x30).ok_or(DualCertError::MalformedExtension)?;
    let (oid_bytes, params) = read_tlv(alg_body, 0x06).ok_or(DualCertError::MalformedExtension)?;
    let oid =
        ObjectIdentifier::from_bytes(oid_bytes).map_err(|_| DualCertError::MalformedExtension)?;
    if !params.is_empty() && params != [0x05, 0x00] {
        return Err(DualCertError::MalformedExtension);
    }
    let digest = RelatedDigest::from_oid(oid)
        .ok_or_else(|| DualCertError::UnsupportedDigest(oid.to_string()))?;
    let (hash, rest) = read_tlv(rest, 0x04).ok_or(DualCertError::MalformedExtension)?;
    if !rest.is_empty() || hash.len() != digest.digest(&[]).len() {
        return Err(DualCertError::MalformedExtension);
    }
    Ok(RelatedCertificate {
        digest,
        hash_value: hash.to_vec(),
    })
}

/// Read one DER TLV with the expected tag; returns (content, rest).
/// Rejects indefinite and non-minimal lengths.
fn read_tlv(bytes: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    if bytes.first() != Some(&tag) {
        return None;
    }
    let first_len = *bytes.get(1)?;
    let (len, header): (usize, usize) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else if first_len == 0x81 {
        let len = *bytes.get(2)? as usize;
        if len < 0x80 {
            return None; // non-minimal
        }
        (len, 3)
    } else if first_len == 0x82 {
        let len = ((*bytes.get(2)? as usize) << 8) | *bytes.get(3)? as usize;
        if len <= 0xff {
            return None; // non-minimal
        }
        (len, 4)
    } else {
        return None;
    };
    let end = header.checked_add(len)?;
    Some((bytes.get(header..end)?, bytes.get(end..)?))
}

/// Which side of a dual pair a certificate is, by SPKI algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertClass {
    Classical,
    PostQuantum,
}

/// Classify a certificate leaf by its subject public key algorithm.
/// `None` for algorithms outside the dual-certificate profile.
pub fn cert_class(cert: &Certificate) -> Option<CertClass> {
    match cert
        .tbs_certificate()
        .subject_public_key_info()
        .algorithm
        .oid
        .to_string()
        .as_str()
    {
        OID_ED25519 | OID_EC_PUBLIC_KEY | OID_RSA_ENCRYPTION => Some(CertClass::Classical),
        OID_ML_DSA_44 | OID_ML_DSA_65 | OID_ML_DSA_87 | OID_COMPOSITE_MLDSA65_ED25519 => {
            Some(CertClass::PostQuantum)
        }
        _ => None,
    }
}

/// A verified classical + post-quantum pair for one identity.
#[derive(Clone, Debug)]
pub struct DualCertificatePair {
    classical_der: Vec<u8>,
    post_quantum_der: Vec<u8>,
}

impl DualCertificatePair {
    /// DER of the classical certificate.
    pub fn classical_der(&self) -> &[u8] {
        &self.classical_der
    }

    /// DER of the post-quantum certificate.
    pub fn post_quantum_der(&self) -> &[u8] {
        &self.post_quantum_der
    }
}

/// Verify that two DER certificates form an RFC 9763 dual pair: one
/// classical, one post-quantum, same subject/SAN identity, and one of
/// them carrying a `RelatedCertificate` extension whose digest binds
/// the other byte-for-byte. Argument order does not matter; the
/// returned pair is normalized. This does not replace RFC 5280 path
/// validation or proof of possession of either private key.
pub fn verify_dual_pair(
    first_der: &[u8],
    second_der: &[u8],
) -> Result<DualCertificatePair, DualCertError> {
    if first_der == second_der {
        return Err(DualCertError::SelfReference);
    }
    let first =
        Certificate::from_der(first_der).map_err(|e| DualCertError::Parse(e.to_string()))?;
    let second =
        Certificate::from_der(second_der).map_err(|e| DualCertError::Parse(e.to_string()))?;
    let (classical, classical_der, pq, pq_der) = match (cert_class(&first), cert_class(&second)) {
        (Some(CertClass::Classical), Some(CertClass::PostQuantum)) => {
            (&first, first_der, &second, second_der)
        }
        (Some(CertClass::PostQuantum), Some(CertClass::Classical)) => {
            (&second, second_der, &first, first_der)
        }
        _ => return Err(DualCertError::NotDualPair),
    };

    // Identity: identical subject and SAN, never CN alone.
    if classical.tbs_certificate().subject() != pq.tbs_certificate().subject() {
        return Err(DualCertError::SubjectMismatch);
    }
    if extension_value(classical, OID_SUBJECT_ALT_NAME, "subjectAltName")?
        != extension_value(pq, OID_SUBJECT_ALT_NAME, "subjectAltName")?
    {
        return Err(DualCertError::SanMismatch);
    }
    for cert in [classical, pq] {
        if let Some(bc) = extension_value(cert, OID_BASIC_CONSTRAINTS, "basicConstraints")? {
            let bc = BasicConstraints::from_der(bc)
                .map_err(|_| DualCertError::Parse("basicConstraints".into()))?;
            if bc.ca {
                return Err(DualCertError::NotEndEntity);
            }
        }
    }

    // Association: exactly one reference must be present and bind.
    // Either direction is accepted (PQ referencing classical is the
    // RFC 9763 migration scenario), but if both certificates carry
    // the extension the association is ambiguous and rejected
    // outright, even if one digest would match: silently ignoring
    // the reverse reference could mask a mis-issued or manipulated
    // binding.
    let pq_ref = parse_related_certificate(pq)?;
    let classical_ref = parse_related_certificate(classical)?;
    let bound = match (&pq_ref, &classical_ref) {
        (Some(_), Some(_)) => Err(DualCertError::AmbiguousExtension),
        (Some(rel), None) => check_digest(rel, classical_der),
        (None, Some(rel)) => check_digest(rel, pq_der),
        (None, None) => Err(DualCertError::MissingExtension),
    };
    bound?;

    // RFC 9763 4.1: KU/EKU asserted by the referencing certificate
    // must be present in the referenced one.
    let (referencing, referenced) = if pq_ref.is_some() {
        (pq, classical)
    } else {
        (classical, pq)
    };
    check_usage_subset(referencing, referenced)?;

    Ok(DualCertificatePair {
        classical_der: classical_der.to_vec(),
        post_quantum_der: pq_der.to_vec(),
    })
}

fn check_digest(rel: &RelatedCertificate, der: &[u8]) -> Result<(), DualCertError> {
    // Constant-time comparison: the digest is public, but keep the
    // habit for association checks.
    let expected = rel.digest.digest(der);
    if expected.len() != rel.hash_value.len() {
        return Err(DualCertError::DigestMismatch);
    }
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(&rel.hash_value) {
        diff |= a ^ b;
    }
    if diff == 0 {
        Ok(())
    } else {
        Err(DualCertError::DigestMismatch)
    }
}

/// Value of the single extension with `oid`, if present. Duplicate
/// profile extensions (SAN/KU/EKU/BasicConstraints) make a certificate
/// ambiguous (RFC 5280 allows at most one instance of each), so they
/// are rejected instead of silently taking the first match.
fn extension_value<'a>(
    cert: &'a Certificate,
    oid: &str,
    name: &'static str,
) -> Result<Option<&'a [u8]>, DualCertError> {
    let mut found: Option<&[u8]> = None;
    if let Some(extensions) = cert.tbs_certificate().extensions() {
        for ext in extensions {
            if ext.extn_id.to_string() == oid {
                if found.is_some() {
                    return Err(DualCertError::DuplicateProfileExtension(name));
                }
                found = Some(ext.extn_value.as_bytes());
            }
        }
    }
    Ok(found)
}

fn check_usage_subset(
    referencing: &Certificate,
    referenced: &Certificate,
) -> Result<(), DualCertError> {
    if let Some(ku) = extension_value(referencing, OID_KEY_USAGE, "keyUsage")? {
        let wanted = KeyUsage::from_der(ku).map_err(|_| DualCertError::Parse("keyUsage".into()))?;
        let have = extension_value(referenced, OID_KEY_USAGE, "keyUsage")?
            .and_then(|bytes| KeyUsage::from_der(bytes).ok())
            .ok_or(DualCertError::UsageNotSubset)?;
        // FlagSet::contains accepts a whole set: subset check.
        if !have.0.contains(wanted.0) {
            return Err(DualCertError::UsageNotSubset);
        }
    }
    if let Some(eku) = extension_value(referencing, OID_EXT_KEY_USAGE, "extKeyUsage")? {
        let wanted = ExtendedKeyUsage::from_der(eku)
            .map_err(|_| DualCertError::Parse("extKeyUsage".into()))?;
        let have = extension_value(referenced, OID_EXT_KEY_USAGE, "extKeyUsage")?
            .and_then(|bytes| ExtendedKeyUsage::from_der(bytes).ok())
            .ok_or(DualCertError::UsageNotSubset)?;
        if !wanted.0.iter().all(|oid| have.0.contains(oid)) {
            return Err(DualCertError::UsageNotSubset);
        }
    }
    Ok(())
}

/// Builder profile wrapper that adds the RFC 9763 extension
/// referencing an existing certificate to any inner profile, so a CA
/// can issue Cert B bound to Cert A. The caller must have verified
/// proof of possession of Cert A's private key before issuing.
pub struct RelatedCertificateProfile<P> {
    inner: P,
    related_der: Vec<u8>,
}

impl<P> RelatedCertificateProfile<P> {
    pub fn new(inner: P, related_der: Vec<u8>) -> Self {
        Self { inner, related_der }
    }
}

impl<P: BuilderProfile> BuilderProfile for RelatedCertificateProfile<P> {
    fn get_issuer(&self, subject: &Name) -> Name {
        self.inner.get_issuer(subject)
    }

    fn get_subject(&self) -> Name {
        self.inner.get_subject()
    }

    fn build_extensions(
        &self,
        spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
        tbs: &TbsCertificate,
    ) -> Result<Vec<Extension>, BuilderError> {
        let mut extensions = self.inner.build_extensions(spk, issuer_spk, tbs)?;
        if extensions.iter().any(|e| e.extn_id == RELATED_CERT_OID) {
            return Err(BuilderError::InvalidAttribute {
                oid: RELATED_CERT_OID,
            });
        }
        extensions.push(related_certificate_extension(&self.related_der)?);
        Ok(extensions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{issue_certificate, validity_for};
    use core::{str::FromStr, time::Duration};
    use der::asn1::Ia5String;
    use ed25519_dalek::{Signature as EdSig, SigningKey as EdKey};
    use ml_dsa::{Generate, MlDsa65, Signature as MlSig, SigningKey as MlKey};
    use x509_cert::{
        builder::profile::BuilderProfile,
        ext::{
            ToExtension,
            pkix::{
                BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages, SubjectAltName,
                name::GeneralName,
            },
        },
        name::Name,
        serial_number::SerialNumber,
        spki::SubjectPublicKeyInfoOwned,
    };

    struct LeafProfile {
        subject: Name,
        san: &'static str,
        server_auth: bool,
    }

    impl BuilderProfile for LeafProfile {
        fn get_issuer(&self, subject: &Name) -> Name {
            subject.clone()
        }
        fn get_subject(&self) -> Name {
            self.subject.clone()
        }
        fn build_extensions(
            &self,
            _spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            _issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let mut exts = Vec::new();
            exts.push(
                BasicConstraints {
                    ca: false,
                    path_len_constraint: None,
                }
                .to_extension(tbs.subject(), &exts)?,
            );
            exts.push(
                KeyUsage(KeyUsages::DigitalSignature.into()).to_extension(tbs.subject(), &exts)?,
            );
            let mut eku = vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")];
            if !self.server_auth {
                eku = vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2")];
            }
            exts.push(ExtendedKeyUsage(eku).to_extension(tbs.subject(), &exts)?);
            let san = SubjectAltName(vec![GeneralName::DnsName(
                Ia5String::new(self.san).unwrap(),
            )]);
            exts.push(san.to_extension(tbs.subject(), &exts)?);
            Ok(exts)
        }
    }

    fn subject() -> Name {
        Name::from_str("CN=localhost,O=NexusQ,C=ES").unwrap()
    }

    fn classical_cert(san: &'static str) -> Vec<u8> {
        let mut rng = rand::rng();
        let key = EdKey::generate(&mut rng);
        let spki = SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).unwrap();
        let cert = issue_certificate::<_, _, EdSig>(
            LeafProfile {
                subject: subject(),
                san,
                server_auth: true,
            },
            SerialNumber::from(1u32),
            validity_for(Duration::from_secs(3600)).unwrap(),
            spki,
            &key,
        )
        .unwrap();
        cert.to_der().unwrap()
    }

    fn pq_cert(related: Option<Vec<u8>>, san: &'static str, server_auth: bool) -> Vec<u8> {
        let key = MlKey::<MlDsa65>::generate();
        let spki =
            SubjectPublicKeyInfoOwned::from_key(&signature::Keypair::verifying_key(&key)).unwrap();
        let profile = LeafProfile {
            subject: subject(),
            san,
            server_auth,
        };
        let cert = match related {
            Some(der) => issue_certificate::<_, _, MlSig<MlDsa65>>(
                RelatedCertificateProfile::new(profile, der),
                SerialNumber::from(2u32),
                validity_for(Duration::from_secs(3600)).unwrap(),
                spki,
                &key,
            ),
            None => issue_certificate::<_, _, MlSig<MlDsa65>>(
                profile,
                SerialNumber::from(2u32),
                validity_for(Duration::from_secs(3600)).unwrap(),
                spki,
                &key,
            ),
        }
        .unwrap();
        cert.to_der().unwrap()
    }

    fn classical_cert_related(related: Vec<u8>) -> Vec<u8> {
        let mut rng = rand::rng();
        let key = EdKey::generate(&mut rng);
        let spki = SubjectPublicKeyInfoOwned::from_key(&key.verifying_key()).unwrap();
        let profile = RelatedCertificateProfile::new(
            LeafProfile {
                subject: subject(),
                san: "localhost",
                server_auth: true,
            },
            related,
        );
        let cert = issue_certificate::<_, _, EdSig>(
            profile,
            SerialNumber::from(3u32),
            validity_for(Duration::from_secs(3600)).unwrap(),
            spki,
            &key,
        )
        .unwrap();
        cert.to_der().unwrap()
    }

    /// Profile wrapper appending raw extensions, to forge duplicate,
    /// critical, or malformed RelatedCertificate extensions.
    struct ExtraExtensionsProfile<P> {
        inner: P,
        extra: Vec<Extension>,
    }

    impl<P: BuilderProfile> BuilderProfile for ExtraExtensionsProfile<P> {
        fn get_issuer(&self, subject: &Name) -> Name {
            self.inner.get_issuer(subject)
        }
        fn get_subject(&self) -> Name {
            self.inner.get_subject()
        }
        fn build_extensions(
            &self,
            spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            issuer_spk: x509_cert::spki::SubjectPublicKeyInfoRef<'_>,
            tbs: &TbsCertificate,
        ) -> Result<Vec<Extension>, BuilderError> {
            let mut extensions = self.inner.build_extensions(spk, issuer_spk, tbs)?;
            extensions.extend(self.extra.iter().cloned());
            Ok(extensions)
        }
    }

    fn pq_cert_extra(extra: Vec<Extension>) -> Vec<u8> {
        let key = MlKey::<MlDsa65>::generate();
        let spki =
            SubjectPublicKeyInfoOwned::from_key(&signature::Keypair::verifying_key(&key)).unwrap();
        let profile = ExtraExtensionsProfile {
            inner: LeafProfile {
                subject: subject(),
                san: "localhost",
                server_auth: true,
            },
            extra,
        };
        let cert = issue_certificate::<_, _, MlSig<MlDsa65>>(
            profile,
            SerialNumber::from(4u32),
            validity_for(Duration::from_secs(3600)).unwrap(),
            spki,
            &key,
        )
        .unwrap();
        cert.to_der().unwrap()
    }

    #[test]
    fn related_pair_verifies_and_normalizes_order() {
        let classical = classical_cert("localhost");
        let pq = pq_cert(Some(classical.clone()), "localhost", true);
        let pair = verify_dual_pair(&pq, &classical).unwrap();
        assert_eq!(pair.classical_der(), classical);
        assert_eq!(pair.post_quantum_der(), pq);
        let parsed = Certificate::from_der(&pq).unwrap();
        let rel = parse_related_certificate(&parsed).unwrap().unwrap();
        assert_eq!(rel.digest, RelatedDigest::Sha256);
        assert_eq!(rel.hash_value, Sha256::digest(&classical).to_vec());
    }

    #[test]
    fn unrelated_and_tampered_pairs_are_rejected() {
        let classical = classical_cert("localhost");
        let other = classical_cert("localhost");
        // PQ cert bound to a different classical cert with same identity.
        let pq = pq_cert(Some(other), "localhost", true);
        assert_eq!(
            verify_dual_pair(&classical, &pq).unwrap_err(),
            DualCertError::DigestMismatch
        );
        // No extension at all: same CN/SAN is not enough.
        let pq_unbound = pq_cert(None, "localhost", true);
        assert_eq!(
            verify_dual_pair(&classical, &pq_unbound).unwrap_err(),
            DualCertError::MissingExtension
        );
        // SAN mismatch even with a correct digest.
        let pq_san = pq_cert(Some(classical.clone()), "example.test", true);
        assert_eq!(
            verify_dual_pair(&classical, &pq_san).unwrap_err(),
            DualCertError::SanMismatch
        );
        // EKU asserted by PQ cert but absent from classical cert.
        let pq_eku = pq_cert(Some(classical.clone()), "localhost", false);
        assert_eq!(
            verify_dual_pair(&classical, &pq_eku).unwrap_err(),
            DualCertError::UsageNotSubset
        );
        assert_eq!(
            verify_dual_pair(&classical, &classical).unwrap_err(),
            DualCertError::SelfReference
        );
    }
    #[test]
    fn ambiguous_reverse_and_third_certificate_references_are_rejected() {
        let classical = classical_cert("localhost");
        let pq = pq_cert(Some(classical.clone()), "localhost", true);

        // Both certificates carry the extension: ambiguous, rejected
        // even though the PQ -> classical digest itself is correct.
        let classical_both = classical_cert_related(pq.clone());
        assert_eq!(
            verify_dual_pair(&classical_both, &pq).unwrap_err(),
            DualCertError::AmbiguousExtension
        );

        // Reverse direction alone (classical -> PQ) is a valid single
        // reference.
        let pq_unbound = pq_cert(None, "localhost", true);
        let classical_reverse = classical_cert_related(pq_unbound.clone());
        let pair = verify_dual_pair(&classical_reverse, &pq_unbound).unwrap();
        assert_eq!(pair.classical_der(), classical_reverse);
        assert_eq!(pair.post_quantum_der(), pq_unbound);

        // Reverse reference pointing at a third certificate.
        let third_pq = pq_cert(None, "localhost", true);
        let classical_third = classical_cert_related(third_pq);
        assert_eq!(
            verify_dual_pair(&classical_third, &pq_unbound).unwrap_err(),
            DualCertError::DigestMismatch
        );

        // PQ reference pointing at a third (classical) certificate.
        let third_classical = classical_cert("localhost");
        let pq_third = pq_cert(Some(third_classical), "localhost", true);
        assert_eq!(
            verify_dual_pair(&classical, &pq_third).unwrap_err(),
            DualCertError::DigestMismatch
        );
    }

    #[test]
    fn duplicate_critical_and_malformed_extensions_are_rejected() {
        let classical = classical_cert("localhost");
        let valid = related_certificate_extension(&classical).unwrap();

        // Duplicate RelatedCertificate extensions in one certificate.
        let pq_dup = pq_cert_extra(vec![valid.clone(), valid.clone()]);
        assert_eq!(
            verify_dual_pair(&classical, &pq_dup).unwrap_err(),
            DualCertError::DuplicateExtension
        );

        // Critical marking is not the RFC 9763 profile.
        let mut critical = valid.clone();
        critical.critical = true;
        let pq_critical = pq_cert_extra(vec![critical]);
        assert_eq!(
            verify_dual_pair(&classical, &pq_critical).unwrap_err(),
            DualCertError::CriticalExtension
        );

        // Malformed extension value.
        let malformed = Extension {
            extn_id: RELATED_CERT_OID,
            critical: false,
            extn_value: OctetString::new(vec![0x30, 0x03, 0x02, 0x01, 0x05]).unwrap(),
        };
        let pq_malformed = pq_cert_extra(vec![malformed]);
        assert_eq!(
            verify_dual_pair(&classical, &pq_malformed).unwrap_err(),
            DualCertError::MalformedExtension
        );
    }

    #[test]
    fn duplicate_profile_extensions_are_rejected() {
        let classical = classical_cert("localhost");
        let valid = related_certificate_extension(&classical).unwrap();
        let raw = |oid: &str, der: Vec<u8>| Extension {
            extn_id: ObjectIdentifier::new_unwrap(oid),
            critical: false,
            extn_value: OctetString::new(der).unwrap(),
        };
        // LeafProfile already emits one of each; the extra copy makes
        // the PQ certificate ambiguous even with a valid association.
        let cases: Vec<(&'static str, Extension)> = vec![
            (
                "subjectAltName",
                raw(
                    OID_SUBJECT_ALT_NAME,
                    SubjectAltName(vec![GeneralName::DnsName(
                        Ia5String::new("localhost").unwrap(),
                    )])
                    .to_der()
                    .unwrap(),
                ),
            ),
            (
                "basicConstraints",
                raw(
                    OID_BASIC_CONSTRAINTS,
                    BasicConstraints {
                        ca: false,
                        path_len_constraint: None,
                    }
                    .to_der()
                    .unwrap(),
                ),
            ),
            (
                "keyUsage",
                raw(
                    OID_KEY_USAGE,
                    KeyUsage(KeyUsages::DigitalSignature.into())
                        .to_der()
                        .unwrap(),
                ),
            ),
            (
                "extKeyUsage",
                raw(
                    OID_EXT_KEY_USAGE,
                    ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1")])
                        .to_der()
                        .unwrap(),
                ),
            ),
        ];
        for (name, duplicate) in cases {
            let pq = pq_cert_extra(vec![valid.clone(), duplicate]);
            assert_eq!(
                verify_dual_pair(&classical, &pq).unwrap_err(),
                DualCertError::DuplicateProfileExtension(name),
                "duplicate {name} must be rejected"
            );
        }
    }
}
