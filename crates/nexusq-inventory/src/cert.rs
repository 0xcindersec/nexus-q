//! X.509 certificate parsing for the inventory.
//!
//! Certificates are public data, so they are parsed fully: subject,
//! issuer, validity, signature algorithm, public-key algorithm and
//! size/curve, SAN DNS names and a SHA-256 fingerprint.

use sha2::{Digest, Sha256};
use x509_cert::{
    Certificate,
    der::{Decode, asn1::ObjectIdentifier},
    ext::pkix::{SubjectAltName, name::GeneralName},
};

use crate::{
    classify,
    model::{CertificateInfo, Classification, Priority},
};

/// A parsed certificate plus its inventory verdict.
pub(crate) struct AssessedCertificate {
    pub info: CertificateInfo,
    pub classification: Classification,
    pub priority: Priority,
    pub reason: String,
}

/// Parse and assess one DER certificate. `now_unix` is the scan time,
/// used for expiry computation so a whole report is consistent.
pub(crate) fn assess_certificate(der: &[u8], now_unix: i64) -> Result<AssessedCertificate, String> {
    let cert =
        Certificate::from_der(der).map_err(|_| "not a parseable X.509 certificate".to_string())?;
    let tbs = cert.tbs_certificate();

    let subject = tbs.subject().to_string();
    let issuer = tbs.issuer().to_string();
    let self_signed = subject == issuer;

    let validity = tbs.validity();
    let not_before_unix = time_to_unix(validity.not_before);
    let not_after_unix = time_to_unix(validity.not_after);
    let days_to_expiry = (not_after_unix - now_unix).div_euclid(86_400);
    let expired = not_after_unix < now_unix;
    let not_yet_valid = not_before_unix > now_unix;

    let sig_oid = cert.signature_algorithm().oid.to_string();
    let (sig_name, sig_class, sig_weak) = classify::signature_algorithm(&sig_oid);

    let spki = tbs.subject_public_key_info();
    let key_oid = spki.algorithm.oid.to_string();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
        .map(|oid| oid.to_string());
    let (mut key_name, key_class) = classify::public_key_algorithm(&key_oid, curve_oid.as_deref());

    let mut rsa_bits = None;
    if key_oid == classify::OID_RSA_ENCRYPTION || key_oid == classify::OID_RSA_PSS {
        rsa_bits = rsa_bits_from_spki_bytes(spki.subject_public_key.as_bytes().unwrap_or(&[]));
        if let Some(bits) = rsa_bits {
            key_name = format!("{key_name}-{bits}");
        }
    }

    let san_dns_names = san_dns_names(&cert);
    let sha256_fingerprint = hex::encode(Sha256::digest(der));

    let classification = classify::combine(key_class, sig_class);

    let (priority, reason) = cert_priority(
        classification,
        &key_name,
        &sig_name,
        sig_weak,
        rsa_bits,
        expired,
        not_yet_valid,
        days_to_expiry,
    );

    Ok(AssessedCertificate {
        info: CertificateInfo {
            subject,
            issuer,
            self_signed,
            not_before_unix,
            not_after_unix,
            days_to_expiry,
            expired,
            signature_algorithm: sig_name,
            signature_algorithm_oid: sig_oid,
            public_key_algorithm: key_name,
            public_key_algorithm_oid: key_oid,
            san_dns_names,
            sha256_fingerprint,
        },
        classification,
        priority,
        reason,
    })
}

#[allow(clippy::too_many_arguments)]
fn cert_priority(
    classification: Classification,
    key_name: &str,
    sig_name: &str,
    sig_weak: bool,
    rsa_bits: Option<usize>,
    expired: bool,
    not_yet_valid: bool,
    days_to_expiry: i64,
) -> (Priority, String) {
    if expired {
        return (
            Priority::High,
            format!(
                "expired certificate ({key_name} key, {sig_name} signature); renew and migrate"
            ),
        );
    }
    if sig_weak {
        return (
            Priority::High,
            format!("weak signature algorithm {sig_name}; reissue with a modern algorithm"),
        );
    }
    if let Some(bits) = rsa_bits
        && bits < 2048
    {
        return (
            Priority::High,
            format!("RSA-{bits} is below the 2048-bit floor; replace and migrate"),
        );
    }
    let base = match classification {
        Classification::Classical => (
            Priority::Medium,
            format!(
                "classical certificate ({key_name} key, {sig_name} signature); plan migration to hybrid or post-quantum"
            ),
        ),
        Classification::Hybrid => (
            Priority::Info,
            format!("hybrid certificate ({key_name} key, {sig_name} signature); no action"),
        ),
        Classification::PostQuantum => (
            Priority::Info,
            format!("post-quantum certificate ({key_name} key, {sig_name} signature); no action"),
        ),
        Classification::Unknown => (
            Priority::Low,
            format!(
                "unrecognised algorithm ({key_name} key, {sig_name} signature); review manually"
            ),
        ),
    };
    if not_yet_valid {
        return (
            Priority::Medium.min(base.0),
            format!("{}; certificate is not yet valid", base.1),
        );
    }
    if days_to_expiry < 30 {
        return (
            Priority::Medium.min(base.0),
            format!("{}; expires in {days_to_expiry} days", base.1),
        );
    }
    base
}

fn time_to_unix(time: x509_cert::time::Time) -> i64 {
    // `to_unix_duration` saturates pre-epoch times at zero; certificate
    // validity dates are never pre-epoch in practice.
    i64::try_from(time.to_unix_duration().as_secs()).unwrap_or(i64::MAX)
}

fn san_dns_names(cert: &Certificate) -> Vec<String> {
    let Ok(Some((_critical, san))) = cert.tbs_certificate().get_extension::<SubjectAltName>()
    else {
        return Vec::new();
    };
    san.0
        .iter()
        .filter_map(|name| match name {
            GeneralName::DnsName(dns) => Some(dns.to_string()),
            _ => None,
        })
        .collect()
}

/// Bit length of an RSA modulus from SPKI public-key bytes
/// (`SEQUENCE { INTEGER modulus, INTEGER exponent }`). Public data.
pub(crate) fn rsa_bits_from_spki_bytes(bytes: &[u8]) -> Option<usize> {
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

/// Read a DER length; returns `(length, bytes consumed)`. Short and
/// long form, up to 4 length bytes. Shared with the disk scanner's
/// outer-structure key parser.
pub(crate) fn read_der_length(bytes: &[u8]) -> Option<(usize, usize)> {
    let first = *bytes.first()?;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 || bytes.len() < 1 + count {
        return None;
    }
    let mut length = 0usize;
    for i in 0..count {
        length = (length << 8) | bytes[1 + i] as usize;
    }
    Some((length, 1 + count))
}
