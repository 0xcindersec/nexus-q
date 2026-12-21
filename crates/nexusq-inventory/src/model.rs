//! Report model for the classical-cryptography inventory.
//!
//! Everything in this module is plain serializable data. The report is
//! the *only* output of an inventory run: the crate never logs, never
//! writes files, and never includes key material, file contents or
//! secrets in any field. Paths, distinguished names and hostnames appear
//! only because the operator explicitly asked to inventory them, and
//! [`crate::InventoryOptions::redact`] strips them for sharing.

use serde::Serialize;

/// Version of the JSON report schema emitted by this crate.
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;

/// A complete inventory report.
#[derive(Clone, Debug, Serialize)]
pub struct InventoryReport {
    /// Schema version of this report ([`INVENTORY_SCHEMA_VERSION`]).
    pub inventory_schema: u32,
    /// When the inventory ran, as Unix seconds (UTC).
    pub generated_at_unix: i64,
    /// Whether paths, names and hostnames were redacted.
    pub redacted: bool,
    /// Aggregate counts.
    pub summary: Summary,
    /// Individual findings, highest migration priority first.
    pub findings: Vec<Finding>,
}

/// Aggregate counts for an [`InventoryReport`].
#[derive(Clone, Debug, Default, Serialize)]
pub struct Summary {
    /// Files examined during the disk scan.
    pub files_scanned: usize,
    /// Files skipped (too large, symlink, unreadable). Skips are counted,
    /// never logged with their paths.
    pub files_skipped: usize,
    /// TLS endpoints probed.
    pub endpoints_probed: usize,
    /// Findings classified classical.
    pub classical: usize,
    /// Findings classified hybrid.
    pub hybrid: usize,
    /// Findings classified post-quantum.
    pub post_quantum: usize,
    /// Findings whose algorithm could not be classified.
    pub unknown: usize,
    /// Findings at high migration priority.
    pub high: usize,
    /// Findings at medium migration priority.
    pub medium: usize,
    /// Findings at low migration priority.
    pub low: usize,
    /// Findings at informational priority (no action needed).
    pub info: usize,
}

/// Where a finding was observed.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Source {
    /// A file on disk, under a path the operator explicitly supplied.
    Disk {
        /// Path as discovered under the supplied root.
        path: String,
    },
    /// A TLS endpoint the operator explicitly supplied.
    Tls {
        /// `host:port` as supplied.
        endpoint: String,
    },
}

/// Cryptographic classification of a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Classification {
    /// Classical cryptography only (RSA, ECDSA, Ed25519, X25519, ...).
    Classical,
    /// Hybrid classical + post-quantum (e.g. X25519MLKEM768, composite
    /// ML-DSA + Ed25519 signatures).
    Hybrid,
    /// Post-quantum only (ML-DSA, SLH-DSA, ML-KEM, ...).
    PostQuantum,
    /// Algorithm not recognised; needs manual review.
    Unknown,
}

impl Classification {
    /// Short label for human reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Classical => "classical",
            Self::Hybrid => "hybrid",
            Self::PostQuantum => "post-quantum",
            Self::Unknown => "unknown",
        }
    }
}

/// Migration priority of a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    /// Migrate first: harvest-now-decrypt-later exposure, weak classical
    /// parameters, or an expired certificate.
    High,
    /// Plan the migration: classical cryptography in normal use, TLS 1.2
    /// still enabled, or a certificate expiring soon.
    Medium,
    /// Review manually: unopened containers, unparseable files,
    /// unreachable endpoints.
    Low,
    /// No action needed.
    Info,
}

impl Priority {
    /// Short label for human reports.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
            Self::Info => "info",
        }
    }

    /// Sort rank: high first.
    pub(crate) const fn rank(self) -> u8 {
        match self {
            Self::High => 0,
            Self::Medium => 1,
            Self::Low => 2,
            Self::Info => 3,
        }
    }
}

/// One inventoried item.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Where it was observed.
    pub source: Source,
    /// Classical / hybrid / post-quantum / unknown.
    pub classification: Classification,
    /// Migration priority.
    pub priority: Priority,
    /// One-line explanation of the classification and priority. Never
    /// contains paths, names, secrets or file contents.
    pub reason: String,
    /// Structured detail, by kind.
    pub detail: Detail,
}

/// Structured detail of a [`Finding`], by kind.
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Detail {
    /// An X.509 certificate (disk or TLS chain).
    Certificate(CertificateInfo),
    /// A private key, classified by outer-structure metadata only.
    /// Private material is never read, parsed or reported.
    PrivateKey(PrivateKeyInfo),
    /// A standalone public key (SPKI).
    PublicKey {
        /// Key algorithm, e.g. `RSA-2048`, `ECDSA P-256`, `ML-DSA-65`.
        algorithm: String,
        /// Algorithm OID.
        algorithm_oid: String,
    },
    /// A probed TLS endpoint.
    TlsEndpoint(TlsEndpointInfo),
    /// An encrypted container that was not opened (e.g. PKCS#12).
    Container {
        /// Container format, e.g. `PKCS#12`.
        format: String,
    },
    /// A file that looks cryptographic but could not be parsed.
    Unparsed {
        /// Why it was flagged, without echoing file contents.
        note: String,
    },
}

/// Inventory facts about one X.509 certificate. All fields are public
/// certificate data; no private material exists in a certificate.
#[derive(Clone, Debug, Serialize)]
pub struct CertificateInfo {
    /// Subject distinguished name (RFC 4514 rendering).
    pub subject: String,
    /// Issuer distinguished name (RFC 4514 rendering).
    pub issuer: String,
    /// Whether subject and issuer are identical.
    pub self_signed: bool,
    /// `notBefore` as Unix seconds (UTC).
    pub not_before_unix: i64,
    /// `notAfter` as Unix seconds (UTC).
    pub not_after_unix: i64,
    /// Whole days until expiry at scan time; negative when expired.
    pub days_to_expiry: i64,
    /// Whether the certificate was expired at scan time.
    pub expired: bool,
    /// Signature algorithm, e.g. `sha256WithRSAEncryption`.
    pub signature_algorithm: String,
    /// Signature algorithm OID.
    pub signature_algorithm_oid: String,
    /// Subject public key algorithm, e.g. `RSA-2048`, `ECDSA P-256`,
    /// `ML-DSA-65`.
    pub public_key_algorithm: String,
    /// Subject public key algorithm OID.
    pub public_key_algorithm_oid: String,
    /// DNS subject alternative names, when present.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub san_dns_names: Vec<String>,
    /// SHA-256 fingerprint of the DER encoding, hex. A hash, never key
    /// material.
    pub sha256_fingerprint: String,
}

/// Inventory facts about one private key.
///
/// Derived exclusively from the outer structure of the key file: the
/// PEM label and the algorithm identifier (and, for EC keys, the named
/// curve parameter). The private component is never parsed, copied,
/// logged or reported. A consequence is that RSA key size is not
/// reported from key files — it lives inside the private structure —
/// and must be read from the matching certificate instead.
#[derive(Clone, Debug, Serialize)]
pub struct PrivateKeyInfo {
    /// Container format: `PKCS#8`, `PKCS#1`, `SEC1`, or
    /// `encrypted PKCS#8`.
    pub format: String,
    /// Key algorithm from the outer algorithm identifier, e.g. `RSA`,
    /// `ECDSA P-256`, `Ed25519`, `ML-DSA-65`. `unknown` when the outer
    /// structure does not declare it (traditional formats).
    pub algorithm: String,
    /// Algorithm OID when declared in the outer structure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm_oid: Option<String>,
    /// Whether the key file is encrypted at rest.
    pub encrypted: bool,
}

/// Inventory facts about one probed TLS endpoint.
///
/// The probe is observational: it records what the endpoint supports
/// and presents, and never fails because a certificate is self-signed,
/// expired or untrusted. Trust facts are reported separately in
/// [`TlsEndpointInfo::trust`]; full chain validation against a root
/// store is not performed in v1.
#[derive(Clone, Debug, Serialize)]
pub struct TlsEndpointInfo {
    /// `host:port` as supplied.
    pub endpoint: String,
    /// Whether a TCP connection could be established.
    pub reachable: bool,
    /// Whether hybrid X25519MLKEM768 key exchange completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hybrid_key_exchange_supported: Option<bool>,
    /// Whether classical TLS 1.3 key exchange completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub classical_tls13_supported: Option<bool>,
    /// Whether a TLS 1.2 handshake completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls12_supported: Option<bool>,
    /// Negotiated TLS version on the preferred successful attempt
    /// (`tls1.3` or `tls1.2`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_version: Option<String>,
    /// Negotiated cipher suite on the preferred successful attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub negotiated_cipher_suite: Option<String>,
    /// Negotiated ALPN protocol, when any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// Certificate chain as presented, leaf first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub chain: Vec<CertificateInfo>,
    /// Trust facts, reported separately from the crypto classification.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustFacts>,
    /// Why probing failed, when it did. Contains no secrets; endpoint
    /// errors are limited to the failure class.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Trust-relevant facts about a presented TLS chain.
///
/// These are observations, not a validation verdict: v1 does not build
/// a chain to a root store. `validation` states that explicitly so a
/// reader never mistakes this section for a trust decision.
#[derive(Clone, Debug, Serialize)]
pub struct TrustFacts {
    /// Number of certificates presented.
    pub chain_length: usize,
    /// Whether the leaf is self-signed (subject == issuer).
    pub leaf_self_signed: bool,
    /// Whether the leaf was expired at probe time.
    pub leaf_expired: bool,
    /// Whether the leaf covers the probed hostname (SAN or CN).
    /// `None` when it could not be determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname_matches: Option<bool>,
    /// Whether the handshake signature verified against the leaf key.
    /// An invalid signature fails the attempt, so a completed
    /// handshake always has `Some(true)` here. `None` when no
    /// signature was presented or verification could not be
    /// attempted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_signature_verified: Option<bool>,
    /// Always `not_evaluated` in v1: no chain building to a root store.
    pub validation: &'static str,
}
