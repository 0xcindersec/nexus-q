//! Classical-cryptography inventory and discovery for NEXUS-Q
//! (issue #237).
//!
//! Step 1 of every post-quantum migration plan is an inventory of the
//! classical cryptography in use. This crate produces that inventory:
//! certificates and keys on disk under explicitly supplied paths, and
//! TLS endpoints explicitly supplied for probing, each finding
//! classified classical / hybrid / post-quantum with a migration
//! priority and a one-line reason.
//!
//! v1 scope, as decided by Manuel on 2026-12-11:
//!
//! * One command surface (`nexusq inventory`), disk scan and TLS probe
//!   together, in this independent crate so the logic stays reusable
//!   and the CLI stays thin.
//! * Private keys are classified by outer-structure metadata only.
//!   Private material is never accessed: not decoded, not parsed,
//!   not copied, not logged, not reported. PEM private blocks are
//!   read with bounded incremental decoding that stops before the
//!   private component. Encrypted containers are reported by
//!   format and never opened.
//! * The TLS probe is observational. It records what an endpoint
//!   supports and presents, never fails a handshake for trust
//!   reasons, and reports trust facts separately. Chain validation
//!   against a root store is not performed in v1.
//! * Paths and endpoints are always explicit. There is no default
//!   scan root and no network discovery.
//! * Output is deliberate and controlled: the report is the only
//!   output, nothing is logged, errors never echo file contents, and
//!   [`InventoryOptions::redact`] strips paths, names and hostnames
//!   so a report can be shared without revealing them.
//!
//! The inventory never modifies anything it scans.

mod cert;
mod classify;
mod disk;
mod model;
mod tls_probe;

use std::{
    path::PathBuf,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub use model::{
    CertificateInfo, Classification, Detail, Finding, INVENTORY_SCHEMA_VERSION, InventoryReport,
    Priority, PrivateKeyInfo, Source, Summary, TlsEndpointInfo, TrustFacts,
};
pub use tls_probe::TlsEndpoint;

/// Options for one inventory run.
#[derive(Clone, Debug)]
pub struct InventoryOptions {
    /// Files and directories to scan. Always explicit; may be empty
    /// when only TLS endpoints are probed.
    pub paths: Vec<PathBuf>,
    /// TLS endpoints to probe. Always explicit; may be empty when
    /// only disk paths are scanned.
    pub tls_endpoints: Vec<TlsEndpoint>,
    /// Per-attempt timeout for TLS probing.
    pub timeout: Duration,
    /// Report private keys (metadata only). When false, private keys
    /// are omitted entirely: private PEM blocks are not decoded and
    /// key structures are not examined.
    pub include_private_keys: bool,
    /// Strip paths, distinguished names, SAN names and hostnames from
    /// the report so it can be shared safely.
    pub redact: bool,
}

impl Default for InventoryOptions {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            tls_endpoints: Vec::new(),
            timeout: Duration::from_secs(5),
            include_private_keys: true,
            redact: false,
        }
    }
}

/// Errors that prevent an inventory run from starting. Per-file and
/// per-endpoint failures are findings, not errors.
#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    /// Neither paths nor endpoints were supplied.
    #[error("nothing to inventory: supply at least one path or TLS endpoint")]
    EmptyScope,
    /// A supplied path does not exist. The path itself is not echoed:
    /// it may contain a username or other private detail, and the
    /// caller already knows what it supplied.
    #[error("a supplied path does not exist")]
    PathNotFound,
}

/// Run an inventory and return the report. Findings are sorted by
/// migration priority, highest first.
///
/// # Errors
/// [`InventoryError::EmptyScope`] when no paths and no endpoints were
/// supplied; [`InventoryError::PathNotFound`] when a supplied path
/// does not exist. Everything else — unreadable files, unparseable
/// certificates, unreachable endpoints — is reported as findings.
pub fn run_inventory(options: &InventoryOptions) -> Result<InventoryReport, InventoryError> {
    if options.paths.is_empty() && options.tls_endpoints.is_empty() {
        return Err(InventoryError::EmptyScope);
    }
    for path in &options.paths {
        if !path.exists() {
            return Err(InventoryError::PathNotFound);
        }
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0);

    let disk = disk::scan_paths(&options.paths, options.include_private_keys, now_unix);
    let mut findings = disk.findings;
    for endpoint in &options.tls_endpoints {
        findings.push(tls_probe::probe_endpoint(
            endpoint,
            options.timeout,
            now_unix,
        ));
    }

    if options.redact {
        for finding in &mut findings {
            redact_finding(finding);
        }
    }

    findings.sort_by_key(|f| f.priority.rank());

    let mut summary = Summary {
        files_scanned: disk.files_scanned,
        files_skipped: disk.files_skipped,
        endpoints_probed: options.tls_endpoints.len(),
        ..Summary::default()
    };
    for finding in &findings {
        match finding.classification {
            Classification::Classical => summary.classical += 1,
            Classification::Hybrid => summary.hybrid += 1,
            Classification::PostQuantum => summary.post_quantum += 1,
            Classification::Unknown => summary.unknown += 1,
        }
        match finding.priority {
            Priority::High => summary.high += 1,
            Priority::Medium => summary.medium += 1,
            Priority::Low => summary.low += 1,
            Priority::Info => summary.info += 1,
        }
    }

    Ok(InventoryReport {
        inventory_schema: INVENTORY_SCHEMA_VERSION,
        generated_at_unix: now_unix,
        redacted: options.redact,
        summary,
        findings,
    })
}

/// Strip identifying detail from one finding: disk paths keep only
/// their final component's extension class, distinguished names and
/// SAN names are replaced, endpoint hostnames are replaced. Algorithms,
/// priorities, expiry and fingerprints (hashes) are kept — they are
/// the inventory's substance.
fn redact_finding(finding: &mut Finding) {
    match &mut finding.source {
        Source::Disk { path } => *path = redact_path(path),
        Source::Tls { endpoint } => *endpoint = redact_endpoint(endpoint),
    }
    match &mut finding.detail {
        Detail::Certificate(info) => redact_certificate(info),
        Detail::TlsEndpoint(info) => {
            info.endpoint = redact_endpoint(&info.endpoint);
            for cert in &mut info.chain {
                redact_certificate(cert);
            }
        }
        Detail::PrivateKey(_)
        | Detail::PublicKey { .. }
        | Detail::Container { .. }
        | Detail::Unparsed { .. } => {}
    }
}

fn redact_certificate(info: &mut CertificateInfo) {
    info.subject = "<redacted>".into();
    info.issuer = "<redacted>".into();
    info.san_dns_names.clear();
}

fn redact_path(path: &str) -> String {
    // Keep only the extension, which describes the file class without
    // naming directories, users or the file itself.
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    match name.rsplit_once('.') {
        Some((_, ext)) if !ext.is_empty() && ext.len() <= 8 => format!("<redacted>.{ext}"),
        _ => "<redacted>".into(),
    }
}

fn redact_endpoint(endpoint: &str) -> String {
    match endpoint.rsplit_once(':') {
        Some((_, port)) if port.chars().all(|c| c.is_ascii_digit()) => {
            format!("<redacted>:{port}")
        }
        _ => "<redacted>".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redaction_strips_identifying_detail() {
        assert_eq!(
            redact_path("/home/manuel/certs/server.key"),
            "<redacted>.key"
        );
        assert_eq!(redact_path("/etc/ssl/private"), "<redacted>");
        assert_eq!(
            redact_endpoint("internal.example.com:8443"),
            "<redacted>:8443"
        );
        assert_eq!(redact_endpoint("[::1]:443"), "<redacted>:443");
    }

    #[test]
    fn empty_scope_is_an_error() {
        let options = InventoryOptions::default();
        assert!(matches!(
            run_inventory(&options),
            Err(InventoryError::EmptyScope)
        ));
    }
}
