//! Observational TLS endpoint probe.
//!
//! For each explicitly supplied endpoint the probe attempts three
//! handshakes — hybrid-only (X25519MLKEM768), classical TLS 1.3, and
//! TLS 1.2 — to establish what the endpoint *supports*, not only what
//! it negotiates with a default client. Restricting the offered key
//! exchange groups per attempt is what makes the result exact: if the
//! hybrid-only handshake completes, the endpoint selected
//! X25519MLKEM768, the only group it was offered.
//!
//! The probe is observational. Its certificate verifier records the
//! presented chain but never fails the handshake for trust reasons:
//! a scanner that refuses to look at a self-signed or expired
//! certificate cannot inventory it. Trust facts are reported
//! separately in [`TrustFacts`]; chain validation against a root
//! store is not performed in v1 and the report says so.
//!
//! The handshake signature is different from chain trust: it is the
//! endpoint's proof of possession of the leaf key. An invalid
//! signature fails the attempt, so a handshake is only ever reported
//! as completed — and a configuration only ever reported as
//! supported — when the signature actually verified. The presented
//! chain and the failed verification are still recorded, so the
//! observation is kept without presenting an invalid handshake as
//! valid.
//!
//! Nothing is logged. Errors are reduced to a failure class
//! (`connection failed`, `handshake failed`, `timed out`) so no
//! addresses or resolver details leak into the report.

use std::{
    io,
    net::{TcpStream, ToSocketAddrs},
    sync::{Arc, Mutex},
    time::Duration,
};

use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, ProtocolVersion,
    SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    version::{TLS12, TLS13},
};

use crate::{
    cert,
    model::{
        CertificateInfo, Classification, Detail, Finding, Priority, Source, TlsEndpointInfo,
        TrustFacts,
    },
};

/// A TLS endpoint to probe, as supplied by the operator.
#[derive(Clone, Debug)]
pub struct TlsEndpoint {
    /// Hostname or IP literal; used for DNS, SNI and hostname checks.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl TlsEndpoint {
    /// Parse `host`, `host:port`, `[ipv6]` or `[ipv6]:port`.
    /// A missing port defaults to 443.
    ///
    /// # Errors
    /// Returns a plain-language message for malformed input. The
    /// message never echoes the input back.
    pub fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty() {
            return Err("empty TLS endpoint".into());
        }
        if let Some(rest) = input.strip_prefix('[') {
            let Some((host, tail)) = rest.split_once(']') else {
                return Err("malformed IPv6 TLS endpoint".into());
            };
            let port = match tail.strip_prefix(':') {
                Some(p) => p
                    .parse()
                    .map_err(|_| "invalid port in TLS endpoint".to_string())?,
                None if tail.is_empty() => 443,
                None => return Err("malformed TLS endpoint".into()),
            };
            if host.is_empty() {
                return Err("empty host in TLS endpoint".into());
            }
            return Ok(Self {
                host: host.to_string(),
                port,
            });
        }
        match input.rsplit_once(':') {
            Some((host, port)) if !host.is_empty() && !host.contains(':') => {
                let port = port
                    .parse()
                    .map_err(|_| "invalid port in TLS endpoint".to_string())?;
                Ok(Self {
                    host: host.to_string(),
                    port,
                })
            }
            _ => Ok(Self {
                host: input.to_string(),
                port: 443,
            }),
        }
    }

    fn label(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// What one handshake attempt observed.
struct Attempt {
    completed: bool,
    version: Option<String>,
    cipher_suite: Option<String>,
    alpn: Option<String>,
    chain: Vec<Vec<u8>>,
    signature_verified: Option<bool>,
    error: Option<&'static str>,
    reachable: bool,
}

impl Attempt {
    fn failed(error: &'static str, reachable: bool) -> Self {
        Self {
            completed: false,
            version: None,
            cipher_suite: None,
            alpn: None,
            chain: Vec::new(),
            signature_verified: None,
            error: Some(error),
            reachable,
        }
    }
}

/// Certificate verifier that records instead of judging.
struct RecordingVerifier {
    provider: Arc<CryptoProvider>,
    chain: Mutex<Vec<Vec<u8>>>,
    signature_verified: Mutex<Option<bool>>,
}

impl std::fmt::Debug for RecordingVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut chain = vec![end_entity.as_ref().to_vec()];
        chain.extend(intermediates.iter().map(|c| c.as_ref().to_vec()));
        if let Ok(mut slot) = self.chain.lock() {
            *slot = chain;
        }
        // Observational: record and accept. Trust facts are computed
        // from the recorded chain and reported separately.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let result = rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        );
        if let Ok(mut slot) = self.signature_verified.lock() {
            *slot = Some(result.is_ok());
        }
        // Record the observation, but propagate the failure: an
        // invalid handshake signature must not complete the attempt.
        result
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        let result = rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        );
        if let Ok(mut slot) = self.signature_verified.lock() {
            *slot = Some(result.is_ok());
        }
        // Record the observation, but propagate the failure: an
        // invalid handshake signature must not complete the attempt.
        result
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone, Copy)]
enum AttemptKind {
    HybridOnly,
    ClassicalTls13,
    Tls12,
}

fn provider_for(kind: AttemptKind) -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.kx_groups = match kind {
        AttemptKind::HybridOnly => vec![kx_group::X25519MLKEM768],
        AttemptKind::ClassicalTls13 => {
            vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]
        }
        AttemptKind::Tls12 => provider.kx_groups.clone(),
    };
    Arc::new(provider)
}

fn attempt(endpoint: &TlsEndpoint, kind: AttemptKind, timeout: Duration) -> Attempt {
    let provider = provider_for(kind);
    let verifier = Arc::new(RecordingVerifier {
        provider: provider.clone(),
        chain: Mutex::new(Vec::new()),
        signature_verified: Mutex::new(None),
    });
    let versions: &[&rustls::SupportedProtocolVersion] = match kind {
        AttemptKind::Tls12 => &[&TLS12],
        _ => &[&TLS13],
    };
    let config =
        match ClientConfig::builder_with_provider(provider).with_protocol_versions(versions) {
            Ok(builder) => builder
                .dangerous()
                .with_custom_certificate_verifier(verifier.clone())
                .with_no_client_auth(),
            Err(_) => return Attempt::failed("probe configuration failed", false),
        };
    let mut config = config;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let config = Arc::new(config);

    let server_name = match ServerName::try_from(endpoint.host.as_str()) {
        Ok(name) => name.to_owned(),
        Err(_) => return Attempt::failed("invalid hostname", false),
    };

    let addrs: Vec<_> = match (endpoint.host.as_str(), endpoint.port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(_) => return Attempt::failed("name resolution failed", false),
    };
    if addrs.is_empty() {
        return Attempt::failed("name resolution failed", false);
    }
    // Try every resolved address: `localhost` commonly resolves to
    // ::1 first while the service listens on 127.0.0.1 only.
    let mut stream = None;
    let mut last_timed_out = false;
    for addr in &addrs {
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(connected) => {
                stream = Some(connected);
                break;
            }
            Err(err) => last_timed_out = err.kind() == io::ErrorKind::TimedOut,
        }
    }
    let Some(mut stream) = stream else {
        return Attempt::failed(
            if last_timed_out {
                "timed out"
            } else {
                "connection failed"
            },
            false,
        );
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let mut conn = match ClientConnection::new(config, server_name) {
        Ok(conn) => conn,
        Err(_) => return Attempt::failed("probe configuration failed", true),
    };
    while conn.is_handshaking() {
        if let Err(err) = conn.complete_io(&mut stream) {
            // Even a failed handshake may have presented a chain;
            // keep it for the inventory.
            let mut failed = Attempt::failed("handshake failed", true);
            if let Ok(chain) = verifier.chain.lock() {
                failed.chain.clone_from(&chain);
            }
            if let Ok(sig) = verifier.signature_verified.lock() {
                failed.signature_verified = *sig;
            }
            failed.error = Some(match err.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "timed out",
                // The endpoint negotiated but its proof of possession
                // did not verify; say so instead of a generic failure.
                _ if failed.signature_verified == Some(false) => {
                    "handshake signature did not verify"
                }
                _ => "handshake failed",
            });
            return failed;
        }
    }

    let version = conn.protocol_version().map(|v| match v {
        ProtocolVersion::TLSv1_3 => "tls1.3".to_string(),
        ProtocolVersion::TLSv1_2 => "tls1.2".to_string(),
        other => format!("{other:?}").to_ascii_lowercase(),
    });
    let cipher_suite = conn
        .negotiated_cipher_suite()
        .map(|suite| format!("{:?}", suite.suite()));
    let alpn = conn
        .alpn_protocol()
        .map(|proto| String::from_utf8_lossy(proto).into_owned());
    let chain = verifier.chain.lock().map(|c| c.clone()).unwrap_or_default();
    let signature_verified = verifier.signature_verified.lock().ok().and_then(|s| *s);

    Attempt {
        completed: true,
        version,
        cipher_suite,
        alpn,
        chain,
        signature_verified,
        error: None,
        reachable: true,
    }
}

/// Probe one endpoint and build its finding.
pub(crate) fn probe_endpoint(endpoint: &TlsEndpoint, timeout: Duration, now_unix: i64) -> Finding {
    let label = endpoint.label();
    let hybrid = attempt(endpoint, AttemptKind::HybridOnly, timeout);
    let classical = attempt(endpoint, AttemptKind::ClassicalTls13, timeout);
    let tls12 = attempt(endpoint, AttemptKind::Tls12, timeout);

    let reachable = hybrid.reachable || classical.reachable || tls12.reachable;
    let any_completed = hybrid.completed || classical.completed || tls12.completed;

    // Preferred observation: hybrid first, then classical, then TLS 1.2.
    let preferred = [&hybrid, &classical, &tls12]
        .into_iter()
        .find(|a| a.completed)
        .or_else(|| {
            [&hybrid, &classical, &tls12]
                .into_iter()
                .find(|a| !a.chain.is_empty())
        });

    let mut chain_infos: Vec<CertificateInfo> = Vec::new();
    let mut leaf_classification = Classification::Unknown;
    if let Some(attempt) = preferred {
        for (index, der) in attempt.chain.iter().enumerate() {
            if let Ok(assessed) = cert::assess_certificate(der, now_unix) {
                if index == 0 {
                    leaf_classification = assessed.classification;
                }
                chain_infos.push(assessed.info);
            }
        }
    }

    let trust = if chain_infos.is_empty() {
        None
    } else {
        let leaf = &chain_infos[0];
        Some(TrustFacts {
            chain_length: chain_infos.len(),
            leaf_self_signed: leaf.self_signed,
            leaf_expired: leaf.expired,
            hostname_matches: hostname_matches(&endpoint.host, leaf),
            handshake_signature_verified: preferred.and_then(|a| a.signature_verified),
            validation: "not_evaluated",
        })
    };

    let error = if any_completed {
        None
    } else {
        preferred
            .and_then(|a| a.error)
            .or(hybrid.error)
            .map(str::to_string)
    };

    let info = TlsEndpointInfo {
        endpoint: label.clone(),
        reachable,
        hybrid_key_exchange_supported: reachable.then_some(hybrid.completed),
        classical_tls13_supported: reachable.then_some(classical.completed),
        tls12_supported: reachable.then_some(tls12.completed),
        negotiated_version: preferred.and_then(|a| a.version.clone()),
        negotiated_cipher_suite: preferred.and_then(|a| a.cipher_suite.clone()),
        alpn: preferred.and_then(|a| a.alpn.clone()),
        chain: chain_infos,
        trust,
        error,
    };

    let leaf_expired = info.trust.as_ref().is_some_and(|t| t.leaf_expired);
    let signature_invalid = [&hybrid, &classical, &tls12]
        .iter()
        .any(|a| a.signature_verified == Some(false));
    let (classification, priority, reason) = endpoint_verdict(
        reachable,
        any_completed,
        hybrid.completed,
        classical.completed,
        tls12.completed,
        leaf_classification,
        leaf_expired,
        signature_invalid,
    );

    Finding {
        source: Source::Tls { endpoint: label },
        classification,
        priority,
        reason,
        detail: Detail::TlsEndpoint(info),
    }
}

#[allow(clippy::too_many_arguments)]
fn endpoint_verdict(
    reachable: bool,
    any_completed: bool,
    hybrid: bool,
    classical: bool,
    tls12: bool,
    leaf: Classification,
    leaf_expired: bool,
    signature_invalid: bool,
) -> (Classification, Priority, String) {
    if !reachable {
        return (
            Classification::Unknown,
            Priority::Low,
            "endpoint unreachable; could not inventory its TLS configuration".into(),
        );
    }
    if signature_invalid && !any_completed {
        // The endpoint negotiated and presented a chain, but its
        // proof of possession did not verify. Nothing it offered can
        // be reported as supported; the observation is recorded in
        // the chain and trust facts.
        return (
            Classification::Unknown,
            Priority::High,
            "endpoint presented a certificate chain but the handshake signature did not verify; treat as untrusted and investigate".into(),
        );
    }
    if !any_completed {
        return (
            Classification::Unknown,
            Priority::Low,
            "no TLS handshake completed; review the endpoint manually".into(),
        );
    }
    let (classification, priority, mut reason) =
        completed_verdict(hybrid, classical, tls12, leaf, leaf_expired);
    if signature_invalid {
        // One configuration verified, another presented an invalid
        // signature. Keep the verified classification, but never
        // report the endpoint as needing no attention.
        reason.push_str("; another handshake attempt presented an invalid signature");
        return (classification, priority.min(Priority::Medium), reason);
    }
    (classification, priority, reason)
}

/// Verdict from completed (signature-verified) handshakes only.
fn completed_verdict(
    hybrid: bool,
    classical: bool,
    tls12: bool,
    leaf: Classification,
    leaf_expired: bool,
) -> (Classification, Priority, String) {
    if leaf_expired {
        return (
            if hybrid {
                Classification::Hybrid
            } else {
                Classification::Classical
            },
            Priority::High,
            "expired leaf certificate; renew and migrate".into(),
        );
    }
    if hybrid {
        let mut notes = Vec::new();
        if tls12 {
            notes.push("TLS 1.2 still enabled");
        }
        if leaf == Classification::Classical {
            notes.push("classical certificate chain");
        }
        if notes.is_empty() {
            (
                Classification::Hybrid,
                Priority::Info,
                "hybrid X25519MLKEM768 key exchange supported; no action".into(),
            )
        } else {
            (
                Classification::Hybrid,
                Priority::Medium,
                format!(
                    "hybrid X25519MLKEM768 key exchange supported, but {}",
                    notes.join(" and ")
                ),
            )
        }
    } else if classical {
        let tls12_note = if tls12 { " and TLS 1.2 enabled" } else { "" };
        (
            Classification::Classical,
            Priority::High,
            format!(
                "classical key exchange only{tls12_note}; harvest-now-decrypt-later exposure, migrate first"
            ),
        )
    } else {
        // Only TLS 1.2 completed.
        (
            Classification::Classical,
            Priority::High,
            "TLS 1.2 only, no TLS 1.3; classical key exchange, migrate first".into(),
        )
    }
}

/// SAN-based hostname check, with single-label wildcard support.
/// `None` when the leaf carries no DNS SANs to check against.
fn hostname_matches(host: &str, leaf: &CertificateInfo) -> Option<bool> {
    if leaf.san_dns_names.is_empty() {
        return None;
    }
    let host = host.to_ascii_lowercase();
    Some(leaf.san_dns_names.iter().any(|name| {
        let name = name.to_ascii_lowercase();
        if let Some(suffix) = name.strip_prefix("*.") {
            host.split_once('.').is_some_and(|(_, rest)| rest == suffix)
        } else {
            name == host
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_endpoints() {
        let ep = TlsEndpoint::parse("example.com").unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("example.com", 443));
        let ep = TlsEndpoint::parse("example.com:8443").unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("example.com", 8443));
        let ep = TlsEndpoint::parse("[::1]:8443").unwrap();
        assert_eq!((ep.host.as_str(), ep.port), ("::1", 8443));
        assert_eq!(ep.label(), "[::1]:8443");
        assert!(TlsEndpoint::parse("").is_err());
        assert!(TlsEndpoint::parse("example.com:notaport").is_err());
    }
}
