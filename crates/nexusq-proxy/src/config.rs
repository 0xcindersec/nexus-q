//! Proxy configuration and explicit resource limits.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use crate::tls::CertificateMode;
use crate::upstream::Cidr;

/// Explicit limits. Every bound is deliberate and documented in
/// `docs/PROXY.md`; exceeding one fails the request, never truncates it
/// silently.
#[derive(Clone, Debug)]
pub struct Limits {
    /// Max request/response header block size in bytes (64 KiB).
    pub max_header_bytes: usize,
    /// Max number of headers per message.
    pub max_headers: usize,
    /// Max request/response body size in bytes (10 MiB). Bodies are
    /// buffered; v1 does not stream.
    pub max_body_bytes: usize,
    /// TLS handshake timeout.
    pub handshake_timeout: Duration,
    /// Time to read a complete client request.
    pub request_timeout: Duration,
    /// Upstream DNS resolution + TCP connect timeout (whole
    /// operation bounded; expiry maps to 504).
    pub upstream_connect_timeout: Duration,
    /// Time to read a complete upstream response.
    pub upstream_timeout: Duration,
    /// Time to write a response (or error) to the client, and the
    /// rendered request to the upstream. Bounds slow-client /
    /// slow-upstream stalls so tasks and permits are always released.
    pub write_timeout: Duration,
    /// Max simultaneous client connections; excess connections are
    /// accepted and immediately closed.
    pub max_connections: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 64 * 1024,
            max_headers: 100,
            max_body_bytes: 10 * 1024 * 1024,
            handshake_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            upstream_connect_timeout: Duration::from_secs(5),
            upstream_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            max_connections: 1024,
        }
    }
}

/// Operator configuration. The upstream is fixed here; clients cannot
/// influence the destination in any way.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    /// Address to listen on for TLS connections.
    pub listen: SocketAddr,
    /// Fixed upstream `host:port` (plain HTTP/1.1). The host may be a
    /// name; every resolved address is validated before connecting.
    pub upstream: String,
    /// Operator-supplied certificate chain PEM.
    pub cert_path: PathBuf,
    /// Operator-supplied private key PEM. Never logged.
    pub key_path: PathBuf,
    /// Log the full client IP per connection. Default `false`:
    /// connection logs carry only a connection ID, the negotiated TLS
    /// group and its `hybrid-pqc`/`classical` classification. Enabling
    /// this records personal data (client IPs) in logs; see
    /// `docs/PROXY.md` for the privacy implications.
    pub log_peer_ip: bool,
    /// Fail-closed hybrid-only mode: only `X25519MLKEM768` is offered,
    /// so a client that cannot negotiate it cannot connect. There is
    /// no silent classical fallback in this mode.
    pub hybrid_only: bool,
    /// Optional RFC 9763 related ML-DSA certificate chain PEM for
    /// dual-certificate mode (issue #243). Requires `pq_key_path`.
    pub pq_cert_path: Option<PathBuf>,
    /// Private key PEM for `pq_cert_path`. Never logged.
    pub pq_key_path: Option<PathBuf>,
    /// Certificate selection mode; classical by default.
    pub cert_mode: CertificateMode,
    /// Optional restriction of upstream destinations to these CIDRs.
    /// Empty: any loopback/RFC 1918/unique-local address. Non-empty:
    /// only covered loopback/private addresses. Forbidden categories
    /// (public, link-local, multicast, broadcast, unspecified,
    /// metadata) are refused regardless of this list.
    pub allow_upstream: Vec<Cidr>,
    /// Resource limits.
    pub limits: Limits,
}
