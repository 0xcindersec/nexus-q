//! `nexusq-proxy` binary: hybrid TLS 1.3 reverse proxy (issue #238).
//! See `docs/PROXY.md`.

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use nexusq_proxy::config::{Limits, ProxyConfig};
use nexusq_proxy::upstream::Cidr;

/// Post-quantum hybrid TLS 1.3 reverse proxy. Terminates TLS with
/// X25519MLKEM768 preferred and forwards HTTP/1.1 to a fixed
/// loopback/private upstream (e.g. nginx).
#[derive(Parser, Debug)]
#[command(name = "nexusq-proxy", version, about)]
struct Args {
    /// Address to listen on for TLS connections.
    #[arg(long, env = "NEXUSQ_PROXY_LISTEN", default_value = "0.0.0.0:8443")]
    listen: SocketAddr,

    /// Fixed upstream host:port serving plain HTTP/1.1. Must resolve
    /// exclusively to loopback/private addresses.
    #[arg(long, env = "NEXUSQ_PROXY_UPSTREAM", default_value = "127.0.0.1:8080")]
    upstream: String,

    /// Certificate chain PEM (operator-supplied; no ACME in v1).
    #[arg(long, env = "NEXUSQ_PROXY_CERT")]
    cert: PathBuf,

    /// Private key PEM. On Unix its mode must be exactly 0400 or 0600.
    #[arg(long, env = "NEXUSQ_PROXY_KEY")]
    key: PathBuf,

    /// Fail-closed: offer only X25519MLKEM768. Clients that cannot
    /// negotiate the hybrid group cannot connect; no classical
    /// fallback, silent or otherwise.
    #[arg(long, env = "NEXUSQ_PROXY_HYBRID_ONLY")]
    hybrid_only: bool,

    /// RFC 9763 related ML-DSA certificate chain PEM (dual mode).
    #[arg(long = "pq-cert", env = "NEXUSQ_PROXY_PQ_CERT")]
    pq_cert: Option<PathBuf>,

    /// Private key PEM for --pq-cert. Mode must be exactly 0400 or 0600.
    #[arg(long = "pq-key", env = "NEXUSQ_PROXY_PQ_KEY")]
    pq_key: Option<PathBuf>,

    /// Certificate mode: classical, dual-prefer-pq or dual-pq-only.
    /// Defaults to dual-prefer-pq when --pq-cert/--pq-key are set.
    #[arg(long = "cert-mode", env = "NEXUSQ_PROXY_CERT_MODE")]
    cert_mode: Option<String>,

    /// Log the full client IP per connection. Off by default: logs
    /// then contain only connection ID, TLS group and classification.
    /// Client IPs are personal data; enable only if you need them and
    /// your log retention/privacy policy covers it.
    #[arg(long = "log-peer-ip", env = "NEXUSQ_PROXY_LOG_PEER_IP")]
    log_peer_ip: bool,

    /// Restrict upstream destinations to these CIDRs (repeatable).
    /// Only loopback/private destinations can ever be allowed: public,
    /// link-local, multicast, broadcast, unspecified and metadata
    /// addresses are always refused, even if listed here.
    #[arg(long = "allow-upstream", env = "NEXUSQ_PROXY_ALLOW_UPSTREAM")]
    allow_upstream: Vec<Cidr>,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    let args = Args::parse();
    let config = ProxyConfig {
        listen: args.listen,
        upstream: args.upstream,
        cert_path: args.cert,
        key_path: args.key,
        hybrid_only: args.hybrid_only,
        cert_mode: match &args.cert_mode {
            Some(value) => nexusq_proxy::tls::CertificateMode::parse(value).unwrap_or_else(|| {
                eprintln!(
                    "nexusq-proxy: --cert-mode must be classical, dual-prefer-pq or dual-pq-only"
                );
                std::process::exit(2);
            }),
            None if args.pq_cert.is_some() => nexusq_proxy::tls::CertificateMode::DualPreferPq,
            None => nexusq_proxy::tls::CertificateMode::Classical,
        },
        pq_cert_path: args.pq_cert,
        pq_key_path: args.pq_key,
        log_peer_ip: args.log_peer_ip,
        allow_upstream: args.allow_upstream,
        limits: Limits::default(),
    };
    match nexusq_proxy::run(config).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("nexusq-proxy: {err}");
            std::process::ExitCode::FAILURE
        }
    }
}
