//! Accept loop and per-connection forwarding.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncWriteExt, split};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::config::ProxyConfig;
use crate::http::{self, HttpError, Message};
use crate::{tls, upstream};

#[derive(Debug, thiserror::Error)]
pub enum ProxyError {
    #[error(transparent)]
    Tls(#[from] tls::TlsError),
    #[error(transparent)]
    Upstream(#[from] upstream::UpstreamError),
    #[error("cannot bind {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// One connection log line. Privacy by default: connection ID, TLS
/// group and classification only. The full client IP is included
/// only when the operator explicitly opted in (`--log-peer-ip`);
/// client IPs are personal data. Kept as a pure function so both
/// behaviours are unit-tested without capturing log output.
pub fn connection_log_line(
    conn_id: u64,
    class: &str,
    group: &str,
    peer: SocketAddr,
    log_peer_ip: bool,
) -> String {
    if log_peer_ip {
        format!("conn={conn_id} class={class} group={group} peer={peer} TLS connection established")
    } else {
        format!("conn={conn_id} class={class} group={group} TLS connection established")
    }
}

fn load_tls(config: &ProxyConfig) -> Result<std::sync::Arc<rustls::ServerConfig>, ProxyError> {
    match (&config.pq_cert_path, &config.pq_key_path) {
        (Some(pq_cert), Some(pq_key)) => Ok(tls::load_dual_tls_config(
            &config.cert_path,
            &config.key_path,
            pq_cert,
            pq_key,
            config.hybrid_only,
            config.cert_mode,
        )?),
        (None, None) => {
            if config.cert_mode != tls::CertificateMode::Classical {
                return Err(tls::TlsError::InvalidDualPair(
                    "dual certificate mode requires --pq-cert and --pq-key".into(),
                )
                .into());
            }
            Ok(tls::load_tls_config(
                &config.cert_path,
                &config.key_path,
                config.hybrid_only,
            )?)
        }
        _ => Err(tls::TlsError::InvalidDualPair(
            "--pq-cert and --pq-key must be set together".into(),
        )
        .into()),
    }
}

/// Validate configuration (TLS material loads, upstream resolves to
/// allowed addresses only) and serve until the listener fails.
/// Validation happens before binding so misconfiguration fails fast.
pub async fn run(config: ProxyConfig) -> Result<(), ProxyError> {
    let listener = bind(&config).await?;
    tracing::info!(
        listen = %config.listen,
        upstream = %config.upstream,
        hybrid_only = config.hybrid_only,
        "nexusq-proxy listening (TLS 1.3, hybrid X25519MLKEM768 preferred)"
    );
    serve(listener, config).await
}

/// Load TLS config, validate the upstream, and bind the listener.
pub async fn bind(config: &ProxyConfig) -> Result<TcpListener, ProxyError> {
    // Fail fast: cert/key must load and the upstream must resolve
    // exclusively to allowed addresses before we accept anyone.
    load_tls(config)?;
    upstream::resolve_validated(
        &config.upstream,
        &config.allow_upstream,
        config.limits.upstream_connect_timeout,
    )
    .await?;
    TcpListener::bind(config.listen)
        .await
        .map_err(|source| ProxyError::Bind {
            addr: config.listen,
            source,
        })
}

/// Serve on an already-bound listener (used by tests with port 0).
pub async fn serve(listener: TcpListener, config: ProxyConfig) -> Result<(), ProxyError> {
    let tls_config = load_tls(&config)?;
    let acceptor = TlsAcceptor::from(tls_config);
    let config = Arc::new(config);
    let permits = Arc::new(Semaphore::new(config.limits.max_connections));
    let next_conn_id = Arc::new(AtomicU64::new(1));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                // Transient accept errors (e.g. EMFILE) must not kill
                // the proxy; back off briefly and keep serving.
                tracing::warn!(error = %err, "accept failed; retrying");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            }
        };
        let conn_id = next_conn_id.fetch_add(1, Ordering::Relaxed);
        let permit = match permits.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                tracing::warn!(conn = conn_id, "connection limit reached; closing");
                drop(stream);
                continue;
            }
        };
        let acceptor = acceptor.clone();
        let config = config.clone();
        tokio::spawn(async move {
            let _permit = permit;
            handle_connection(conn_id, stream, peer, acceptor, config).await;
        });
    }
}

async fn handle_connection(
    conn_id: u64,
    stream: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    config: Arc<ProxyConfig>,
) {
    let limits = &config.limits;
    let tls_stream =
        match tokio::time::timeout(limits.handshake_timeout, acceptor.accept(stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                // Includes --hybrid-only rejection of classical clients.
                if config.log_peer_ip {
                    tracing::info!(conn = conn_id, %peer, error = %err, "TLS handshake failed");
                } else {
                    tracing::info!(conn = conn_id, error = %err, "TLS handshake failed");
                }
                return;
            }
            Err(_) => {
                if config.log_peer_ip {
                    tracing::info!(conn = conn_id, %peer, "TLS handshake timed out");
                } else {
                    tracing::info!(conn = conn_id, "TLS handshake timed out");
                }
                return;
            }
        };
    let group = tls_stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name());
    let (class, group_name) = match group {
        Some(group) => (tls::classify(group), format!("{group:?}")),
        None => ("classical", "unknown".to_string()),
    };
    tracing::info!(
        "{}",
        connection_log_line(conn_id, class, &group_name, peer, config.log_peer_ip)
    );

    let (mut reader, mut writer) = split(tls_stream);
    let request = match tokio::time::timeout(
        limits.request_timeout,
        http::read_request(&mut reader, Some(&mut writer), limits),
    )
    .await
    {
        Ok(Ok(request)) => request,
        Ok(Err(err)) => {
            let _ = write_error(&mut writer, err.status()).await;
            return;
        }
        Err(_) => {
            let _ = write_error(&mut writer, 408).await;
            return;
        }
    };

    // Writes are time-bounded too: a slow client must not hold the
    // task (and its connection permit) indefinitely.
    let _ = tokio::time::timeout(limits.write_timeout, async {
        match forward(&request, peer, &config).await {
            Ok(response) => {
                let _ = writer.write_all(&response).await;
            }
            Err(status) => {
                let _ = write_error(&mut writer, status).await;
            }
        }
        let _ = writer.shutdown().await;
    })
    .await;
}

/// Forward one request to the fixed upstream and render the response.
/// Errors map to a bare status code; no internal detail is leaked.
async fn forward(
    request: &Message,
    peer: SocketAddr,
    config: &ProxyConfig,
) -> Result<Vec<u8>, u16> {
    let limits = &config.limits;
    let mut upstream_stream = match upstream::connect(
        &config.upstream,
        &config.allow_upstream,
        limits.upstream_connect_timeout,
    )
    .await
    {
        Ok(stream) => stream,
        Err(upstream::UpstreamError::ConnectTimeout | upstream::UpstreamError::ResolveTimeout) => {
            return Err(504);
        }
        Err(err) => {
            tracing::warn!(error = %err, "upstream connect failed");
            return Err(502);
        }
    };

    let rendered = render_request(request, peer);
    match tokio::time::timeout(limits.write_timeout, upstream_stream.write_all(&rendered)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(502),
        Err(_) => return Err(504),
    }
    let method = request
        .start_line
        .split(' ')
        .next()
        .unwrap_or_default()
        .to_string();
    let (mut up_reader, _up_writer) = split(upstream_stream);
    let response = match tokio::time::timeout(
        limits.upstream_timeout,
        http::read_response(&mut up_reader, limits, &method),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "bad upstream response");
            return Err(502);
        }
        Err(_) => return Err(504),
    };
    Ok(render_response(&response, &method))
}

/// Rebuild the request for the upstream. Client headers are untrusted:
/// hop-by-hop and any client-supplied `X-Forwarded-*`/`Forwarded` are
/// discarded and reconstructed from the real connection.
fn render_request(request: &Message, peer: SocketAddr) -> Vec<u8> {
    let tokens = http::connection_tokens(request);
    // Host was validated during parsing; an invalid Host was already
    // rejected with 400 and never reaches here. The fallback covers
    // only HTTP/1.0 requests without a Host header.
    let host = request
        .header("host")
        .filter(|h| http::valid_host(h))
        .unwrap_or("localhost");
    let mut out = Vec::new();
    out.extend_from_slice(request.start_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(format!("Host: {host}\r\n").as_bytes());
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("content-length")
            || name.to_ascii_lowercase().starts_with("x-forwarded-")
            || name.eq_ignore_ascii_case("forwarded")
            || name.eq_ignore_ascii_case("expect")
            || http::is_hop_by_hop(name, &tokens)
        {
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("X-Forwarded-For: {}\r\n", peer.ip()).as_bytes());
    out.extend_from_slice(b"X-Forwarded-Proto: https\r\n");
    out.extend_from_slice(format!("X-Forwarded-Host: {host}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Length: {}\r\n", request.body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(&request.body);
    out
}

/// Rebuild the response for the client, stripping hop-by-hop headers.
fn render_response(response: &Message, request_method: &str) -> Vec<u8> {
    let tokens = http::connection_tokens(response);
    let status: u16 = response
        .start_line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(502);
    let no_body = request_method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304;
    let mut out = Vec::new();
    out.extend_from_slice(response.start_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in &response.headers {
        if name.eq_ignore_ascii_case("content-length") || http::is_hop_by_hop(name, &tokens) {
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    if !no_body {
        out.extend_from_slice(format!("Content-Length: {}\r\n", response.body.len()).as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    if !no_body {
        out.extend_from_slice(&response.body);
    }
    out
}

async fn write_error<W: AsyncWriteExt + Unpin>(writer: &mut W, status: u16) -> std::io::Result<()> {
    let reason = match status {
        400 => "Bad Request",
        408 => "Request Timeout",
        413 => "Content Too Large",
        417 => "Expectation Failed",
        431 => "Request Header Fields Too Large",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        504 => "Gateway Timeout",
        _ => "Error",
    };
    let body = format!("{status} {reason}\n");
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    writer.write_all(response.as_bytes()).await?;
    writer.shutdown().await
}

// Keep HttpError referenced for status mapping documentation.
#[allow(dead_code)]
fn _status_of(err: &HttpError) -> u16 {
    err.status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_line_omits_peer_ip_by_default() {
        let peer: SocketAddr = "203.0.113.7:51000".parse().unwrap();
        let line = connection_log_line(42, "hybrid-pqc", "X25519MLKEM768", peer, false);
        assert!(line.contains("conn=42"), "{line}");
        assert!(line.contains("class=hybrid-pqc"), "{line}");
        assert!(line.contains("group=X25519MLKEM768"), "{line}");
        assert!(
            !line.contains("203.0.113.7"),
            "IP leaked by default: {line}"
        );
        assert!(!line.contains("51000"), "port leaked by default: {line}");
    }

    #[test]
    fn log_line_includes_peer_ip_only_with_opt_in() {
        let peer: SocketAddr = "203.0.113.7:51000".parse().unwrap();
        let line = connection_log_line(42, "classical", "X25519", peer, true);
        assert!(line.contains("class=classical"), "{line}");
        assert!(line.contains("peer=203.0.113.7:51000"), "{line}");
    }
}
