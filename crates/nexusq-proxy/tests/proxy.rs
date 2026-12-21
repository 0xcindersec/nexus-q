//! Integration tests for nexusq-proxy (issue #238 acceptance criteria).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nexusq_proxy::config::{Limits, ProxyConfig};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, NamedGroup, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;

struct Fixture {
    dir: PathBuf,
    cert_der: CertificateDer<'static>,
}

fn fixture(name: &str) -> Fixture {
    let dir = std::env::temp_dir().join(format!("nexusq-proxy-test-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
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
    Fixture {
        cert_der: cert.der().clone(),
        dir,
    }
}

/// Echo upstream: replies 200 with the raw request it received as body.
async fn spawn_echo_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                // Read until header end (tests send no large bodies).
                loop {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    buf.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.write_all(&buf).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    addr
}

async fn spawn_proxy(fx: &Fixture, upstream: SocketAddr, hybrid_only: bool) -> SocketAddr {
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: upstream.to_string(),
        cert_path: fx.dir.join("cert.pem"),
        key_path: fx.dir.join("key.pem"),
        hybrid_only,
        pq_cert_path: None,
        pq_key_path: None,
        cert_mode: nexusq_proxy::tls::CertificateMode::Classical,
        log_peer_ip: false,
        allow_upstream: Vec::new(),
        limits: Limits::default(),
    };
    let listener = nexusq_proxy::proxy::bind(&config).await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(nexusq_proxy::serve(listener, config));
    addr
}

fn client_config(
    cert_der: &CertificateDer<'static>,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();
    let provider = CryptoProvider {
        kx_groups: groups,
        ..default_provider()
    };
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

/// Connect, send one request, return (negotiated group, raw response).
async fn request(
    addr: SocketAddr,
    config: Arc<ClientConfig>,
    raw: &str,
) -> std::io::Result<(Option<NamedGroup>, String)> {
    let connector = TlsConnector::from(config);
    let stream = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector.connect(name, stream).await?;
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name());
    tls.write_all(raw.as_bytes()).await?;
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut response))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read"))??;
    Ok((group, String::from_utf8_lossy(&response).into_owned()))
}

#[tokio::test]
async fn hybrid_client_negotiates_x25519mlkem768_and_reaches_upstream() {
    let fx = fixture("hybrid");
    let upstream = spawn_echo_upstream().await;
    let addr = spawn_proxy(&fx, upstream, false).await;
    let config = client_config(&fx.cert_der, vec![kx_group::X25519MLKEM768]);
    let (group, response) = request(
        addr,
        config,
        "GET /hello HTTP/1.1\r\nHost: example.test\r\n\r\n",
    )
    .await
    .unwrap();
    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.contains("GET /hello HTTP/1.1"), "{response}");
    assert!(response.contains("X-Forwarded-Proto: https"), "{response}");
}

#[tokio::test]
async fn classical_client_works_in_normal_mode() {
    let fx = fixture("classical");
    let upstream = spawn_echo_upstream().await;
    let addr = spawn_proxy(&fx, upstream, false).await;
    let config = client_config(&fx.cert_der, vec![kx_group::X25519]);
    let (group, response) = request(addr, config, "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(group, Some(NamedGroup::X25519));
    assert!(response.contains("200 OK"), "{response}");
}

#[tokio::test]
async fn classical_client_is_rejected_with_hybrid_only() {
    let fx = fixture("hybrid-only");
    let upstream = spawn_echo_upstream().await;
    let addr = spawn_proxy(&fx, upstream, true).await;
    let config = client_config(&fx.cert_der, vec![kx_group::X25519]);
    let result = request(addr, config, "GET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
    assert!(result.is_err(), "classical client must fail closed");
    // And a hybrid client still succeeds against the same proxy.
    let config = client_config(&fx.cert_der, vec![kx_group::X25519MLKEM768]);
    let (group, response) = request(addr, config, "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    assert!(response.contains("200 OK"), "{response}");
}

#[tokio::test]
async fn spoofed_forwarded_headers_are_rebuilt() {
    let fx = fixture("xff");
    let upstream = spawn_echo_upstream().await;
    let addr = spawn_proxy(&fx, upstream, false).await;
    let config = client_config(&fx.cert_der, vec![kx_group::X25519MLKEM768]);
    let (_, response) = request(
        addr,
        config,
        "GET / HTTP/1.1\r\nHost: example.test\r\n\
         X-Forwarded-For: 6.6.6.6\r\nX-Forwarded-Proto: http\r\n\
         Forwarded: for=6.6.6.6\r\nConnection: keep-alive, X-Evil\r\nX-Evil: 1\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(!response.contains("6.6.6.6"), "{response}");
    assert!(
        response.contains("X-Forwarded-For: 127.0.0.1"),
        "{response}"
    );
    assert!(response.contains("X-Forwarded-Proto: https"), "{response}");
    assert!(
        response.contains("X-Forwarded-Host: example.test"),
        "{response}"
    );
    assert!(!response.contains("X-Evil"), "{response}");
}

#[tokio::test]
async fn public_upstream_is_refused_at_startup() {
    let fx = fixture("ssrf");
    let config = ProxyConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        upstream: "8.8.8.8:80".to_string(),
        cert_path: fx.dir.join("cert.pem"),
        key_path: fx.dir.join("key.pem"),
        hybrid_only: false,
        pq_cert_path: None,
        pq_key_path: None,
        cert_mode: nexusq_proxy::tls::CertificateMode::Classical,
        log_peer_ip: false,
        allow_upstream: Vec::new(),
        limits: Limits::default(),
    };
    assert!(nexusq_proxy::proxy::bind(&config).await.is_err());
}

#[tokio::test]
async fn dead_upstream_returns_502_without_internal_detail() {
    let fx = fixture("dead");
    // Bind then drop to get a definitely-closed loopback port.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = listener.local_addr().unwrap();
    drop(listener);
    let addr = spawn_proxy(&fx, dead, false).await;
    let config = client_config(&fx.cert_der, vec![kx_group::X25519MLKEM768]);
    let (_, response) = request(addr, config, "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
        .await
        .unwrap();
    assert!(response.contains("502 Bad Gateway"), "{response}");
    assert!(!response.contains(&dead.to_string()), "{response}");
}
