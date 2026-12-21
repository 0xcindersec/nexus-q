//! Integration tests for the classical-cryptography inventory.
//!
//! Fixtures are generated at test time (rcgen for classical
//! certificates and keys, nexusq-x509 for an ML-DSA certificate, a
//! local rustls server for TLS probing). No external network, no
//! fixture files with real key material.

use std::{
    fs, io,
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use nexusq_inventory::{
    Classification, Detail, InventoryOptions, Priority, TlsEndpoint, run_inventory,
};

fn write(dir: &Path, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, contents).unwrap();
    path
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        BASE64.encode(der)
    )
}

fn self_signed(
    alg: &'static rcgen::SignatureAlgorithm,
    cn: &str,
) -> (rcgen::Certificate, rcgen::KeyPair) {
    let key_pair = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, cn);
    let cert = params.self_signed(&key_pair).unwrap();
    (cert, key_pair)
}

fn ml_dsa65_cert_pem() -> String {
    use core::str::FromStr as _;
    use nexusq_x509::{
        certificate_to_pem, issue_self_signed_ml_dsa65_root,
        ml_dsa::{Generate as _, MlDsa65, SigningKey},
        validity_for,
        x509_cert::{name::Name, serial_number::SerialNumber},
    };
    let signer = SigningKey::<MlDsa65>::generate();
    let subject = Name::from_str("CN=Inventory Test Root,O=NexusQ,C=US").unwrap();
    let validity = validity_for(Duration::from_secs(365 * 24 * 60 * 60)).unwrap();
    let cert =
        issue_self_signed_ml_dsa65_root(subject, SerialNumber::from(7u32), validity, &signer)
            .unwrap();
    certificate_to_pem(&cert).unwrap()
}

/// Synthetic encrypted PKCS#8 outer structure:
/// `SEQUENCE { SEQUENCE { OID PBES2, NULL }, OCTET STRING }`.
/// The scanner reads only the outer structure, so no real encrypted
/// key is needed to test the classification.
fn encrypted_pkcs8_der() -> Vec<u8> {
    vec![
        0x30, 0x12, // SEQUENCE, 18 bytes
        0x30, 0x0b, //   SEQUENCE, 11 bytes
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d, // OID PBES2
        0x05, 0x00, //   NULL
        0x04, 0x04, 0x01, 0x02, 0x03, 0x04, // OCTET STRING (ciphertext stand-in)
    ]
}

/// Synthetic SEC1 outer structure with a P-256 curve parameter. The
/// private octet string is filler; the scanner must never decode it,
/// and therefore does not read the curve parameter after it.
fn sec1_p256_der() -> Vec<u8> {
    let mut der = vec![0x30, 0x31]; // SEQUENCE, 49 bytes
    der.extend_from_slice(&[0x02, 0x01, 0x01]); // INTEGER 1
    der.extend_from_slice(&[0x04, 0x20]); // OCTET STRING, 32 bytes
    der.extend_from_slice(&[0xaa; 32]); // private stand-in, never read
    der.extend_from_slice(&[0xa0, 0x0a]); // [0], 10 bytes
    der.extend_from_slice(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]); // P-256
    der
}

/// Synthetic OpenSSH private key outer structure (encrypted Ed25519).
fn openssh_ed25519() -> Vec<u8> {
    fn ssh_string(out: &mut Vec<u8>, value: &[u8]) {
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_be_bytes());
        out.extend_from_slice(value);
    }
    let mut blob = Vec::new();
    ssh_string(&mut blob, b"ssh-ed25519");
    ssh_string(&mut blob, &[7u8; 32]);

    let mut out = b"openssh-key-v1\0".to_vec();
    ssh_string(&mut out, b"aes256-ctr");
    ssh_string(&mut out, b"bcrypt");
    ssh_string(&mut out, b"");
    out.extend_from_slice(&1u32.to_be_bytes());
    ssh_string(&mut out, &blob);
    out
}

#[test]
fn disk_scan_classifies_certs_and_keys() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let (ec_cert, ec_key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "ec-test");
    write(root, "ec.crt", ec_cert.pem());
    write(root, "ec.key", ec_key.serialize_pem());

    let (rsa_cert, _rsa_key) = self_signed(&rcgen::PKCS_RSA_SHA256, "rsa-test");
    write(root, "rsa.crt", rsa_cert.pem());

    // Expired certificate.
    let expired_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.not_before = time::OffsetDateTime::now_utc() - time::Duration::days(365);
    params.not_after = time::OffsetDateTime::now_utc() - time::Duration::days(1);
    let expired = params.self_signed(&expired_key).unwrap();
    write(root, "expired.crt", expired.pem());

    write(root, "ml-dsa.crt", ml_dsa65_cert_pem());
    write(root, "encrypted.der", encrypted_pkcs8_der());
    write(root, "sec1.key", pem("EC PRIVATE KEY", &sec1_p256_der()));
    write(
        root,
        "traditional.key",
        pem("RSA PRIVATE KEY", &[0x30, 0x03, 0x02, 0x01, 0x00]),
    );
    write(root, "id_ed25519", openssh_ed25519());
    write(root, "bundle.p12", b"not opened");
    write(root, "garbage.der", [0x30, 0x03, 0x02, 0x01, 0x05]);
    write(root, "notes.txt", b"nothing cryptographic here");

    let report = run_inventory(&InventoryOptions {
        paths: vec![root.to_path_buf()],
        ..InventoryOptions::default()
    })
    .unwrap();

    let by_detail = |kind: &str| {
        report
            .findings
            .iter()
            .filter(|f| {
                matches!(
                    (&f.detail, kind),
                    (Detail::Certificate(_), "cert")
                        | (Detail::PrivateKey(_), "key")
                        | (Detail::Container { .. }, "container")
                        | (Detail::Unparsed { .. }, "unparsed")
                )
            })
            .count()
    };
    assert_eq!(by_detail("cert"), 4, "ec, rsa, expired, ml-dsa");
    assert_eq!(
        by_detail("key"),
        5,
        "ec pkcs8, encrypted, sec1, pkcs1, openssh"
    );
    assert_eq!(by_detail("container"), 1);
    assert_eq!(by_detail("unparsed"), 1);

    // ML-DSA certificate is post-quantum; the rest classical.
    let ml_dsa = report
        .findings
        .iter()
        .find(|f| matches!(&f.detail, Detail::Certificate(info) if info.public_key_algorithm == "ML-DSA-65"))
        .expect("ML-DSA finding");
    assert_eq!(ml_dsa.classification, Classification::PostQuantum);
    assert_eq!(ml_dsa.priority, Priority::Info);

    // Expired certificate is high priority and sorts first.
    assert_eq!(report.findings[0].priority, Priority::High);
    assert!(report.findings[0].reason.contains("expired"));

    // RSA certificate reports its size; the traditional RSA key does
    // not (size lives inside the private structure, never accessed).
    let rsa_cert_finding = report
        .findings
        .iter()
        .find(|f| matches!(&f.detail, Detail::Certificate(info) if info.public_key_algorithm.starts_with("RSA-")))
        .expect("RSA cert finding");
    assert!(matches!(
        rsa_cert_finding.classification,
        Classification::Classical
    ));
    let pkcs1 = report
        .findings
        .iter()
        .find(|f| matches!(&f.detail, Detail::PrivateKey(info) if info.format == "PKCS#1"))
        .expect("PKCS#1 finding");
    assert!(matches!(&pkcs1.detail, Detail::PrivateKey(info) if info.algorithm == "RSA"));

    // SEC1 curve sits after the private component; reaching it
    // would require decoding base64 groups that contain private
    // bytes, so under the no-private-material guarantee it is not
    // read. Classification is unaffected.
    let sec1 = report
        .findings
        .iter()
        .find(|f| matches!(&f.detail, Detail::PrivateKey(info) if info.format == "SEC1"))
        .expect("SEC1 finding");
    assert!(
        matches!(&sec1.detail, Detail::PrivateKey(info) if info.algorithm == "ECDSA (curve not declared)")
    );
    assert_eq!(sec1.classification, Classification::Classical);

    // Encrypted keys are flagged encrypted; algorithm unknown for
    // encrypted PKCS#8, known for OpenSSH.
    let encrypted = report
        .findings
        .iter()
        .find(
            |f| matches!(&f.detail, Detail::PrivateKey(info) if info.format == "encrypted PKCS#8"),
        )
        .expect("encrypted PKCS#8 finding");
    assert!(matches!(&encrypted.detail, Detail::PrivateKey(info) if info.encrypted));
    assert_eq!(encrypted.classification, Classification::Unknown);
    let openssh = report
        .findings
        .iter()
        .find(|f| matches!(&f.detail, Detail::PrivateKey(info) if info.format == "OpenSSH"))
        .expect("OpenSSH finding");
    assert!(
        matches!(&openssh.detail, Detail::PrivateKey(info) if info.algorithm == "Ed25519" && info.encrypted)
    );

    assert_eq!(report.summary.classical, 7);
    assert_eq!(report.summary.post_quantum, 1);
    assert_eq!(report.summary.unknown, 3);
}

#[test]
fn private_key_material_never_in_report() {
    let dir = tempfile::tempdir().unwrap();
    let (_cert, key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "secret-test");
    let key_pem = key.serialize_pem();
    write(dir.path(), "secret.key", &key_pem);

    let report = run_inventory(&InventoryOptions {
        paths: vec![dir.path().to_path_buf()],
        ..InventoryOptions::default()
    })
    .unwrap();
    let json = serde_json::to_string(&report).unwrap();
    // No base64 line of the key body may appear anywhere in the report.
    for line in key_pem.lines().filter(|l| l.len() > 20) {
        assert!(!json.contains(line), "key material leaked into report");
    }
    assert_eq!(report.findings.len(), 1);
}

#[test]
fn no_keys_suppresses_key_findings() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "no-keys-test");
    write(dir.path(), "cert.pem", cert.pem());
    write(dir.path(), "key.pem", key.serialize_pem());

    let report = run_inventory(&InventoryOptions {
        paths: vec![dir.path().to_path_buf()],
        include_private_keys: false,
        ..InventoryOptions::default()
    })
    .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert!(matches!(report.findings[0].detail, Detail::Certificate(_)));
}

#[test]
fn redacted_report_hides_paths_and_names() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, _key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "very-secret-name");
    write(dir.path(), "server.crt", cert.pem());

    let report = run_inventory(&InventoryOptions {
        paths: vec![dir.path().to_path_buf()],
        redact: true,
        ..InventoryOptions::default()
    })
    .unwrap();
    let json = serde_json::to_string(&report).unwrap();
    assert!(!json.contains("very-secret-name"));
    assert!(!json.contains(&dir.path().display().to_string()));
    assert!(json.contains("<redacted>.crt"));
    assert!(report.redacted);
}

// --- TLS probing against a local rustls server ------------------------------

fn spawn_tls_server(
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> u16 {
    let (cert, key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "localhost");
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(
        rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
    );
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        // The probe makes three attempts; serve each, tolerating the
        // ones whose handshake is expected to fail.
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(mut conn) = rustls::ServerConnection::new(config.clone()) else {
                continue;
            };
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    break;
                }
            }
            // Drain briefly so the client sees a clean close.
            let _ = conn.complete_io(&mut stream);
        }
    });
    port
}

fn probe(port: u16) -> nexusq_inventory::Finding {
    let report = run_inventory(&InventoryOptions {
        tls_endpoints: vec![TlsEndpoint {
            host: "localhost".into(),
            port,
        }],
        timeout: Duration::from_secs(5),
        ..InventoryOptions::default()
    })
    .unwrap();
    assert_eq!(report.findings.len(), 1);
    report.findings.into_iter().next().unwrap()
}

#[test]
fn tls_probe_hybrid_server() {
    use rustls::crypto::aws_lc_rs::kx_group;
    let port = spawn_tls_server(
        vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        &[&rustls::version::TLS13],
    );
    let finding = probe(port);
    let Detail::TlsEndpoint(info) = &finding.detail else {
        panic!("expected TLS endpoint finding");
    };
    assert!(info.reachable);
    assert_eq!(info.hybrid_key_exchange_supported, Some(true));
    assert_eq!(info.classical_tls13_supported, Some(true));
    assert_eq!(info.tls12_supported, Some(false));
    assert_eq!(info.negotiated_version.as_deref(), Some("tls1.3"));
    assert_eq!(info.chain.len(), 1);
    assert_eq!(info.chain[0].public_key_algorithm, "ECDSA P-256");
    let trust = info.trust.as_ref().expect("trust facts");
    assert_eq!(trust.hostname_matches, Some(true));
    assert_eq!(trust.handshake_signature_verified, Some(true));
    assert_eq!(trust.validation, "not_evaluated");
    // Hybrid key exchange, but a classical certificate chain.
    assert_eq!(finding.classification, Classification::Hybrid);
    assert_eq!(finding.priority, Priority::Medium);
}

#[test]
fn tls_probe_classical_server() {
    use rustls::crypto::aws_lc_rs::kx_group;
    let port = spawn_tls_server(
        vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    );
    let finding = probe(port);
    let Detail::TlsEndpoint(info) = &finding.detail else {
        panic!("expected TLS endpoint finding");
    };
    assert!(info.reachable);
    assert_eq!(info.hybrid_key_exchange_supported, Some(false));
    assert_eq!(info.classical_tls13_supported, Some(true));
    assert_eq!(info.tls12_supported, Some(true));
    assert_eq!(finding.classification, Classification::Classical);
    assert_eq!(finding.priority, Priority::High);
    assert!(finding.reason.contains("harvest-now-decrypt-later"));
}

#[test]
fn tls_probe_unreachable_endpoint() {
    // Bind then drop to get a port nothing listens on.
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let finding = probe(port);
    let Detail::TlsEndpoint(info) = &finding.detail else {
        panic!("expected TLS endpoint finding");
    };
    assert!(!info.reachable);
    assert_eq!(finding.classification, Classification::Unknown);
    assert_eq!(finding.priority, Priority::Low);
    let _ = io::stdout();
}

/// A server that presents one certificate but signs the handshake
/// with a different key: negotiation succeeds, proof of possession
/// does not verify. The probe must record the observation without
/// reporting any configuration as supported.
#[test]
fn tls_probe_invalid_handshake_signature() {
    use rustls::crypto::aws_lc_rs::kx_group;

    #[derive(Debug)]
    struct MismatchedResolver(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for MismatchedResolver {
        fn resolve(
            &self,
            _client_hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    let (cert, _key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "localhost");
    let (_other_cert, other_key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "localhost");
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(rustls::pki_types::PrivatePkcs8KeyDer::from(
            other_key.serialize_der(),
        )),
    )
    .unwrap();
    let certified = Arc::new(rustls::sign::CertifiedKey::new(vec![cert_der], signing_key));

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(MismatchedResolver(certified)));
    let config = Arc::new(config);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
            let Ok(mut conn) = rustls::ServerConnection::new(config.clone()) else {
                continue;
            };
            while conn.is_handshaking() {
                if conn.complete_io(&mut stream).is_err() {
                    break;
                }
            }
        }
    });

    let finding = probe(port);
    let Detail::TlsEndpoint(info) = &finding.detail else {
        panic!("expected TLS endpoint finding");
    };
    // The endpoint was reachable and presented a chain, but no
    // handshake is valid, so nothing is reported as supported or
    // negotiated.
    assert!(info.reachable);
    assert_eq!(info.hybrid_key_exchange_supported, Some(false));
    assert_eq!(info.classical_tls13_supported, Some(false));
    assert_eq!(info.tls12_supported, Some(false));
    assert_eq!(info.negotiated_version, None);
    assert_eq!(info.chain.len(), 1);
    let trust = info.trust.as_ref().expect("trust facts");
    assert_eq!(trust.handshake_signature_verified, Some(false));
    assert_eq!(
        info.error.as_deref(),
        Some("handshake signature did not verify")
    );
    assert_eq!(finding.classification, Classification::Unknown);
    assert_eq!(finding.priority, Priority::High);
    assert!(finding.reason.contains("did not verify"));
}

/// Bounded decoding proof: a PKCS#8 PEM whose base64 is corrupted
/// after the algorithm identifier still classifies, because the
/// private component region is never decoded. A full decode of this
/// block would fail.
#[test]
fn pkcs8_classifies_without_decoding_private_component() {
    let dir = tempfile::tempdir().unwrap();
    let (_cert, key) = self_signed(&rcgen::PKCS_ECDSA_P256_SHA256, "bounded-test");
    let pem = key.serialize_pem();
    let b64: String = pem
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    // EC P-256 PKCS#8 metadata (version + algorithm identifier with
    // curve parameter) is the first 27 DER bytes = 36 base64 chars.
    // Corrupt the group right after it, keeping the encoded length:
    // a full decode would fail, bounded metadata decoding must not.
    let mut corrupted_b64 = b64.clone();
    corrupted_b64.replace_range(36..40, "====");
    let corrupted =
        format!("-----BEGIN PRIVATE KEY-----\n{corrupted_b64}\n-----END PRIVATE KEY-----\n");
    write(dir.path(), "key.pem", corrupted);

    let report = run_inventory(&InventoryOptions {
        paths: vec![dir.path().to_path_buf()],
        ..InventoryOptions::default()
    })
    .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert!(matches!(
        &report.findings[0].detail,
        Detail::PrivateKey(info) if info.algorithm == "ECDSA P-256" && info.format == "PKCS#8"
    ));
    assert_eq!(report.findings[0].classification, Classification::Classical);
}

/// OpenSSH keys in PEM form go through bounded decoding too: only
/// the header and public-blob algorithm name are decoded.
#[test]
fn openssh_pem_classifies_from_metadata_prefix() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "id_ed25519.pem",
        pem("OPENSSH PRIVATE KEY", &openssh_ed25519()),
    );

    let report = run_inventory(&InventoryOptions {
        paths: vec![dir.path().to_path_buf()],
        ..InventoryOptions::default()
    })
    .unwrap();
    assert_eq!(report.findings.len(), 1);
    assert!(matches!(
        &report.findings[0].detail,
        Detail::PrivateKey(info) if info.algorithm == "Ed25519" && info.encrypted
    ));
}
