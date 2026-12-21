//! Disk scan: certificates, keys and containers under explicit paths.
//!
//! Safety rules, per Manuel's decisions for issue #237:
//!
//! * Only paths the operator explicitly supplied are scanned. There is
//!   no default scan root and no full-disk walk.
//! * Private keys are classified by outer-structure metadata only:
//!   the PEM label and the algorithm identifier (plus the named curve
//!   for EC keys in PKCS#8, where it precedes the private component).
//!   The private component is never decoded, parsed, copied, logged
//!   or reported: PEM private blocks are read with bounded,
//!   incremental base64 decoding that stops before the private
//!   component, so the full private DER is never materialized.
//!   Buffers that may hold key material are zeroized on drop. RSA
//!   key size is therefore not reported from key files — it lives
//!   inside the private structure — and is read from the matching
//!   certificate instead.
//! * Encrypted containers (PKCS#12) are reported by format and never
//!   opened.
//! * Nothing is logged. Unreadable or skipped files are counted, not
//!   named. The report is the only output.

use std::{
    fs,
    path::{Path, PathBuf},
};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use x509_cert::der::{Decode, asn1::ObjectIdentifier};
use zeroize::Zeroizing;

use crate::{
    cert, classify,
    model::{Classification, Detail, Finding, Priority, PrivateKeyInfo, Source},
};

/// Largest file the scanner will read. Certificates, keys and PEM
/// bundles are far below this; anything larger is not key material we
/// should pull into memory.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
/// Recursion bound for directory walks.
const MAX_DEPTH: usize = 32;
/// Bound on files examined per run, so a huge tree cannot make the
/// scan unbounded.
const MAX_FILES: usize = 200_000;

/// Outcome of a disk scan.
pub(crate) struct DiskScan {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub files_skipped: usize,
}

/// Scan the given roots. A root may be a file or a directory.
/// `include_private_keys` false omits private keys entirely: private
/// PEM blocks are not even base64-decoded, and DER/OpenSSH key
/// structures are not examined.
pub(crate) fn scan_paths(roots: &[PathBuf], include_private_keys: bool, now_unix: i64) -> DiskScan {
    let mut scan = DiskScan {
        findings: Vec::new(),
        files_scanned: 0,
        files_skipped: 0,
    };
    for root in roots {
        scan_root(root, include_private_keys, now_unix, &mut scan);
    }
    scan
}

fn scan_root(root: &Path, include_private_keys: bool, now_unix: i64, scan: &mut DiskScan) {
    // An explicitly supplied root is followed even if it is a symlink:
    // the operator named it. Symlinks *inside* a tree are not followed.
    match fs::metadata(root) {
        Ok(meta) if meta.is_dir() => walk_dir(root, 0, include_private_keys, now_unix, scan),
        Ok(meta) if meta.is_file() => scan_file(root, include_private_keys, now_unix, scan),
        _ => scan.files_skipped += 1,
    }
}

fn walk_dir(
    dir: &Path,
    depth: usize,
    include_private_keys: bool,
    now_unix: i64,
    scan: &mut DiskScan,
) {
    if depth > MAX_DEPTH || scan.files_scanned + scan.files_skipped >= MAX_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        scan.files_skipped += 1;
        return;
    };
    // Deterministic order: reports should not depend on readdir order.
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if scan.files_scanned + scan.files_skipped >= MAX_FILES {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            scan.files_skipped += 1;
            continue;
        };
        if meta.file_type().is_symlink() {
            scan.files_skipped += 1;
        } else if meta.is_dir() {
            walk_dir(&path, depth + 1, include_private_keys, now_unix, scan);
        } else if meta.is_file() {
            scan_file(&path, include_private_keys, now_unix, scan);
        }
    }
}

fn scan_file(path: &Path, include_private_keys: bool, now_unix: i64, scan: &mut DiskScan) {
    let source = Source::Disk {
        path: path.display().to_string(),
    };
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    // PKCS#12 containers are reported by format and never opened.
    if matches!(ext.as_str(), "p12" | "pfx" | "pkcs12") {
        scan.files_scanned += 1;
        scan.findings.push(Finding {
            source,
            classification: Classification::Unknown,
            priority: Priority::Low,
            reason: "PKCS#12 container not opened; inventory its contents manually".into(),
            detail: Detail::Container {
                format: "PKCS#12".into(),
            },
        });
        return;
    }

    let Ok(meta) = fs::metadata(path) else {
        scan.files_skipped += 1;
        return;
    };
    if meta.len() > MAX_FILE_BYTES {
        if is_crypto_extension(&ext) {
            scan.files_scanned += 1;
            scan.findings.push(Finding {
                source,
                classification: Classification::Unknown,
                priority: Priority::Low,
                reason: "file too large to scan safely; review manually".into(),
                detail: Detail::Unparsed {
                    note: "exceeds scan size limit".into(),
                },
            });
        } else {
            scan.files_skipped += 1;
        }
        return;
    }

    let Ok(bytes) = fs::read(path) else {
        scan.files_skipped += 1;
        return;
    };
    // Any file we read might contain key material; zeroize on drop.
    let bytes = Zeroizing::new(bytes);
    scan.files_scanned += 1;

    let pem_blocks = extract_pem_blocks(&bytes, include_private_keys);
    if !pem_blocks.is_empty() {
        for block in &pem_blocks {
            if let Some(finding) =
                finding_for_pem_block(&source, block, include_private_keys, now_unix)
            {
                scan.findings.push(finding);
            }
        }
        return;
    }

    // No PEM: try DER, but only for plausible candidates (a DER
    // SEQUENCE within the size cap) to avoid parsing arbitrary data.
    if bytes.first() == Some(&0x30) {
        if let Ok(assessed) = cert::assess_certificate(&bytes, now_unix) {
            scan.findings.push(Finding {
                source,
                classification: assessed.classification,
                priority: assessed.priority,
                reason: assessed.reason,
                detail: Detail::Certificate(assessed.info),
            });
            return;
        }
        if include_private_keys && let Some(key) = parse_private_key_outer(&bytes) {
            scan.findings.push(key_finding(source, key));
            return;
        }
        if is_crypto_extension(&ext) {
            scan.findings.push(Finding {
                source,
                classification: Classification::Unknown,
                priority: Priority::Low,
                reason: "DER file with a cryptographic extension did not parse as a certificate or key; review manually".into(),
                detail: Detail::Unparsed {
                    note: "unrecognised DER structure".into(),
                },
            });
        }
    } else if include_private_keys && let Some(key) = parse_openssh_key(&bytes) {
        scan.findings.push(key_finding(source, key));
    }
}

fn is_crypto_extension(ext: &str) -> bool {
    matches!(
        ext,
        "pem" | "crt" | "cer" | "der" | "key" | "p12" | "pfx" | "pkcs12" | "p7b" | "p7c"
    )
}

/// PEM labels that carry private key material.
fn is_private_key_label(label: &str) -> bool {
    matches!(
        label,
        "PRIVATE KEY"
            | "ENCRYPTED PRIVATE KEY"
            | "RSA PRIVATE KEY"
            | "EC PRIVATE KEY"
            | "DSA PRIVATE KEY"
            | "OPENSSH PRIVATE KEY"
    )
}

/// One PEM block. Non-private blocks carry fully decoded DER (public
/// data). Private blocks carry only their base64 text: metadata is
/// extracted with bounded incremental decoding ([`BoundedB64`]) so
/// the private component is never decoded and the full private DER
/// is never materialized.
struct PemBlock {
    label: String,
    encrypted_header: bool,
    payload: PemPayload,
}

enum PemPayload {
    Der(Zeroizing<Vec<u8>>),
    PrivateB64(Zeroizing<String>),
}

/// Extract every PEM block. Traditional encrypted keys carry
/// `Proc-Type: 4,ENCRYPTED` headers before a blank line; only lines
/// that are entirely base64 are collected, so headers never corrupt
/// the payload. Malformed non-private blocks are skipped; a file
/// with a PEM header but no usable block yields no blocks and falls
/// through to DER handling.
///
/// Every intermediate that may hold key material — the lossy text
/// view of the file, the collected base64, the decoded DER — lives
/// in a [`Zeroizing`] buffer. When `include_private_keys` is false,
/// private-key blocks are skipped by label before any decoding, so
/// their material is never copied at all.
fn extract_pem_blocks(bytes: &[u8], include_private_keys: bool) -> Vec<PemBlock> {
    // `from_utf8_lossy` may allocate an owned copy of the file
    // content; keep that copy zeroized like every other buffer that
    // may hold key material.
    let text = Zeroizing::new(String::from_utf8_lossy(bytes).into_owned());
    let mut blocks = Vec::new();
    let mut rest = text.as_str();
    while let Some(start) = rest.find("-----BEGIN ") {
        let after = &rest[start + "-----BEGIN ".len()..];
        let Some(label_end) = after.find("-----") else {
            break;
        };
        let label = after[..label_end].trim().to_string();
        let body_start = label_end + "-----".len();
        let end_marker = format!("-----END {label}-----");
        let Some(end) = after[body_start..].find(&end_marker) else {
            break;
        };
        let body = &after[body_start..body_start + end];
        let is_private = is_private_key_label(&label);
        if include_private_keys || !is_private {
            let encrypted_header = body.lines().any(|line| {
                let line = line.trim();
                line.starts_with("Proc-Type:") && line.contains("ENCRYPTED")
            });
            // The collected base64 is encoded key material for
            // private blocks; zeroize it on drop.
            let b64: Zeroizing<String> = Zeroizing::new(
                body.lines()
                    .map(str::trim)
                    .filter(|line| {
                        !line.is_empty()
                            && line
                                .chars()
                                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                    })
                    .collect(),
            );
            if is_private {
                // Never decode a private block here. Classification
                // reads only outer metadata via bounded decoding.
                blocks.push(PemBlock {
                    label,
                    encrypted_header,
                    payload: PemPayload::PrivateB64(b64),
                });
            } else if let Ok(der) = BASE64.decode(b64.as_bytes()) {
                blocks.push(PemBlock {
                    label,
                    encrypted_header,
                    payload: PemPayload::Der(Zeroizing::new(der)),
                });
            }
        }
        rest = &after[body_start + end + end_marker.len()..];
    }
    blocks
}

fn finding_for_pem_block(
    source: &Source,
    block: &PemBlock,
    include_private_keys: bool,
    now_unix: i64,
) -> Option<Finding> {
    let der = match &block.payload {
        PemPayload::Der(der) => Some(der.as_slice()),
        PemPayload::PrivateB64(_) => None,
    };
    match block.label.as_str() {
        "CERTIFICATE" => match cert::assess_certificate(der?, now_unix) {
            Ok(assessed) => Some(Finding {
                source: source.clone(),
                classification: assessed.classification,
                priority: assessed.priority,
                reason: assessed.reason,
                detail: Detail::Certificate(assessed.info),
            }),
            Err(_) => Some(Finding {
                source: source.clone(),
                classification: Classification::Unknown,
                priority: Priority::Low,
                reason: "PEM certificate block did not parse; review manually".into(),
                detail: Detail::Unparsed {
                    note: "unparseable certificate".into(),
                },
            }),
        },
        label if is_private_key_label(label) => {
            if !include_private_keys {
                return None;
            }
            let PemPayload::PrivateB64(b64) = &block.payload else {
                return None;
            };
            match classify_private_pem(label, b64.as_bytes(), block.encrypted_header) {
                Some(key) => Some(key_finding(source.clone(), key)),
                None => Some(Finding {
                    source: source.clone(),
                    classification: Classification::Unknown,
                    priority: Priority::Low,
                    reason: "private key outer structure did not parse; review manually".into(),
                    detail: Detail::Unparsed {
                        note: "unparseable private key structure".into(),
                    },
                }),
            }
        }
        "PUBLIC KEY" => public_key_finding(source.clone(), der?),
        "PKCS7" | "CMS" => Some(Finding {
            source: source.clone(),
            classification: Classification::Unknown,
            priority: Priority::Low,
            reason: "PKCS#7/CMS container not opened; inventory its contents manually".into(),
            detail: Detail::Container {
                format: "PKCS#7".into(),
            },
        }),
        // Certificate requests, CRLs and other PEM types are not
        // deployed cryptography; they are out of scope for v1.
        _ => None,
    }
}

fn public_key_finding(source: Source, der: &[u8]) -> Option<Finding> {
    let spki = x509_cert::SubjectPublicKeyInfo::from_der(der).ok()?;
    let oid = spki.algorithm.oid.to_string();
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|params| params.decode_as::<ObjectIdentifier>().ok())
        .map(|o| o.to_string());
    let (mut name, classification) = classify::public_key_algorithm(&oid, curve_oid.as_deref());
    if (oid == classify::OID_RSA_ENCRYPTION || oid == classify::OID_RSA_PSS)
        && let Some(bits) =
            cert::rsa_bits_from_spki_bytes(spki.subject_public_key.as_bytes().unwrap_or(&[]))
    {
        name = format!("{name}-{bits}");
    }
    let (priority, reason) = match classification {
        Classification::Classical => (
            Priority::Medium,
            format!("classical public key ({name}); plan migration"),
        ),
        Classification::Hybrid => (
            Priority::Info,
            format!("hybrid public key ({name}); no action"),
        ),
        Classification::PostQuantum => (
            Priority::Info,
            format!("post-quantum public key ({name}); no action"),
        ),
        Classification::Unknown => (
            Priority::Low,
            format!("unrecognised public key algorithm ({name}); review manually"),
        ),
    };
    Some(Finding {
        source,
        classification,
        priority,
        reason,
        detail: Detail::PublicKey {
            algorithm: name,
            algorithm_oid: oid,
        },
    })
}

/// A classified private key: metadata plus verdict.
pub(crate) struct AssessedKey {
    pub info: PrivateKeyInfo,
    pub classification: Classification,
}

fn key_finding(source: Source, key: AssessedKey) -> Finding {
    let encrypted_note = if key.info.encrypted {
        " (encrypted at rest)"
    } else {
        ""
    };
    let (priority, reason) = match key.classification {
        Classification::Classical => (
            Priority::Medium,
            format!(
                "classical private key ({}){encrypted_note}; migrate with its certificate",
                key.info.algorithm
            ),
        ),
        Classification::Hybrid => (
            Priority::Info,
            format!(
                "hybrid private key ({}){encrypted_note}; no action",
                key.info.algorithm
            ),
        ),
        Classification::PostQuantum => (
            Priority::Info,
            format!(
                "post-quantum private key ({}){encrypted_note}; no action",
                key.info.algorithm
            ),
        ),
        Classification::Unknown => (
            Priority::Low,
            format!(
                "private key algorithm not determined from outer structure{encrypted_note}; review manually"
            ),
        ),
    };
    Finding {
        source,
        classification: key.classification,
        priority,
        reason,
        detail: Detail::PrivateKey(key.info),
    }
}

// --- Bounded private-key PEM classification --------------------------------
//
// Private PEM blocks are never fully decoded. Metadata is extracted
// with incremental base64 decoding that stops before the private
// component, so no decoded copy of private material ever exists and
// the full private DER is never materialized. Decoded metadata
// prefixes live in Zeroizing buffers.
//
// What each format needs, and why it is reachable without touching
// private bytes:
// * PKCS#1 / traditional DSA: algorithm known from the PEM label;
//   nothing is decoded at all.
// * PKCS#8 (plain): version + algorithm identifier precede the
//   private octet string. Decoding stops at the end of the
//   algorithm identifier; group overshoot can only reach the octet
//   string header bytes, which are metadata.
// * Encrypted PKCS#8: the PBES algorithm OID precedes the encrypted
//   octet string.
// * OpenSSH: cipher/KDF names and the public blob's algorithm name
//   precede the private section.
// * SEC1: the curve parameter [0] sits *after* the private octet
//   string. Base64 decodes in 3-byte groups, so reaching [0] would
//   require decoding groups that contain private bytes. Under the
//   no-private-material guarantee the curve is therefore not read
//   for SEC1 keys; they report as ECDSA with curve not declared.
//   (PKCS#8 EC keys still report their curve: it is in the
//   algorithm parameters, before the private component.)

/// Sanity bound on decoded metadata. Real algorithm identifiers and
/// OpenSSH headers are far below this; anything claiming more is
/// malformed and reported as unparseable rather than decoded.
const MAX_METADATA_BYTES: usize = 4096;
/// Sanity bound on a PKCS#8 algorithm-identifier sequence.
const MAX_ALG_ID_BYTES: usize = 1024;

/// Incremental base64 decoder that materializes only a requested
/// metadata prefix, group by group (4 chars -> 3 bytes).
struct BoundedB64<'a> {
    b64: &'a [u8],
    decoded: Zeroizing<Vec<u8>>,
    groups_decoded: usize,
}

impl<'a> BoundedB64<'a> {
    fn new(b64: &'a [u8]) -> Self {
        Self {
            b64,
            decoded: Zeroizing::new(Vec::new()),
            groups_decoded: 0,
        }
    }

    /// Upper bound on the total decoded size, from the encoded
    /// length alone. Used to sanity-check declared DER lengths
    /// without decoding the content they describe.
    fn total_bytes_upper_bound(&self) -> usize {
        self.b64.len() / 4 * 3
    }

    /// Decode groups until at least `up_to` prefix bytes are
    /// available. Group granularity may overshoot `up_to` by up to
    /// 2 bytes; callers use this only where the overshoot region is
    /// metadata (see the section comment). Returns false when the
    /// input is exhausted, malformed, or beyond the metadata bound.
    fn ensure(&mut self, up_to: usize) -> bool {
        if up_to > MAX_METADATA_BYTES {
            return false;
        }
        while self.decoded.len() < up_to {
            let start = self.groups_decoded * 4;
            let Some(chunk) = self.b64.get(start..start + 4) else {
                return false;
            };
            let mut buf = [0u8; 3];
            match BASE64.decode_slice(chunk, &mut buf) {
                Ok(n) if n > 0 => self.decoded.extend_from_slice(&buf[..n]),
                _ => return false,
            }
            self.groups_decoded += 1;
        }
        true
    }

    fn prefix(&self) -> &[u8] {
        &self.decoded
    }

    /// Read a DER TLV header at `offset`, decoding only header
    /// bytes. The declared content is not decoded; callers decide
    /// which content ranges are metadata and ensure those explicitly.
    fn tlv_header(&mut self, offset: usize) -> Option<Tlv> {
        if !self.ensure(offset + 2) {
            return None;
        }
        let tag = self.decoded[offset];
        if tag & 0x1f == 0x1f {
            return None;
        }
        let first_len = self.decoded[offset + 1];
        let (content_len, len_bytes) = if first_len < 0x80 {
            (usize::from(first_len), 1)
        } else {
            let n = usize::from(first_len & 0x7f);
            if n == 0 || n > 4 {
                return None;
            }
            if !self.ensure(offset + 2 + n) {
                return None;
            }
            let mut len = 0usize;
            for i in 0..n {
                len = (len << 8) | usize::from(self.decoded[offset + 2 + i]);
            }
            (len, 1 + n)
        };
        Some(Tlv {
            tag,
            header_len: 1 + len_bytes,
            content_len,
        })
    }
}

/// Classify a private PEM block from outer metadata only, without
/// decoding the private component.
fn classify_private_pem(label: &str, b64: &[u8], pem_encrypted: bool) -> Option<AssessedKey> {
    match label {
        // Traditional formats declare their algorithm in the label;
        // the body is private material and is not decoded at all.
        "RSA PRIVATE KEY" => Some(label_only_key(
            "PKCS#1",
            "RSA",
            Some(classify::OID_RSA_ENCRYPTION),
            pem_encrypted,
        )),
        "DSA PRIVATE KEY" => Some(label_only_key(
            "traditional DSA",
            "DSA",
            Some(classify::OID_DSA),
            pem_encrypted,
        )),
        "EC PRIVATE KEY" if pem_encrypted => Some(sec1_curve_not_declared(true)),
        "EC PRIVATE KEY" => classify_sec1_bounded(&mut BoundedB64::new(b64)),
        "OPENSSH PRIVATE KEY" => classify_openssh_bounded(&mut BoundedB64::new(b64)),
        // "PRIVATE KEY" / "ENCRYPTED PRIVATE KEY": structure decides.
        _ => classify_pkcs8_bounded(&mut BoundedB64::new(b64)),
    }
}

fn label_only_key(
    format: &str,
    algorithm: &str,
    algorithm_oid: Option<&str>,
    encrypted: bool,
) -> AssessedKey {
    AssessedKey {
        info: PrivateKeyInfo {
            format: format.into(),
            algorithm: algorithm.into(),
            algorithm_oid: algorithm_oid.map(str::to_string),
            encrypted,
        },
        classification: Classification::Classical,
    }
}

fn sec1_curve_not_declared(encrypted: bool) -> AssessedKey {
    label_only_key(
        "SEC1",
        "ECDSA (curve not declared)",
        Some(classify::OID_EC_PUBLIC_KEY),
        encrypted,
    )
}

/// PKCS#8, plain or encrypted, from the metadata prefix only.
/// Decoding stops at the end of the algorithm identifier; the
/// private (or encrypted) octet string is never decoded.
fn classify_pkcs8_bounded(dec: &mut BoundedB64) -> Option<AssessedKey> {
    let outer = dec.tlv_header(0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let body = outer.header_len;
    if body + outer.content_len > dec.total_bytes_upper_bound() + 2 {
        return None;
    }
    let first = dec.tlv_header(body)?;
    match first.tag {
        // INTEGER version -> plain PKCS#8:
        // SEQUENCE { INTEGER, SEQUENCE { OID, params? }, OCTET STRING }
        0x02 => {
            let alg_offset = body + first.total_len();
            let alg_seq = dec.tlv_header(alg_offset)?;
            if alg_seq.tag != 0x30 || alg_seq.content_len > MAX_ALG_ID_BYTES {
                return None;
            }
            let alg_body = alg_offset + alg_seq.header_len;
            let alg_end = alg_body + alg_seq.content_len;
            let oid_tlv = dec.tlv_header(alg_body)?;
            if oid_tlv.tag != 0x06 {
                return None;
            }
            let oid_end = alg_body + oid_tlv.total_len();
            if oid_end > alg_end || !dec.ensure(oid_end) {
                return None;
            }
            let oid = oid_from_content(&dec.prefix()[alg_body + oid_tlv.header_len..oid_end])?;
            // Optional parameters: for EC keys this is the curve OID.
            // Parameters end at alg_end, before the private octet
            // string, so ensuring them cannot reach private bytes.
            let curve_oid = if oid == classify::OID_EC_PUBLIC_KEY && oid_end < alg_end {
                let params = dec.tlv_header(oid_end)?;
                if params.tag == 0x06 {
                    let params_end = oid_end + params.total_len();
                    if params_end <= alg_end && dec.ensure(params_end) {
                        oid_from_content(&dec.prefix()[oid_end + params.header_len..params_end])
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            let (name, classification) = classify::public_key_algorithm(&oid, curve_oid.as_deref());
            Some(AssessedKey {
                info: PrivateKeyInfo {
                    format: "PKCS#8".into(),
                    algorithm: name,
                    algorithm_oid: Some(oid),
                    encrypted: false,
                },
                classification,
            })
        }
        // SEQUENCE first -> encrypted PKCS#8:
        // SEQUENCE { SEQUENCE { OID PBES2, params }, OCTET STRING }
        0x30 => {
            if first.content_len > MAX_ALG_ID_BYTES {
                return None;
            }
            let alg_body = body + first.header_len;
            let oid_tlv = dec.tlv_header(alg_body)?;
            if oid_tlv.tag != 0x06 {
                return None;
            }
            let oid_end = alg_body + oid_tlv.total_len();
            if oid_end > alg_body + first.content_len || !dec.ensure(oid_end) {
                return None;
            }
            let oid = oid_from_content(&dec.prefix()[alg_body + oid_tlv.header_len..oid_end])?;
            if matches!(
                oid.as_str(),
                OID_PBES2
                    | OID_PBES1_MD5_DES
                    | OID_PBES1_SHA1_DES
                    | OID_PBES1_SHA1_RC2
                    | OID_PBES1_SHA1_RC4
            ) {
                Some(AssessedKey {
                    info: PrivateKeyInfo {
                        format: "encrypted PKCS#8".into(),
                        algorithm: "unknown (encrypted)".into(),
                        algorithm_oid: None,
                        encrypted: true,
                    },
                    classification: Classification::Unknown,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// SEC1 EC private key: `SEQUENCE { INTEGER 1, OCTET STRING private,
/// [0] curve OID?, ... }`. Only the structure before the private
/// octet string is verified, decoding strictly up to its tag; the
/// curve in [0] is after the private component and is not read (see
/// the section comment).
fn classify_sec1_bounded(dec: &mut BoundedB64) -> Option<AssessedKey> {
    let outer = dec.tlv_header(0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let body = outer.header_len;
    if body + outer.content_len > dec.total_bytes_upper_bound() + 2 {
        return None;
    }
    let version = dec.tlv_header(body)?;
    if version.tag != 0x02 {
        return None;
    }
    // The private octet string tag follows the version. Ensuring its
    // header could overshoot into private bytes via group
    // granularity, so only the tag byte position is verified when it
    // is already inside the decoded prefix; the label plus the
    // verified outer structure are sufficient to classify.
    let private_offset = body + version.total_len();
    if dec.prefix().len() > private_offset && dec.prefix()[private_offset] != 0x04 {
        return None;
    }
    Some(sec1_curve_not_declared(false))
}

/// OpenSSH private key: magic, cipher/KDF names and the public
/// blob's algorithm name precede the private section. Decoding
/// stops at the algorithm name; the private section is never
/// decoded.
fn classify_openssh_bounded(dec: &mut BoundedB64) -> Option<AssessedKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    if !dec.ensure(MAGIC.len()) || &dec.prefix()[..MAGIC.len()] != MAGIC {
        return None;
    }
    let mut offset = MAGIC.len();
    let cipher = read_bounded_ssh_string(dec, &mut offset)?;
    let encrypted = cipher.as_slice() != b"none";
    // KDF name and options are metadata; skip by length.
    skip_bounded_ssh_string(dec, &mut offset)?;
    skip_bounded_ssh_string(dec, &mut offset)?;
    if !dec.ensure(offset + 4) {
        return None;
    }
    offset += 4; // number of keys
    // Public blob: length-prefixed; only its first string (the
    // algorithm name) is needed, not the whole blob.
    let blob_len = read_bounded_u32(dec, &mut offset)?;
    if blob_len > MAX_METADATA_BYTES {
        return None;
    }
    let algorithm = read_bounded_ssh_string(dec, &mut offset)?;
    let algorithm = std::str::from_utf8(&algorithm).ok()?;
    let (name, classification) = openssh_algorithm(algorithm);
    Some(AssessedKey {
        info: PrivateKeyInfo {
            format: "OpenSSH".into(),
            algorithm: name,
            algorithm_oid: None,
            encrypted,
        },
        classification,
    })
}

fn read_bounded_u32(dec: &mut BoundedB64, offset: &mut usize) -> Option<usize> {
    if !dec.ensure(*offset + 4) {
        return None;
    }
    let bytes = &dec.prefix()[*offset..*offset + 4];
    *offset += 4;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize)
}

fn read_bounded_ssh_string(dec: &mut BoundedB64, offset: &mut usize) -> Option<Zeroizing<Vec<u8>>> {
    let len = read_bounded_u32(dec, offset)?;
    if len > MAX_METADATA_BYTES || !dec.ensure(*offset + len) {
        return None;
    }
    let value = Zeroizing::new(dec.prefix()[*offset..*offset + len].to_vec());
    *offset += len;
    Some(value)
}

fn skip_bounded_ssh_string(dec: &mut BoundedB64, offset: &mut usize) -> Option<()> {
    let len = read_bounded_u32(dec, offset)?;
    if len > MAX_METADATA_BYTES {
        return None;
    }
    // Content is metadata (KDF name/options); ensuring it keeps the
    // prefix contiguous for what follows, within the metadata bound.
    if !dec.ensure(*offset + len) {
        return None;
    }
    *offset += len;
    Some(())
}

fn openssh_algorithm(algorithm: &str) -> (String, Classification) {
    match algorithm {
        "ssh-rsa" => ("RSA".to_string(), Classification::Classical),
        "ssh-dss" => ("DSA".to_string(), Classification::Classical),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => {
            ("Ed25519".to_string(), Classification::Classical)
        }
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => {
            ("ECDSA P-256".to_string(), Classification::Classical)
        }
        "ecdsa-sha2-nistp384" => ("ECDSA P-384".to_string(), Classification::Classical),
        "ecdsa-sha2-nistp521" => ("ECDSA P-521".to_string(), Classification::Classical),
        other => (
            format!("unknown algorithm {other}"),
            Classification::Unknown,
        ),
    }
}

// --- Private-key outer-structure parsing -----------------------------------
//
// Only the outer structure is navigated: sequence headers, the version
// integer and the algorithm identifier. Private components are skipped
// by length and never interpreted, copied or returned.

/// One DER TLV header: tag byte, header length, content length.
struct Tlv {
    tag: u8,
    header_len: usize,
    content_len: usize,
}

fn read_tlv(bytes: &[u8], offset: usize) -> Option<Tlv> {
    let tag = *bytes.get(offset)?;
    // Multi-byte tags do not occur in key outer structures.
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (content_len, len_bytes) = cert::read_der_length(bytes.get(offset + 1..)?)?;
    let header_len = 1 + len_bytes;
    if offset + header_len + content_len > bytes.len() {
        return None;
    }
    Some(Tlv {
        tag,
        header_len,
        content_len,
    })
}

impl Tlv {
    fn content<'a>(&self, bytes: &'a [u8], offset: usize) -> &'a [u8] {
        &bytes[offset + self.header_len..offset + self.header_len + self.content_len]
    }
    fn total_len(&self) -> usize {
        self.header_len + self.content_len
    }
}

/// Decode an OID from its DER content bytes.
fn oid_from_content(content: &[u8]) -> Option<String> {
    // Rebuild a full TLV for the der crate.
    let mut tlv = Vec::with_capacity(content.len() + 2);
    tlv.push(0x06);
    if content.len() < 128 {
        tlv.push(u8::try_from(content.len()).ok()?);
    } else {
        return None;
    }
    tlv.extend_from_slice(content);
    let oid: ObjectIdentifier = ObjectIdentifier::from_der(&tlv).ok()?;
    Some(oid.to_string())
}

const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBES1_MD5_DES: &str = "1.2.840.113549.1.5.3";
const OID_PBES1_SHA1_DES: &str = "1.2.840.113549.1.5.10";
const OID_PBES1_SHA1_RC2: &str = "1.2.840.113549.1.5.11";
const OID_PBES1_SHA1_RC4: &str = "1.2.840.113549.1.5.6";

/// Classify a DER private key file from its outer structure only.
/// The bytes are the file contents in their zeroized buffer; this
/// reads slices of the outer structure and copies nothing from the
/// private component. PEM private blocks go through
/// [`classify_private_pem`] instead, which never decodes the
/// private component at all.
pub(crate) fn parse_private_key_outer(der: &[u8]) -> Option<AssessedKey> {
    // PKCS#8 (plain or encrypted): SEQUENCE { ... }
    let outer = read_tlv(der, 0)?;
    if outer.tag != 0x30 {
        return None;
    }
    let body = outer.content(der, 0);
    let first = read_tlv(body, 0)?;
    match first.tag {
        // INTEGER version -> plain PKCS#8:
        // SEQUENCE { INTEGER, SEQUENCE { OID, params? }, OCTET STRING }
        0x02 => {
            let alg_offset = first.total_len();
            let alg_seq = read_tlv(body, alg_offset)?;
            if alg_seq.tag != 0x30 {
                return None;
            }
            let alg_body = alg_seq.content(body, alg_offset);
            let oid_tlv = read_tlv(alg_body, 0)?;
            if oid_tlv.tag != 0x06 {
                return None;
            }
            let oid = oid_from_content(oid_tlv.content(alg_body, 0))?;
            // Optional parameters: for EC keys this is the curve OID.
            let curve_oid = if oid == classify::OID_EC_PUBLIC_KEY {
                let params_offset = oid_tlv.total_len();
                read_tlv(alg_body, params_offset).and_then(|params| {
                    if params.tag == 0x06 {
                        oid_from_content(params.content(alg_body, params_offset))
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            let (name, classification) = classify::public_key_algorithm(&oid, curve_oid.as_deref());
            Some(AssessedKey {
                info: PrivateKeyInfo {
                    format: "PKCS#8".into(),
                    algorithm: name,
                    algorithm_oid: Some(oid),
                    encrypted: false,
                },
                classification,
            })
        }
        // SEQUENCE first -> encrypted PKCS#8:
        // SEQUENCE { SEQUENCE { OID PBES2, params }, OCTET STRING }
        0x30 => {
            let alg_body = first.content(body, 0);
            let oid_tlv = read_tlv(alg_body, 0)?;
            if oid_tlv.tag != 0x06 {
                return None;
            }
            let oid = oid_from_content(oid_tlv.content(alg_body, 0))?;
            if matches!(
                oid.as_str(),
                OID_PBES2
                    | OID_PBES1_MD5_DES
                    | OID_PBES1_SHA1_DES
                    | OID_PBES1_SHA1_RC2
                    | OID_PBES1_SHA1_RC4
            ) {
                Some(AssessedKey {
                    info: PrivateKeyInfo {
                        format: "encrypted PKCS#8".into(),
                        algorithm: "unknown (encrypted)".into(),
                        algorithm_oid: None,
                        encrypted: true,
                    },
                    classification: Classification::Unknown,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// OpenSSH private key outer structure in a raw (non-PEM) file.
/// Reads slices of the zeroized file buffer and stops before the
/// private section; nothing is copied from it.
///
/// `openssh-key-v1\0`, then length-prefixed strings: cipher name, KDF
/// name, KDF options, key count, public key blob (whose first string
/// is the algorithm name). Parsing stops before the private section.
fn parse_openssh_key(bytes: &[u8]) -> Option<AssessedKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let mut rest = bytes.strip_prefix(MAGIC)?;
    let cipher = read_ssh_string(&mut rest)?;
    let _kdf = read_ssh_string(&mut rest)?;
    let _kdf_options = read_ssh_string(&mut rest)?;
    if rest.len() < 4 {
        return None;
    }
    rest = &rest[4..]; // number of keys
    let public_blob = read_ssh_string(&mut rest)?;
    let mut blob_rest = public_blob;
    let algorithm = read_ssh_string(&mut blob_rest)?;
    let algorithm = std::str::from_utf8(algorithm).ok()?;

    let encrypted = cipher != b"none";
    let (name, classification) = openssh_algorithm(algorithm);
    Some(AssessedKey {
        info: PrivateKeyInfo {
            format: "OpenSSH".into(),
            algorithm: name,
            algorithm_oid: None,
            encrypted,
        },
        classification,
    })
}

fn read_ssh_string<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    if rest.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
    if len > 64 * 1024 || rest.len() < 4 + len {
        return None;
    }
    let value = &rest[4..4 + len];
    *rest = &rest[4 + len..];
    Some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIXED_PEM: &[u8] = b"-----BEGIN CERTIFICATE-----\n\
        MAEC\n\
        -----END CERTIFICATE-----\n\
        -----BEGIN PRIVATE KEY-----\n\
        MAEC\n\
        -----END PRIVATE KEY-----\n\
        -----BEGIN OPENSSH PRIVATE KEY-----\n\
        MAEC\n\
        -----END OPENSSH PRIVATE KEY-----\n";

    #[test]
    fn extract_pem_blocks_includes_private_keys_when_asked() {
        let blocks = extract_pem_blocks(MIXED_PEM, true);
        let labels: Vec<&str> = blocks.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(
            labels,
            ["CERTIFICATE", "PRIVATE KEY", "OPENSSH PRIVATE KEY"]
        );
        // Private blocks are carried as base64 text, never decoded
        // during extraction.
        assert!(matches!(blocks[0].payload, PemPayload::Der(_)));
        assert!(matches!(blocks[1].payload, PemPayload::PrivateB64(_)));
        assert!(matches!(blocks[2].payload, PemPayload::PrivateB64(_)));
    }

    #[test]
    fn extract_pem_blocks_skips_private_keys_without_decoding() {
        // With private keys excluded, private blocks are skipped by
        // label before any base64 decoding: only the certificate
        // block is extracted.
        let blocks = extract_pem_blocks(MIXED_PEM, false);
        let labels: Vec<&str> = blocks.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(labels, ["CERTIFICATE"]);
    }

    #[test]
    fn bounded_b64_decodes_only_requested_prefix() {
        // 30 bytes of 0xaa, base64-encoded, with a malformed tail
        // group appended. A bounded prefix decode must succeed
        // without ever touching the tail.
        let b64 = BASE64.encode([0xaau8; 30]);
        let mut with_tail = b64.into_bytes();
        with_tail.extend_from_slice(b"====");
        let mut dec = BoundedB64::new(&with_tail);
        assert!(dec.ensure(10));
        // Group granularity: 10 bytes requested, 12 decoded.
        assert_eq!(dec.prefix().len(), 12);
        assert!(dec.prefix().iter().all(|b| *b == 0xaa));
        // The metadata bound refuses absurd requests.
        assert!(!dec.ensure(MAX_METADATA_BYTES + 1));
    }

    #[test]
    fn bounded_b64_rejects_malformed_prefix() {
        let mut dec = BoundedB64::new(b"====");
        assert!(!dec.ensure(1));
    }
}
