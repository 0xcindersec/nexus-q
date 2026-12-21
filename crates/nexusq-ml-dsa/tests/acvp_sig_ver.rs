//! NIST ACVP known-answer tests for ML-DSA signature verification (FIPS 204).
//!
//! Vectors come from the pinned ACVP-Server projections described in
//! `tests/acvp/README.md`. By default the committed per-PR subset in
//! `tests/acvp/` is used; set `NEXUSQ_ACVP_DIR` to a directory containing the
//! full projections (same file names) to run the complete suite, as the
//! weekly `acvp-kat-weekly` workflow does.
//!
//! Every test asserts that the verification outcome matches the ACVP
//! `testPassed` flag, covering the valid cases and the negative
//! modified-message / modified-commitment / modified-hint / modified-z cases.
//! An undecodable signature counts as a failed verification, per ACVP
//! semantics.
//!
//! Scope (see `tests/acvp/README.md` for details):
//! - pure external groups use `VerifyingKey::verify_with_context`; preHash
//!   groups are exercised with SHAKE-256 only (other hash algorithms are
//!   skipped, matching the in-tree implementation); internal groups use
//!   `VerifyingKey::verify_internal`; externalMu groups use
//!   `VerifyingKey::verify_mu`.
//!
//! These KATs are correctness evidence for the tested parameter sets only;
//! they are not FIPS validation or certification.

#![allow(clippy::unwrap_used, reason = "tests")]

use hybrid_array::{Array, sizes::U64};
use ml_dsa::{EncodedVerifyingKey, MlDsa65, MlDsaParams, Signature, VerifyingKey};
use serde::Deserialize;
use shake::{
    Shake256,
    digest::{ExtendableOutput, Update, XofReader},
};
use std::{fs, path::PathBuf};

const SUITE_FILE: &str = "ML-DSA-sigVer-FIPS204.json";

#[derive(Deserialize)]
struct TestFile {
    algorithm: String,
    mode: String,
    revision: String,
    #[serde(rename = "testGroups")]
    test_groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    #[serde(rename = "tgId")]
    tg_id: u64,
    #[serde(rename = "parameterSet")]
    parameter_set: String,
    #[serde(rename = "signatureInterface")]
    signature_interface: String,
    #[serde(rename = "preHash")]
    pre_hash: String,
    #[serde(rename = "externalMu")]
    external_mu: bool,
    tests: Vec<TestCase>,
}

#[derive(Deserialize)]
struct TestCase {
    #[serde(rename = "tcId")]
    tc_id: u64,
    #[serde(rename = "testPassed")]
    test_passed: bool,
    reason: Option<String>,
    #[serde(with = "hex::serde")]
    pk: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    message: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    context: Vec<u8>,
    #[serde(default, with = "hex::serde")]
    mu: Vec<u8>,
    #[serde(rename = "hashAlg")]
    hash_alg: Option<String>,
    #[serde(with = "hex::serde")]
    signature: Vec<u8>,
}

fn suite_path() -> PathBuf {
    let dir = std::env::var_os("NEXUSQ_ACVP_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/acvp"));
    dir.join(SUITE_FILE)
}

/// FIPS 204 hashml: SHAKE256(M, 64), the only pre-hash the in-tree fork implements.
fn shake256_64(input: &[u8]) -> [u8; 64] {
    let mut h = Shake256::default();
    h.update(input);
    let mut reader = h.finalize_xof();
    let mut out = [0u8; 64];
    reader.read(&mut out);
    out
}

/// DER-encoded OID of SHAKE-256 (2.16.840.1.101.3.4.2.12), as required in the
/// FIPS 204 HashML-DSA message representative.
const SHAKE256_OID: [u8; 11] = [
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x0c,
];

/// FIPS 204 M' for the preHash external interface:
/// 0x01 || ctx_len || ctx || OID(SHAKE-256) || SHAKE256(M, 64).
fn prehash_message_prefix(context: &[u8], message: &[u8]) -> Vec<u8> {
    assert!(
        context.len() <= 255,
        "ACVP context strings are at most 255 bytes"
    );
    let ph = shake256_64(message);
    let mut mp = Vec::with_capacity(2 + context.len() + SHAKE256_OID.len() + ph.len());
    mp.push(0x01);
    mp.push(context.len() as u8);
    mp.extend_from_slice(context);
    mp.extend_from_slice(&SHAKE256_OID);
    mp.extend_from_slice(&ph);
    mp
}

fn verify_group<P: MlDsaParams>(group: &TestGroup, skipped_tests: &mut usize) {
    for tc in &group.tests {
        let at = format!(
            "{} tgId {} tcId {} ({})",
            SUITE_FILE,
            group.tg_id,
            tc.tc_id,
            tc.reason.as_deref().unwrap_or("no reason given")
        );

        let pk = EncodedVerifyingKey::<P>::try_from(tc.pk.as_slice())
            .unwrap_or_else(|_| panic!("{at}: malformed pk length"));
        let vk = VerifyingKey::<P>::decode(&pk);

        let verified = match (group.signature_interface.as_str(), group.pre_hash.as_str()) {
            ("external", "pure") => {
                let sig = Signature::<P>::try_from(tc.signature.as_slice());
                sig.is_ok_and(|sig| vk.verify_with_context(&tc.message, &tc.context, &sig))
            }
            ("external", "preHash") => {
                let hash_alg = tc.hash_alg.as_deref().unwrap_or("none");
                if hash_alg != "SHAKE-256" {
                    // The in-tree fork implements the SHAKE-256 pre-hash only.
                    *skipped_tests += 1;
                    continue;
                }
                let mp = prehash_message_prefix(&tc.context, &tc.message);
                let sig = Signature::<P>::try_from(tc.signature.as_slice());
                sig.is_ok_and(|sig| vk.verify_internal(&mp, &sig))
            }
            ("internal", "none") if group.external_mu => {
                let mu = Array::<u8, U64>::try_from(tc.mu.as_slice())
                    .unwrap_or_else(|_| panic!("{at}: malformed mu length"));
                let sig = Signature::<P>::try_from(tc.signature.as_slice());
                sig.is_ok_and(|sig| vk.verify_mu(&mu, &sig))
            }
            ("internal", "none") => {
                let sig = Signature::<P>::try_from(tc.signature.as_slice());
                sig.is_ok_and(|sig| vk.verify_internal(&tc.message, &sig))
            }
            (interface, pre_hash) => panic!(
                "{at}: unsupported signatureInterface {interface} / preHash {pre_hash} combination"
            ),
        };

        assert_eq!(
            verified, tc.test_passed,
            "{at}: verification outcome mismatch"
        );
    }
}

#[test]
fn acvp_sig_ver() {
    let path = suite_path();
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let tv: TestFile = serde_json::from_str(&json)
        .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
    assert_eq!(
        tv.algorithm, "ML-DSA",
        "unexpected algorithm in {SUITE_FILE}"
    );
    assert_eq!(tv.mode, "sigVer", "unexpected mode in {SUITE_FILE}");
    assert_eq!(
        tv.revision, "FIPS204",
        "unexpected revision in {SUITE_FILE}"
    );

    let mut executed = 0usize;
    let mut skipped = 0usize;
    for group in &tv.test_groups {
        match group.parameter_set.as_str() {
            "ML-DSA-65" => {
                let before = skipped;
                verify_group::<MlDsa65>(group, &mut skipped);
                executed += group.tests.len() - (skipped - before);
            }
            // Out of engine scope (crates/nexusq-core vault algorithm set).
            "ML-DSA-44" | "ML-DSA-87" => skipped += group.tests.len(),
            other => panic!("unrecognized parameterSet {other} in tgId {}", group.tg_id),
        }
    }

    assert!(executed > 0, "no {SUITE_FILE} vectors were executed");
    println!("{SUITE_FILE}: {executed} sigVer KATs passed, {skipped} out-of-scope tests skipped");
}
