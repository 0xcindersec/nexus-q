//! Real-browser tests for the Sealed v1 WASM bindings (issue #290).
//!
//! These exercise only the public JS-facing API re-exported by
//! `nexusq-wasm`. The recipient private key, X-Wing shared secret, and
//! derived AEAD key stay in Rust/WASM; Sealed v1 does not authenticate
//! the sender.

use nexusq_wasm::sealed::{MAX_CONTEXT_LEN, MAX_PLAINTEXT_LEN, RECIPIENT_PUBLIC_KEY_LEN};
use nexusq_wasm::{WasmSealedRecipientKeyPair, sealed_seal, sealed_suite_id};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::*;

wasm_bindgen_test_configure!(run_in_browser);

const CONTEXT: &str = "nexusq-browser-test";

fn error_code(error: JsValue) -> String {
    error
        .as_string()
        .expect("Sealed v1 errors are stable string codes")
}

#[wasm_bindgen_test]
fn key_generation_and_public_key_export() {
    let recipient = WasmSealedRecipientKeyPair::generate().expect("key generation succeeds");
    let public_key = recipient.public_key().to_vec();
    assert_eq!(public_key.len(), RECIPIENT_PUBLIC_KEY_LEN);
    assert_eq!(RECIPIENT_PUBLIC_KEY_LEN, 1216);
    assert_eq!(sealed_suite_id(), 0x0001);

    // A second instance is independent: different public key.
    let other = WasmSealedRecipientKeyPair::generate().expect("key generation succeeds");
    assert_ne!(public_key, other.public_key().to_vec());
}

#[wasm_bindgen_test]
fn seal_open_between_independent_instances() {
    let recipient = WasmSealedRecipientKeyPair::generate().unwrap();
    let public_key = recipient.public_key().to_vec();

    let artifact = sealed_seal(&public_key, CONTEXT, b"hello from the browser")
        .expect("sealing succeeds")
        .to_vec();
    assert_eq!(&artifact[0..4], b"NQSL");
    assert_eq!(artifact[4], 1);
    assert_eq!(&artifact[5..7], &0x0001u16.to_be_bytes());

    let opened = recipient
        .open(CONTEXT, &artifact)
        .expect("opening succeeds")
        .to_vec();
    assert_eq!(opened, b"hello from the browser");

    // A different recipient instance cannot open it, and the failure is
    // the generic opening error.
    let other = WasmSealedRecipientKeyPair::generate().unwrap();
    assert_eq!(
        error_code(other.open(CONTEXT, &artifact).unwrap_err()),
        "open_failed"
    );
}

#[wasm_bindgen_test]
fn round_trip_binary_data_and_unicode_context() {
    let recipient = WasmSealedRecipientKeyPair::generate().unwrap();
    let public_key = recipient.public_key().to_vec();
    let context = "contexto-ñ-🔐";
    let plaintext: Vec<u8> = (0u8..=255).collect();

    let artifact = sealed_seal(&public_key, context, &plaintext).unwrap().to_vec();
    assert_eq!(
        recipient.open(context, &artifact).unwrap().to_vec(),
        plaintext
    );

    // Empty plaintext is valid; context must still match byte-for-byte.
    let empty = sealed_seal(&public_key, context, b"").unwrap().to_vec();
    assert_eq!(recipient.open(context, &empty).unwrap().to_vec(), b"");
    assert_eq!(
        error_code(recipient.open(CONTEXT, &empty).unwrap_err()),
        "open_failed"
    );
}

#[wasm_bindgen_test]
fn invalid_contexts_and_limits_are_rejected() {
    let recipient = WasmSealedRecipientKeyPair::generate().unwrap();
    let public_key = recipient.public_key().to_vec();

    assert_eq!(
        error_code(sealed_seal(&public_key, "", b"x").unwrap_err()),
        "invalid_context"
    );
    let too_long_context = "a".repeat(MAX_CONTEXT_LEN + 1);
    assert_eq!(
        error_code(sealed_seal(&public_key, &too_long_context, b"x").unwrap_err()),
        "invalid_context"
    );
    // Exactly 1024 bytes of context is accepted, including multibyte UTF-8.
    let max_context = "é".repeat(MAX_CONTEXT_LEN / 2);
    assert_eq!(max_context.len(), MAX_CONTEXT_LEN);
    assert!(sealed_seal(&public_key, &max_context, b"x").is_ok());

    assert_eq!(
        error_code(sealed_seal(&public_key[..1215], CONTEXT, b"x").unwrap_err()),
        "invalid_recipient_public_key"
    );

    let too_large = vec![0u8; MAX_PLAINTEXT_LEN + 1];
    assert_eq!(
        error_code(sealed_seal(&public_key, CONTEXT, &too_large).unwrap_err()),
        "plaintext_too_large"
    );
}

#[wasm_bindgen_test]
fn contexts_with_nul_and_bom_are_rejected() {
    // Issue #290 freezes Sealed v1 contexts as UTF-8 without NUL or BOM.
    let recipient = WasmSealedRecipientKeyPair::generate().unwrap();
    let public_key = recipient.public_key().to_vec();
    let artifact = sealed_seal(&public_key, CONTEXT, b"x").unwrap().to_vec();

    for context in ["nexusq\0context", "\u{feff}nexusq-context", "nexusq\u{feff}context"] {
        assert_eq!(
            error_code(sealed_seal(&public_key, context, b"x").unwrap_err()),
            "invalid_context"
        );
        assert_eq!(
            error_code(recipient.open(context, &artifact).unwrap_err()),
            "invalid_context"
        );
    }

    // Hand-crafted artifacts carrying NUL/BOM in the header context are
    // structurally invalid, even before context comparison/authentication.
    let mut nul_artifact = artifact.clone();
    nul_artifact[1141] = 0;
    assert_eq!(
        error_code(recipient.open(CONTEXT, &nul_artifact).unwrap_err()),
        "invalid_artifact"
    );
    let mut bom_artifact = artifact;
    bom_artifact[1141..1144].copy_from_slice("\u{feff}".as_bytes());
    assert_eq!(
        error_code(recipient.open(CONTEXT, &bom_artifact).unwrap_err()),
        "invalid_artifact"
    );
}

#[wasm_bindgen_test]
fn manipulated_truncated_and_unknown_artifacts_are_rejected() {
    let recipient = WasmSealedRecipientKeyPair::generate().unwrap();
    let public_key = recipient.public_key().to_vec();
    let artifact = sealed_seal(&public_key, CONTEXT, b"secret").unwrap().to_vec();

    // Tampered authentication tag / ciphertext: generic failure.
    let mut tampered = artifact.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert_eq!(
        error_code(recipient.open(CONTEXT, &tampered).unwrap_err()),
        "open_failed"
    );

    // Truncating one byte leaves valid framing but breaks AEAD authentication:
    // generic opening failure, per Sealed v1 error policy.
    let truncated = &artifact[..artifact.len() - 1];
    assert_eq!(
        error_code(recipient.open(CONTEXT, truncated).unwrap_err()),
        "open_failed"
    );

    // Structural truncation (too short for the header): invalid artifact.
    let header_truncated = &artifact[..100];
    assert_eq!(
        error_code(recipient.open(CONTEXT, header_truncated).unwrap_err()),
        "invalid_artifact"
    );
    assert_eq!(
        error_code(recipient.open(CONTEXT, &[]).unwrap_err()),
        "invalid_artifact"
    );

    // Unknown suite: fail closed, no fallback to suite 0x0001.
    let mut unknown_suite = artifact.clone();
    unknown_suite[5..7].copy_from_slice(&0x0002u16.to_be_bytes());
    assert_eq!(
        error_code(recipient.open(CONTEXT, &unknown_suite).unwrap_err()),
        "unsupported_suite"
    );

    // Unknown version and bad magic: structural rejection.
    let mut unknown_version = artifact.clone();
    unknown_version[4] = 2;
    assert_eq!(
        error_code(recipient.open(CONTEXT, &unknown_version).unwrap_err()),
        "invalid_artifact"
    );
    let mut bad_magic = artifact;
    bad_magic[0..4].copy_from_slice(b"NQS1");
    assert_eq!(
        error_code(recipient.open(CONTEXT, &bad_magic).unwrap_err()),
        "invalid_artifact"
    );
}
