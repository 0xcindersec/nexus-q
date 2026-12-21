//! NEXUS-Q side of the liboqs interoperability harness (issue #244).
//!
//! Exchanges serialized bytes through files only. The liboqs side is a
//! separate C program; nothing here links liboqs or uses FFI.
//!
//! Commands:
//!   kem-keygen  <512|768|1024> <pk-file> <sk-seed-file>
//!   kem-encaps  <512|768|1024> <pk-file> <ct-file> <ss-file>
//!   kem-decaps  <512|768|1024> <sk-seed-file> <ct-file> <ss-file>
//!   sig-keygen  <44|65|87> <pk-file> <sk-seed-file>
//!   sig-sign    <44|65|87> <sk-seed-file> <msg-file> <sig-file>
//!   sig-verify  <44|65|87> <pk-file> <msg-file> <sig-file>   (exit 1 = invalid)

use std::env;
use std::fs;
use std::process::ExitCode;

use ml_dsa::{
    EncodedVerifyingKey, Generate as _, KeyExport as _, KeyInit as _, Keypair as _, MlDsa44,
    MlDsa65, MlDsa87, Signature, SignatureEncoding as _, Signer as _, SigningKey, Verifier as _,
    VerifyingKey,
};
use ml_kem::kem::{Decapsulate as _, Encapsulate as _, Kem as _};
use ml_kem::{FromSeed as _, KeyExport as _, MlKem512, MlKem768, MlKem1024};
use zeroize::Zeroizing;

fn read(path: &str) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn write(path: &str, bytes: &[u8]) {
    fs::write(path, bytes).unwrap_or_else(|e| panic!("write {path}: {e}"));
}

macro_rules! kem_fns {
    ($name:ident, $params:ty, $module:ident, $pk_len:expr, $ct_len:expr) => {
        mod $name {
            use super::*;

            pub fn keygen(pk: &str, sk: &str) {
                let (dk, ek) = <$params>::generate_keypair();
                write(pk, ek.to_bytes().as_slice());
                write(sk, Zeroizing::new(dk.to_bytes()).as_slice());
            }

            pub fn encaps(pk: &str, ct: &str, ss: &str) {
                let bytes = read(pk);
                let arr: [u8; $pk_len] = bytes
                    .as_slice()
                    .try_into()
                    .expect("public key has the expected length");
                let key: ml_kem::Key<ml_kem::$module::EncapsulationKey> = arr.into();
                let ek = ml_kem::$module::EncapsulationKey::new(&key)
                    .expect("public key is a valid encapsulation key");
                let (ciphertext, shared) = ek.encapsulate();
                write(ct, ciphertext.as_slice());
                write(ss, shared.as_slice());
            }

            pub fn decaps(sk: &str, ct: &str, ss: &str) {
                let seed_bytes = Zeroizing::new(read(sk));
                let seed: [u8; 64] = seed_bytes
                    .as_slice()
                    .try_into()
                    .expect("secret seed is 64 bytes");
                let dk = ml_kem::$module::DecapsulationKey::from_seed(seed.into());
                let ct_bytes = read(ct);
                let arr: [u8; $ct_len] = ct_bytes
                    .as_slice()
                    .try_into()
                    .expect("ciphertext has the expected length");
                let ciphertext: ml_kem::$module::Ciphertext = arr.into();
                let shared = dk.decapsulate(&ciphertext);
                write(ss, shared.as_slice());
            }
        }
    };
}

kem_fns!(kem512, MlKem512, ml_kem_512, 800, 768);
kem_fns!(kem768, MlKem768, ml_kem_768, 1184, 1088);
kem_fns!(kem1024, MlKem1024, ml_kem_1024, 1568, 1568);

macro_rules! sig_fns {
    ($name:ident, $params:ty) => {
        mod $name {
            use super::*;

            pub fn keygen(pk: &str, sk: &str) {
                let signing = SigningKey::<$params>::generate();
                write(pk, signing.verifying_key().to_bytes().as_slice());
                write(sk, Zeroizing::new(signing.to_bytes()).as_slice());
            }

            pub fn sign(sk: &str, msg: &str, sig: &str) {
                let seed_bytes = Zeroizing::new(read(sk));
                let seed: [u8; 32] = seed_bytes
                    .as_slice()
                    .try_into()
                    .expect("secret seed is 32 bytes");
                let signing = SigningKey::<$params>::new(&seed.into());
                let signature = signing.sign(&read(msg));
                write(sig, signature.to_bytes().as_slice());
            }

            pub fn verify(pk: &str, msg: &str, sig: &str) -> bool {
                let Ok(enc) = EncodedVerifyingKey::<$params>::try_from(read(pk).as_slice()) else {
                    return false;
                };
                let verifying = VerifyingKey::<$params>::decode(&enc);
                let Ok(signature) = Signature::<$params>::try_from(read(sig).as_slice()) else {
                    return false;
                };
                verifying.verify(&read(msg), &signature).is_ok()
            }
        }
    };
}

sig_fns!(sig44, MlDsa44);
sig_fns!(sig65, MlDsa65);
sig_fns!(sig87, MlDsa87);

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let a = |i: usize| args.get(i).map(String::as_str).unwrap_or("");
    match (a(1), a(2)) {
        ("kem-keygen", "512") => kem512::keygen(a(3), a(4)),
        ("kem-keygen", "768") => kem768::keygen(a(3), a(4)),
        ("kem-keygen", "1024") => kem1024::keygen(a(3), a(4)),
        ("kem-encaps", "512") => kem512::encaps(a(3), a(4), a(5)),
        ("kem-encaps", "768") => kem768::encaps(a(3), a(4), a(5)),
        ("kem-encaps", "1024") => kem1024::encaps(a(3), a(4), a(5)),
        ("kem-decaps", "512") => kem512::decaps(a(3), a(4), a(5)),
        ("kem-decaps", "768") => kem768::decaps(a(3), a(4), a(5)),
        ("kem-decaps", "1024") => kem1024::decaps(a(3), a(4), a(5)),
        ("sig-keygen", "44") => sig44::keygen(a(3), a(4)),
        ("sig-keygen", "65") => sig65::keygen(a(3), a(4)),
        ("sig-keygen", "87") => sig87::keygen(a(3), a(4)),
        ("sig-sign", "44") => sig44::sign(a(3), a(4), a(5)),
        ("sig-sign", "65") => sig65::sign(a(3), a(4), a(5)),
        ("sig-sign", "87") => sig87::sign(a(3), a(4), a(5)),
        ("sig-verify", "44") => return verdict(sig44::verify(a(3), a(4), a(5))),
        ("sig-verify", "65") => return verdict(sig65::verify(a(3), a(4), a(5))),
        ("sig-verify", "87") => return verdict(sig87::verify(a(3), a(4), a(5))),
        _ => {
            eprintln!("usage: see module docs");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}

fn verdict(valid: bool) -> ExitCode {
    if valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}
