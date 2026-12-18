# Native backend feature (default since #245)

The native backend is the **default** provider for ML-KEM-768/1024 and
ML-DSA-65 in `nexusq-core`, the CLI, the server, the C ABI and the `nexusq`
metacrate: `native-backend` is a default Cargo feature of each of them.
Released v4.2.0 still defaults to RustCrypto; this change takes effect in
the next release. No independent audit, FIPS validation or
production-readiness claim is made — see
[`docs/security/NATIVE_BACKEND_AUDIT_SCOPE.md`](../security/NATIVE_BACKEND_AUDIT_SCOPE.md).

## Fallback

Build with `--no-default-features` (or `default-features = false` on the
dependency) to select the pure-Rust RustCrypto implementation instead:

```sh
cargo build -p nexusq-cli --no-default-features --locked
cargo test -p nexusq-core --no-default-features --locked
```

The fallback is required where the native build is unavailable:

- **wasm32**: no C toolchain/assembly path; `nexusq-wasm` already opts out
  (`default-features = false`) and keeps RustCrypto.
- **Python product** (active, in development): official wheels keep RustCrypto by default;
  `native-backend` remains available as an explicit opt-in there.
- Targets without a C compiler: the default build needs `cc` (and, through
  the `aws-lc-rs` X25519 component of the ML-KEM-1024 hybrid, CMake).
  Prebuilt binaries and the Docker image already include this toolchain.

`native-backend-portable` forces the backend's portable C implementation
(no assembly) for evaluation; it is not the same as the RustCrypto
fallback.

## Behaviour

- Routes ML-KEM-768/1024 encapsulation/decapsulation (including the
  hybrid constructions) and ML-DSA-65 signing/verification through the
  native backend. ML-KEM-512, ML-DSA-44/87 and all other primitives remain
  on their existing implementation.
- Public Rust API shapes and serialized key/ciphertext/signature formats
  are unchanged; cross-configuration compatibility (native ↔ RustCrypto)
  is covered by the cross-config envelope/vault tests in the Native
  Backend Gate workflow.
- `backend_info()` / `nexusq backend` / C ABI report `native` with
  `experimental=false` for the default build and `rustcrypto` for the
  fallback. Selection is compile-time only; there is no runtime switch.
- ML-DSA native signing is hedged with fresh OS randomness; do not assume
  signatures are byte-for-byte deterministic.
- Licensing: binaries containing the backend include Apache-2.0-only code
  (`sha3_keccak_f1600.S`); ship `vendor/s2n-bignum/LICENSE` and `NOTICE`
  with redistributed binaries. The backend crate declares `Apache-2.0`.

## Evidence and limitations

- Differential tests against RustCrypto, upstream KAT/ACVP suites,
  constant-time harness, and the official 1.5× median-and-p95 benchmark
  gate vs AWS-LC: see [`NATIVE_BACKEND.md`](NATIVE_BACKEND.md). The
  remaining Zen 3 ML-KEM median gap (~7–14 %) is documented there.
- **Assembly paths**: x86-64 Linux (AVX2/BMI2 runtime dispatch, portable C
  otherwise) and AArch64 Linux/Android. Other targets build the portable
  C path. No per-target performance claim is made beyond the measured
  hosted-runner evidence.
- **Valgrind harness limitation**: one contributing assurance signal, not
  a complete constant-time proof.
- **No FIPS 140-3 validation and no PCT** is run, matching the non-FIPS
  AWS-LC comparator build.
- The Phase 21 independent external audit remains open; making the
  backend the default does not change that boundary.
