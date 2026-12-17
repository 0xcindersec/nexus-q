# NEXUS-Q v2 — Correctness and Interoperability Regression Suite

## Scope

V2-08 adds a dedicated regression gate for the public cryptographic boundary. It covers:

- ML-KEM-768 wrapper/backend byte interoperability;
- ML-KEM-1024 hybrid round trips and malformed lengths;
- X-Wing hybrid round trips and transcript binding;
- ML-DSA-65 wrapper/backend signature interoperability;
- Ed25519 serialization and tamper rejection;
- malformed public keys, secret keys, ciphertexts and signatures.

The canonical nine-operation Arena workload is unchanged.

## Independent vector coverage

The CI workflow also executes the vendored `ml-kem` upstream test suites containing NIST ACVP/ML-KEM test vectors, Wycheproof coverage and PKCS#8 compatibility tests, plus the `module-lattice` regression tests.

These suites validate the patched ML-KEM implementation itself rather than merely testing NEXUS-Q round trips.

## Interoperability boundary

The NEXUS-Q tests deliberately pass serialized wrapper output into the underlying RustCrypto backend and pass backend-generated ML-KEM/ML-DSA material back through the NEXUS-Q verification/decapsulation boundary. This detects accidental serialization or conversion drift between the public NEXUS-Q API and its canonical backend.

The tests above do not by themselves claim interoperability with an unrelated native implementation. That claim is covered separately, and only for the combinations actually exercised, by the liboqs interoperability suite (issue #244): `.github/workflows/liboqs-interop.yml` runs weekly and on demand (not on every PR) against pinned liboqs 0.16.0 (commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`). For ML-KEM-512/768/1024 and ML-DSA-44/65/87 it exchanges serialized public keys, ciphertexts, shared secrets and signatures with liboqs in both directions through files, requires matching shared secrets, and requires tampered ML-DSA signatures to be rejected cross-implementation. See `interop/liboqs/README.md`.

Limits: this is interoperability evidence against one external implementation, not a security audit, FIPS validation or certification. SLH-DSA, hybrid constructions and TLS are not covered by that suite, and ML-DSA is exercised with the empty context only.

## Security invariants

V2-08 changes no cryptographic parameters, formulas, serialization formats or zeroization behavior. It only adds regression coverage and CI enforcement.
