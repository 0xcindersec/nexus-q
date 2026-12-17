# liboqs interoperability harness (issue #244)

File-exchange interoperability checks between NEXUS-Q and
[liboqs](https://github.com/open-quantum-safe/liboqs), run weekly and on
demand by `.github/workflows/liboqs-interop.yml` (not on every PR).

## What is checked

For each of ML-KEM-512/768/1024 and ML-DSA-44/65/87, in both directions:

- **KEM:** one side generates the key pair, the other encapsulates, the
  first decapsulates; the two shared secrets must match byte for byte.
- **Signatures:** one side signs, the other verifies; a tampered
  signature must be rejected by the other implementation.

Only public keys, ciphertexts, shared secrets, the message and
signatures cross between the two programs, through files in a temporary
directory. Secret keys never leave the side that generated them
(NEXUS-Q seed format on the Rust side, liboqs expanded format on the C
side).

## Design boundaries

- The Rust harness (`src/main.rs`) is a standalone, unpublished crate
  excluded from the root workspace. No published crate gains a
  dependency, and liboqs is **not** linked into NEXUS-Q (no FFI).
- The C harness (`liboqs_harness.c`) links the pinned liboqs build.
- liboqs is pinned to **0.16.0**, commit
  `5a1a854b0dc9f2141bdc771c555ee60c37950183`, the same pin already used
  by the PQC Arena workflow. Upgrading the pin is a deliberate change.

## Limits

- This is interoperability evidence against one external
  implementation. It is **not** a security audit, not FIPS validation
  and not a certification. liboqs itself is a research project.
- SLH-DSA, hybrid constructions (X-Wing, composite/dual certificates)
  and TLS are out of scope here; they are covered elsewhere or not yet.
- Empty ML-DSA context only, matching the default signing API on both
  sides.
