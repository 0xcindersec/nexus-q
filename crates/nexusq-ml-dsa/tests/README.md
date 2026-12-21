ML-DSA Test Vectors
===================

The tests in this directory validate that our ML-DSA implementation
successfully validates the NIST ACVP test vectors:

- `acvp_key_gen.rs`, `acvp_sig_gen.rs` and `acvp_sig_ver.rs` run the NIST ACVP
  known-answer tests for ML-DSA key generation, signature generation
  (deterministic and hedged) and signature verification (including the
  negative cases). The vectors and their provenance live in `acvp/`; see
  `acvp/README.md` for the pinned ACVP-Server commit, checksums, subset
  generation, and scope notes (SHAKE-256-only preHash, skipped sigGen
  externalMu groups). By default the committed subset in `acvp/` is used; set
  `NEXUSQ_ACVP_DIR` to run against the full projections.
- `wycheproof.rs` runs the Project Wycheproof ML-DSA vectors.
- `pkcs8.rs` covers PKCS#8 key encoding round trips.
- `proptests.rs` runs property-based round-trip tests.

The ACVP test logic is described in the [ACVP documentation].

[ACVP documentation]: https://github.com/usnistgov/ACVP/tree/master/src/ml-dsa/sections
