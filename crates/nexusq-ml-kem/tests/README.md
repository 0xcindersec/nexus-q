ML-KEM Test Vectors
===================

The tests in this directory validate that our ML-KEM implementation
successfully validates the NIST ACVP test vectors:

- `acvp_key_gen.rs` and `acvp_encap_decap.rs` run the NIST ACVP known-answer
  tests for ML-KEM key generation and encapsulation/decapsulation (including
  the negative and key-check groups). The vectors and their provenance live in
  `acvp/`; see `acvp/README.md` for the pinned ACVP-Server commit, checksums,
  subset generation, and scope notes. By default the committed subset in
  `acvp/` is used; set `NEXUSQ_ACVP_DIR` to run against the full projections.
- `wycheproof.rs` runs the Project Wycheproof ML-KEM vectors.
- `pkcs8.rs` covers PKCS#8 key encoding round trips.

The ACVP test logic is described in the [ACVP documentation].

[ACVP documentation]: https://github.com/usnistgov/ACVP/tree/2f786fac5b516733b58889d61a8473113ed62ee3/src/ml-kem/sections
