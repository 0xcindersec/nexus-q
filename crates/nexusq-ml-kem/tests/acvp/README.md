# NIST ACVP known-answer tests for ML-KEM (FIPS 203)

This directory holds the pinned NIST ACVP test vectors and provenance
manifests for the ML-KEM KAT harnesses in `crates/nexusq-ml-kem/tests/`:

- `../acvp_key_gen.rs` — ML-KEM key generation (`ML-KEM-keyGen-FIPS203.json`)
- `../acvp_encap_decap.rs` — encapsulation, decapsulation (including the
  negative modified-ciphertext cases), and the encapsulation/decapsulation
  key-check groups (`ML-KEM-encapDecap-FIPS203.json`)

## Disclaimer

These KATs verify known-answer correctness for the tested parameter sets only
(ML-KEM-768 and ML-KEM-1024, the parameter sets exposed by the NEXUS-Q
engine). They are **not** FIPS validation or certification, and no such claim
is made or implied.

## Source and pin

The JSON files are derived from the "internal projection" files published in
the [NIST ACVP-Server repository], pinned to tag `v1.1.0.44`:

| | |
|---|---|
| Repository | <https://github.com/usnistgov/ACVP-Server> |
| Tag | `v1.1.0.44` |
| Commit | [`c719d09ba78c58c8a2083f0967c23fafb2e088bc`](https://github.com/usnistgov/ACVP-Server/commit/c719d09ba78c58c8a2083f0967c23fafb2e088bc) |
| Retrieved | 2026-12-03 |

Upstream full-file SHA-256 checksums (recorded in `SHA256SUMS-full`):

| Suite file | SHA-256 |
|---|---|
| `ML-KEM-keyGen-FIPS203.json` | `1708c2d54d17a53577cd56694c002ef7a6687baaf05d567a077fee770a56d713` |
| `ML-KEM-encapDecap-FIPS203.json` | `42d4cf0816c9998fd43259ffd28773944be096a94dff2140346fa3f6de75f055` |

Download commands (canonical file names matter; the harness and the weekly
workflow use them):

```sh
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files"
curl -o ML-KEM-keyGen-FIPS203.json     "$BASE/ML-KEM-keyGen-FIPS203/internalProjection.json"
curl -o ML-KEM-encapDecap-FIPS203.json "$BASE/ML-KEM-encapDecap-FIPS203/internalProjection.json"
sha256sum -c SHA256SUMS-full   # run from the download directory with this manifest
```

The committed `*.json` files here are **subsets** of those full projections,
regenerated deterministically by `.github/scripts/acvp_subset.py`:

```sh
python3 .github/scripts/acvp_subset.py --source-dir <download-dir>
```

The script keeps every group whose `parameterSet` is ML-KEM-768 or ML-KEM-1024
(all group types: AFT encapsulation, VAL decapsulation with negative
modified-ciphertext cases, and both KeyCheck functions) and the first five
tests per group, preserving upstream order and schema. The full, unfiltered
projections are exercised weekly by `.github/workflows/acvp-kat-weekly.yml`
through the same harnesses (`NEXUSQ_ACVP_DIR`); they are deliberately not
committed (~15.7 MiB for all five ML-KEM/ML-DSA suites).

Committed subset statistics:

| Suite file | Groups | Tests | Bytes |
|---|---:|---:|---:|
| `ML-KEM-keyGen-FIPS203.json` | 2 (tgId 2–3) | 10 | 86,331 |
| `ML-KEM-encapDecap-FIPS203.json` | 8 (tgId 2–3, 5–6, 9–12) | 40 | 396,899 |

Verify the committed files from this directory with `sha256sum -c SHA256SUMS`.

## Harness notes

- Key material is always imported through the validating public constructors
  (`EncapsulationKey::new`, `DecapsulationKey::from_expanded` for the expanded
  ACVP `dk` form, which checks the embedded `H(ek)` per FIPS 203 §7.2). The
  `from_generated_*` constructors bypass that validation and are never used.
- FIPS 203 decapsulation never fails: for the negative modified-ciphertext
  cases (`testPassed: false`) the vector carries the implicit-rejection key,
  so the harness asserts the exact expected shared key in all cases.
- KeyCheck groups assert that the validating constructors accept exactly the
  vectors marked `testPassed: true` and reject the rest (modified `H(ek)`,
  out-of-range encapsulation-key coefficients).
- Deterministic paths: key generation uses `DecapsulationKey::from_seed` with
  the ACVP `d ‖ z` seed; encapsulation uses
  `EncapsulationKey::encapsulate_deterministic` with the ACVP `m`.

## NIST notice

The ACVP-Server repository is published under the following notice, which
covers the test vectors derived here:

> NIST-developed software is provided by NIST as a public service. You may
> use, copy, and distribute copies of the software in any medium, provided
> that you keep intact this entire notice. You may improve, modify, and
> create derivative works of the software or any portion of the software, and
> you may copy and distribute such modifications or works. Modified works
> should carry a notice stating that you changed the software and should note
> the date and nature of any such change. Please explicitly acknowledge the
> National Institute of Standards and Technology as the source of the
> software.
>
> The software developed by NIST employees is not subject to copyright
> protection within the United States.

The subset JSON files in this directory are modified works: they are filtered
extracts of the upstream internal projections, generated on 2026-12-03 by
`.github/scripts/acvp_subset.py` as described above.

[NIST ACVP-Server repository]: https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc
