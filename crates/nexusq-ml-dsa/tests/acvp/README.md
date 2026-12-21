# NIST ACVP known-answer tests for ML-DSA (FIPS 204)

This directory holds the pinned NIST ACVP test vectors and provenance
manifests for the ML-DSA KAT harnesses in `crates/nexusq-ml-dsa/tests/`:

- `../acvp_key_gen.rs` — ML-DSA key generation (`ML-DSA-keyGen-FIPS204.json`)
- `../acvp_sig_gen.rs` — signature generation, deterministic and hedged
  (`ML-DSA-sigGen-FIPS204.json`)
- `../acvp_sig_ver.rs` — signature verification, valid and negative cases
  (`ML-DSA-sigVer-FIPS204.json`)

## Disclaimer

These KATs verify known-answer correctness for the tested parameter set only
(ML-DSA-65, the parameter set exposed by the NEXUS-Q engine). They are
**not** FIPS validation or certification, and no such claim is made or
implied.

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
| `ML-DSA-keyGen-FIPS204.json` | `d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c` |
| `ML-DSA-sigGen-FIPS204.json` | `ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6` |
| `ML-DSA-sigVer-FIPS204.json` | `4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a` |

Download commands (canonical file names matter; the harness and the weekly
workflow use them):

```sh
BASE="https://raw.githubusercontent.com/usnistgov/ACVP-Server/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files"
curl -o ML-DSA-keyGen-FIPS204.json "$BASE/ML-DSA-keyGen-FIPS204/internalProjection.json"
curl -o ML-DSA-sigGen-FIPS204.json "$BASE/ML-DSA-sigGen-FIPS204/internalProjection.json"
curl -o ML-DSA-sigVer-FIPS204.json "$BASE/ML-DSA-sigVer-FIPS204/internalProjection.json"
sha256sum -c SHA256SUMS-full   # run from the download directory with this manifest
```

The committed `*.json` files here are **subsets** of those full projections,
regenerated deterministically by `.github/scripts/acvp_subset.py`:

```sh
python3 .github/scripts/acvp_subset.py --source-dir <download-dir>
```

The script keeps every ML-DSA-65 group type and the first five in-scope tests
per group, preserving upstream order and schema. The full, unfiltered
projections are exercised weekly by `.github/workflows/acvp-kat-weekly.yml`
through the same harnesses (`NEXUSQ_ACVP_DIR`); they are deliberately not
committed (~15.7 MiB for all five ML-KEM/ML-DSA suites).

Committed subset statistics:

| Suite file | Groups | Tests | Bytes |
|---|---:|---:|---:|
| `ML-DSA-keyGen-FIPS204.json` | 1 (tgId 2) | 5 | 61,069 |
| `ML-DSA-sigGen-FIPS204.json` | 6 (tgId 3–4, 10, 15–16, 22) | 22 | 556,868 |
| `ML-DSA-sigVer-FIPS204.json` | 4 (tgId 3–4, 9–10) | 16 | 387,899 |

Verify the committed files from this directory with `sha256sum -c SHA256SUMS`.

## Scope and documented skips

- **Parameter sets:** only ML-DSA-65 groups run; ML-DSA-44/87 groups are out
  of engine scope and are skipped (counted) by the harnesses.
- **preHash groups:** the in-tree ML-DSA fork implements the SHAKE-256
  pre-hash only, so preHash tests whose `hashAlg` is not `SHAKE-256` are
  skipped (counted) at runtime. The subset already filters to SHAKE-256 tests
  so every committed preHash vector executes. The message representative is
  built per FIPS 204 HashML-DSA:
  `M' = 0x01 ‖ len(ctx) ‖ ctx ‖ OID(SHAKE-256) ‖ SHAKE256(M, 64)`.
  Note the upstream sigVer projections contain exactly one SHAKE-256 test per
  preHash group and it is a negative case, so positive preHash verification
  is covered by the sigGen preHash groups, not by sigVer.
- **sigGen externalMu groups are skipped entirely:** the mu-level signing
  entry point (`ExpandedSigningKey::raw_sign_mu`) is `pub(crate)`, so the
  harness cannot exercise those groups without changing the implementation,
  which is out of scope for this test-only change. sigVer externalMu groups
  do run: `VerifyingKey::verify_mu` is public.
- **Deterministic and hedged sigGen:** the harness builds the pure-mode
  prefix `M' = 0x00 ‖ len(ctx) ‖ ctx ‖ M` itself and signs with
  `ExpandedSigningKey::sign_internal` using `rnd = 0^32` (deterministic) or
  the per-test `rnd` (hedged), comparing the full encoded signature.
- **sigVer negatives:** every test asserts that the verification outcome
  matches `testPassed`, covering the modified-message and
  modified-commitment/hint/z signature cases; an undecodable signature counts
  as a failed verification.
- **Key import:** sigGen/sigVer import the ACVP expanded `sk` via the
  deprecated-but-public `ExpandedSigningKey::from_expanded` (the only import
  path for that form); key generation itself is the seed-based
  `ML-DSA.KeyGen_internal` path.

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
