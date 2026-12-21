#!/usr/bin/env python3
"""Regenerate the committed ACVP KAT subsets from pinned NIST ACVP-Server projections.

The per-PR KAT harnesses in crates/nexusq-ml-kem/tests/ and
crates/nexusq-ml-dsa/tests/ run against small subset JSON files committed under
each crate's tests/acvp/ directory. This script regenerates those subsets from
the full upstream ACVP "internalProjection" files so the provenance chain is
reproducible end to end:

1. Download the five full projections at the pinned ACVP-Server commit
   (see crates/nexusq-ml-kem/tests/acvp/README.md and
   crates/nexusq-ml-dsa/tests/acvp/README.md for the exact curl commands).
2. Run this script with --source-dir pointing at the download directory.
3. The script verifies each source file against the committed SHA256SUMS-full
   manifest, then writes one filtered subset per suite.

Filtering rules (deterministic, no hand-picking):

- Keep only groups whose parameterSet is in scope for the NEXUS-Q engine
  (ML-KEM-768, ML-KEM-1024, ML-DSA-65).
- Drop ML-DSA sigGen groups with externalMu=true: the corresponding
  raw_sign_mu entry point is pub(crate), so the harness cannot exercise them.
  (ML-DSA sigVer externalMu groups stay: VerifyingKey::verify_mu is public.)
- Within preHash groups, keep only tests whose hashAlg is SHAKE-256: the
  in-tree ML-DSA fork implements the SHAKE-256 pre-hash only. This filter is
  applied before truncation so every committed preHash vector is executable
  (the single SHAKE-256 test per upstream group would otherwise fall outside
  the first tests of the group).
- Keep the first --tests-per-group remaining tests of every in-scope group,
  preserving upstream group order and test order. Every group type (AFT/VAL,
  KeyCheck, pure/preHash, deterministic/hedged) is therefore represented by
  vectors the harness actually executes.

The output keeps the exact upstream JSON schema, so the test harnesses parse
subset and full files identically; the weekly full-suite workflow points the
same harnesses at unfiltered projections via NEXUSQ_ACVP_DIR. The harnesses
apply the same scope rules at runtime (out-of-scope groups and non-SHAKE-256
preHash tests are skipped and counted), which is what makes the full suite
runnable through the identical code path.
"""

import argparse
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]

# Suite file name -> directory (relative to the repository root) that holds
# the committed subset and the SHA256SUMS-full manifest for that suite.
SUITES = {
    "ML-KEM-keyGen-FIPS203.json": "crates/nexusq-ml-kem/tests/acvp",
    "ML-KEM-encapDecap-FIPS203.json": "crates/nexusq-ml-kem/tests/acvp",
    "ML-DSA-keyGen-FIPS204.json": "crates/nexusq-ml-dsa/tests/acvp",
    "ML-DSA-sigGen-FIPS204.json": "crates/nexusq-ml-dsa/tests/acvp",
    "ML-DSA-sigVer-FIPS204.json": "crates/nexusq-ml-dsa/tests/acvp",
}

IN_SCOPE_PARAMETER_SETS = {"ML-KEM-768", "ML-KEM-1024", "ML-DSA-65"}

# The in-tree ML-DSA fork implements the SHAKE-256 pre-hash only; preHash
# tests using any other hash algorithm are out of scope.
SUPPORTED_PREHASH_ALGS = {"SHAKE-256"}


def sha256_hex(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(manifest_path: Path) -> dict:
    """Parse a sha256sum-format manifest into {file name: expected hex digest}."""
    entries = {}
    for line in manifest_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, _, name = line.partition(" ")
        entries[name.lstrip("*").strip()] = digest
    return entries


def group_in_scope(suite_name: str, group: dict) -> bool:
    if group["parameterSet"] not in IN_SCOPE_PARAMETER_SETS:
        return False
    # raw_sign_mu is pub(crate); sigGen externalMu groups cannot be exercised.
    if suite_name == "ML-DSA-sigGen-FIPS204.json" and group.get("externalMu") is True:
        return False
    return True


def test_in_scope(group: dict, test: dict) -> bool:
    if group.get("preHash") == "preHash":
        return test.get("hashAlg") in SUPPORTED_PREHASH_ALGS
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--source-dir",
        required=True,
        type=Path,
        help="directory containing the five full projections under their "
        "canonical suite names (see SUITES in this script)",
    )
    parser.add_argument(
        "--tests-per-group",
        type=int,
        default=5,
        help="number of leading tests kept per in-scope group (default: 5)",
    )
    parser.add_argument(
        "--skip-checksum-verify",
        action="store_true",
        help="do not verify source files against the committed SHA256SUMS-full "
        "manifests (only for moving to a new pinned ACVP-Server commit)",
    )
    args = parser.parse_args()

    total_tests = 0
    total_bytes = 0
    for suite_name, out_dir_rel in SUITES.items():
        source_path = args.source_dir / suite_name
        if not source_path.is_file():
            print(f"error: missing source file {source_path}", file=sys.stderr)
            return 1

        out_dir = REPO_ROOT / out_dir_rel
        manifest_path = out_dir / "SHA256SUMS-full"
        if not args.skip_checksum_verify:
            expected = load_manifest(manifest_path).get(suite_name)
            if expected is None:
                print(
                    f"error: {suite_name} not listed in {manifest_path}",
                    file=sys.stderr,
                )
                return 1
            actual = sha256_hex(source_path)
            if actual != expected:
                print(
                    f"error: SHA-256 mismatch for {source_path}\n"
                    f"  expected {expected}\n"
                    f"  actual   {actual}\n"
                    "  refusing to extract subsets from unverified input",
                    file=sys.stderr,
                )
                return 1

        projection = json.loads(source_path.read_text(encoding="utf-8"))
        kept_groups = []
        skipped_groups = 0
        skipped_tests = 0
        for group in projection["testGroups"]:
            if not group_in_scope(suite_name, group):
                skipped_groups += 1
                continue
            in_scope_tests = [t for t in group["tests"] if test_in_scope(group, t)]
            skipped_tests += len(group["tests"]) - len(in_scope_tests)
            tests = in_scope_tests[: args.tests_per_group]
            if not tests:
                print(
                    f"error: group tgId {group['tgId']} of {suite_name} has no "
                    "in-scope tests",
                    file=sys.stderr,
                )
                return 1
            kept_groups.append({**group, "tests": tests})

        if not kept_groups:
            print(f"error: no in-scope groups found in {suite_name}", file=sys.stderr)
            return 1

        subset = {**projection, "testGroups": kept_groups}
        out_path = out_dir / suite_name
        # Match the upstream layout (2-space indent) so subsets diff cleanly
        # against the pinned projections.
        payload = json.dumps(subset, indent=2) + "\n"
        out_path.write_text(payload, encoding="utf-8")

        n_tests = sum(len(g["tests"]) for g in kept_groups)
        total_tests += n_tests
        total_bytes += len(payload.encode("utf-8"))
        print(
            f"{suite_name}: {len(kept_groups)} groups kept, "
            f"{skipped_groups} out-of-scope groups dropped, "
            f"{skipped_tests} out-of-scope preHash tests dropped, "
            f"{n_tests} tests -> {out_path.relative_to(REPO_ROOT)} "
            f"({len(payload.encode('utf-8'))} bytes)"
        )

    print(f"total: {total_tests} tests, {total_bytes} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
