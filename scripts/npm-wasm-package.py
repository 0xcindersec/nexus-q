#!/usr/bin/env python3
"""Assemble and verify the independent @nexusq/wasm npm package staging dir.

This never publishes anything. It stages the committed, provenance-verified
web package (site/playground/pkg) under its own npm identity and version,
adds README, full MIT/Apache-2.0 licenses, build-info.json, a manifest and
SHA256SUMS, and verifies the result. `npm pack --dry-run` runs in CI.
"""
import argparse
import hashlib
import json
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "site" / "playground" / "pkg"
NAME = "@nexusq/wasm"
VERSION = "0.1.0"
BINARY_FILES = [
    "nexusq_wasm.js",
    "nexusq_wasm_bg.wasm",
    "nexusq_wasm.d.ts",
    "nexusq_wasm_bg.wasm.d.ts",
]
STAGED_FILES = BINARY_FILES + [
    "package.json",
    "README.md",
    "LICENSE-MIT",
    "LICENSE-APACHE",
    "build-info.json",
    "artifact-manifest.json",
    "SHA256SUMS",
]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package_json() -> dict:
    return {
        "name": NAME,
        "version": VERSION,
        "description": (
            "Experimental WebAssembly bridge for the NEXUS-Q post-quantum "
            "cryptographic core (Sealed v1 hybrid encryption for the web)"
        ),
        "type": "module",
        "license": "MIT OR Apache-2.0",
        "repository": {
            "type": "git",
            "url": "git+https://github.com/lecodev-26/nexus-q.git",
        },
        "homepage": "https://nexus-q.link",
        "keywords": ["post-quantum", "cryptography", "wasm", "webassembly", "pqc"],
        "main": "./nexusq_wasm.js",
        "types": "./nexusq_wasm.d.ts",
        "exports": {
            ".": {
                "types": "./nexusq_wasm.d.ts",
                "import": "./nexusq_wasm.js",
                "default": "./nexusq_wasm.js",
            },
            "./nexusq_wasm_bg.wasm": "./nexusq_wasm_bg.wasm",
            "./package.json": "./package.json",
        },
        "files": STAGED_FILES,
        "sideEffects": False,
        "publishConfig": {"access": "public"},
        # No "engines" field: this is a web-target package for browsers and
        # web bundlers; Node.js compatibility is not declared or promised.
    }


def assemble(out: Path, packaging_commit: str) -> None:
    build_info = json.loads((PKG / "build-info.json").read_text())
    # Refuse to stage binaries that do not match their recorded provenance.
    for name in BINARY_FILES:
        recorded = build_info["files"][name]
        actual = PKG / name
        if sha256(actual) != recorded["sha256"] or actual.stat().st_size != recorded["size"]:
            sys.exit(f"provenance mismatch for {name}; refusing to stage")

    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name in BINARY_FILES:
        shutil.copyfile(PKG / name, out / name)
    shutil.copyfile(PKG / "build-info.json", out / "build-info.json")
    shutil.copyfile(ROOT / "packaging" / "npm-wasm" / "README.md", out / "README.md")
    shutil.copyfile(ROOT / "LICENSE-MIT", out / "LICENSE-MIT")
    shutil.copyfile(ROOT / "LICENSE-APACHE", out / "LICENSE-APACHE")
    (out / "package.json").write_text(json.dumps(package_json(), indent=2) + "\n")

    manifest = {
        "schema": 1,
        "package": NAME,
        "version": VERSION,
        "distribution": "independent npm package; versioning is its own SemVer line",
        # packaging_commit is the workflow commit that assembled this npm
        # staging package (on pull_request events, $GITHUB_SHA is GitHub's
        # temporary merge ref). binary_source_commit is the commit that
        # actually produced the WASM binaries, from build-info.json.
        "packaging_commit": packaging_commit,
        "binary_source_commit": build_info["producer"]["source_commit"],
        "source_repository": "https://github.com/lecodev-26/nexus-q",
        "workspace_version_at_source": build_info["workspace_version"],
        "producer": build_info["producer"],
        "binary_input_digest_sha256": build_info["binary_input_digest_sha256"],
        "cargo_lock_sha256": build_info["cargo_lock_sha256"],
        "tools": build_info["tools"],
        "build_flags": build_info["build_flags"],
        "attestations": (
            "GitHub build-provenance attestations for the WASM artifact bundle "
            "are produced and verified by .github/workflows/playground-wasm.yml; "
            "verify with: gh attestation verify <file> --repo lecodev-26/nexus-q"
        ),
        "files": {},
    }
    for name in STAGED_FILES:
        if name in ("artifact-manifest.json", "SHA256SUMS"):
            continue
        path = out / name
        manifest["files"][name] = {"sha256": sha256(path), "size": path.stat().st_size}
    (out / "artifact-manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    )
    lines = [
        f"{sha256(out / name)}  {name}" for name in STAGED_FILES if name != "SHA256SUMS"
    ]
    (out / "SHA256SUMS").write_text("\n".join(lines) + "\n")
    print(f"staged {NAME}@{VERSION} packaged at {packaging_commit} in {out}")


def verify(out: Path, packaging_commit: str) -> None:
    present = sorted(p.name for p in out.iterdir() if p.is_file())
    if present != sorted(STAGED_FILES):
        sys.exit(f"staged files {present} != expected {sorted(STAGED_FILES)}")
    pkg = json.loads((out / "package.json").read_text())
    if pkg["name"] != NAME or pkg["version"] != VERSION:
        sys.exit("package identity mismatch")
    if pkg["files"] != STAGED_FILES or pkg["publishConfig"]["access"] != "public":
        sys.exit("package files/publishConfig mismatch")
    if "engines" in pkg:
        sys.exit("package must not declare engines; Node.js is not supported")
    for target in ("./nexusq_wasm.js", "./nexusq_wasm.d.ts", "./nexusq_wasm_bg.wasm"):
        if not (out / target[2:]).is_file():
            sys.exit(f"exports target missing: {target}")
    manifest = json.loads((out / "artifact-manifest.json").read_text())
    if "source_commit" in manifest:
        sys.exit("manifest must use packaging_commit/binary_source_commit, not source_commit")
    if manifest["packaging_commit"] != packaging_commit:
        sys.exit("manifest packaging commit mismatch")
    if manifest["package"] != NAME or manifest["version"] != VERSION:
        sys.exit("manifest identity mismatch")
    # Manifest must list exactly the staged files it can hash (itself and
    # SHA256SUMS excluded): no missing entries, no extras.
    manifest_expected = sorted(
        name for name in STAGED_FILES if name not in ("artifact-manifest.json", "SHA256SUMS")
    )
    if sorted(manifest["files"]) != manifest_expected:
        sys.exit(
            f"manifest files {sorted(manifest['files'])} != expected {manifest_expected}"
        )
    for name, recorded in manifest["files"].items():
        path = out / name
        if sha256(path) != recorded["sha256"] or path.stat().st_size != recorded["size"]:
            sys.exit(f"manifest mismatch for {name}")
    # Provenance fields must match the staged build-info.json exactly, and
    # the staged binaries must match the hashes build-info.json records.
    build_info = json.loads((out / "build-info.json").read_text())
    provenance_pairs = {
        "binary_source_commit": build_info["producer"]["source_commit"],
        "producer": build_info["producer"],
        "binary_input_digest_sha256": build_info["binary_input_digest_sha256"],
        "cargo_lock_sha256": build_info["cargo_lock_sha256"],
        "tools": build_info["tools"],
        "build_flags": build_info["build_flags"],
        "workspace_version_at_source": build_info["workspace_version"],
    }
    for field, expected in provenance_pairs.items():
        if manifest[field] != expected:
            sys.exit(f"manifest provenance field {field} != build-info.json")
    if sorted(build_info["files"]) != sorted(BINARY_FILES + ["package.json"]):
        sys.exit("build-info.json file set mismatch")
    for name in BINARY_FILES:
        recorded = build_info["files"][name]
        path = out / name
        if sha256(path) != recorded["sha256"] or path.stat().st_size != recorded["size"]:
            sys.exit(f"build-info.json mismatch for {name}")
    # SHA256SUMS must cover exactly the staged files except itself, once each.
    sums_expected = sorted(name for name in STAGED_FILES if name != "SHA256SUMS")
    seen = []
    for line in (out / "SHA256SUMS").read_text().splitlines():
        parts = line.split("  ", 1)
        if len(parts) != 2 or len(parts[0]) != 64:
            sys.exit(f"SHA256SUMS malformed line: {line!r}")
        digest, name = parts
        seen.append(name)
        if name not in sums_expected:
            sys.exit(f"SHA256SUMS unexpected entry: {name}")
        if sha256(out / name) != digest:
            sys.exit(f"SHA256SUMS mismatch for {name}")
    if len(seen) != len(set(seen)):
        sys.exit("SHA256SUMS has duplicate entries")
    if sorted(seen) != sums_expected:
        sys.exit(f"SHA256SUMS covers {sorted(seen)} != expected {sums_expected}")
    for license_name in ("LICENSE-MIT", "LICENSE-APACHE"):
        if (out / license_name).read_bytes() != (ROOT / license_name).read_bytes():
            sys.exit(f"{license_name} differs from repository license")
    print(f"verified {NAME}@{VERSION} staging in {out}")


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    for command in ("assemble", "verify"):
        p = sub.add_parser(command)
        p.add_argument("--out", required=True, type=Path)
        p.add_argument("--packaging-commit", required=True)
    args = parser.parse_args()
    if args.command == "assemble":
        assemble(args.out, args.packaging_commit)
    else:
        verify(args.out, args.packaging_commit)


if __name__ == "__main__":
    main()
