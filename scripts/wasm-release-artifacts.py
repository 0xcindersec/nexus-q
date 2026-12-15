#!/usr/bin/env python3
"""Assemble and verify the downloadable NEXUS-Q WASM artifact bundle.

The bundle is an Actions artifact, not a GitHub Release or an npm/crates.io
publication. Its filename and manifest identify the exact source commit, so
artifacts built from different commits at the same workspace version are not
interchangeable. The archive is deterministic for identical inputs.
"""

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

PACKAGE_FILES = [
    "nexusq_wasm.d.ts",
    "nexusq_wasm.js",
    "nexusq_wasm_bg.wasm",
    "nexusq_wasm_bg.wasm.d.ts",
    "package.json",
]
BUNDLE_FILES = PACKAGE_FILES + ["build-info.json", "artifact-manifest.json"]
MANIFEST_NAME = "artifact-manifest.json"
SUMS_NAME = "SHA256SUMS"
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def fail(message: str) -> None:
    print(f"wasm artifact check failed: {message}", file=sys.stderr)
    raise SystemExit(1)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def entries(directory: Path, names: list[str]) -> dict:
    result = {}
    for name in names:
        path = directory / name
        if not path.is_file() or path.is_symlink():
            fail(f"missing regular file: {name}")
        result[name] = {"sha256": sha256_file(path), "size": path.stat().st_size}
    return result


def sums_text(file_entries: dict) -> str:
    return "".join(
        f"{entry['sha256']}  {name}\n" for name, entry in sorted(file_entries.items())
    )


def parse_sums(path: Path) -> dict:
    if not path.is_file() or path.is_symlink():
        fail(f"missing regular file: {path.name}")
    result = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9._-]+)", line)
        if not match:
            fail(f"invalid {SUMS_NAME} line: {line!r}")
        digest, name = match.groups()
        if name in result:
            fail(f"duplicate {SUMS_NAME} entry: {name}")
        result[name] = digest
    if not result:
        fail(f"empty {SUMS_NAME}")
    return result


def check_sums(directory: Path, expected_names: list[str]) -> dict:
    listed = parse_sums(directory / SUMS_NAME)
    if sorted(listed) != sorted(expected_names):
        fail(
            f"{SUMS_NAME} coverage mismatch: expected={sorted(expected_names)}, "
            f"listed={sorted(listed)}"
        )
    actual = entries(directory, expected_names)
    for name, entry in actual.items():
        if listed[name] != entry["sha256"]:
            fail(f"{SUMS_NAME} hash mismatch: {name}")
    return actual


def load_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        fail(f"invalid JSON in {path.name}: {error}")
    if not isinstance(value, dict):
        fail(f"JSON root is not an object: {path.name}")
    return value


def validate_package(pkg: Path, build_info: dict, expected_version: str) -> dict:
    if build_info.get("schema") != 2 or build_info.get("package") != "nexusq-wasm":
        fail("unsupported build-info identity or schema")
    if build_info.get("workspace_version") != expected_version:
        fail("build-info workspace_version does not match expected version")
    package_json = load_json(pkg / "package.json")
    if package_json.get("name") != "nexusq-wasm":
        fail("package.json name is not nexusq-wasm")
    if package_json.get("version") != expected_version:
        fail("package.json version does not match expected version")
    actual = entries(pkg, PACKAGE_FILES)
    if build_info.get("files") != actual:
        fail("package files do not match build-info hashes and sizes")
    if not SHA256_RE.fullmatch(str(build_info.get("binary_input_digest_sha256", ""))):
        fail("build-info binary input digest is invalid")
    if not SHA256_RE.fullmatch(str(build_info.get("cargo_lock_sha256", ""))):
        fail("build-info Cargo.lock digest is invalid")
    producer = build_info.get("producer")
    if not isinstance(producer, dict) or not COMMIT_RE.fullmatch(
        str(producer.get("source_commit", ""))
    ):
        fail("build-info producer commit is invalid")
    return actual


def write_deterministic_archive(staging: Path, archive: Path, root_name: str) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        directory = tarfile.TarInfo(root_name)
        directory.type = tarfile.DIRTYPE
        directory.mode = 0o755
        directory.mtime = 0
        directory.uid = directory.gid = 0
        directory.uname = directory.gname = ""
        tar.addfile(directory)
        for name in sorted(BUNDLE_FILES + [SUMS_NAME]):
            data = (staging / name).read_bytes()
            info = tarfile.TarInfo(f"{root_name}/{name}")
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    with archive.open("wb") as output:
        with gzip.GzipFile(filename="", mode="wb", fileobj=output, mtime=0) as gz:
            gz.write(raw.getvalue())


def assemble(args: argparse.Namespace) -> None:
    if not COMMIT_RE.fullmatch(args.source_commit):
        fail("source commit must be a full lowercase Git SHA")
    pkg = Path(args.pkg)
    build_info_path = Path(args.build_info)
    build_info = load_json(build_info_path)
    package_entries = validate_package(pkg, build_info, args.expected_version)

    out = Path(args.out)
    if out.exists() and any(out.iterdir()):
        fail(f"output directory is not empty: {out}")
    out.mkdir(parents=True, exist_ok=True)

    root_name = f"nexusq-wasm-{args.expected_version}-{args.source_commit[:12]}"
    archive_name = f"{root_name}.tar.gz"
    with tempfile.TemporaryDirectory() as temporary:
        staging = Path(temporary)
        for name in PACKAGE_FILES:
            (staging / name).write_bytes((pkg / name).read_bytes())
        (staging / "build-info.json").write_bytes(build_info_path.read_bytes())

        bundle_entries = entries(staging, PACKAGE_FILES + ["build-info.json"])
        manifest = {
            "schema": 1,
            "package": "nexusq-wasm",
            "version": args.expected_version,
            "distribution": "github-actions-artifact",
            "source": {
                "repository": args.repository,
                "commit": args.source_commit,
                "ref": args.source_ref,
                "workflow": args.workflow,
                "workflow_run_id": args.workflow_run_id,
                "workflow_run_attempt": args.workflow_run_attempt,
            },
            "archive": {
                "filename": archive_name,
                "root_directory": root_name,
                "format": "tar.gz",
                "deterministic": True,
            },
            "provenance": {
                "build_info_producer": build_info["producer"],
                "binary_input_digest_sha256": build_info[
                    "binary_input_digest_sha256"
                ],
                "cargo_lock_sha256": build_info["cargo_lock_sha256"],
                "tools": build_info["tools"],
                "build_flags": build_info["build_flags"],
            },
            "files": bundle_entries,
            "checksum_coverage": (
                "The SHA256SUMS inside the archive covers every bundled file "
                "except itself; the SHA256SUMS beside the archive covers the "
                "archive and artifact-manifest.json."
            ),
            "identity_note": (
                "The version alone does not identify this bundle. Verify the "
                "source commit, archive hash, and GitHub attestation; do not "
                "substitute an artifact built from another commit."
            ),
        }
        manifest_text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
        (staging / MANIFEST_NAME).write_text(manifest_text, encoding="utf-8")
        internal_entries = entries(staging, BUNDLE_FILES)
        (staging / SUMS_NAME).write_text(sums_text(internal_entries), encoding="utf-8")

        archive = out / archive_name
        write_deterministic_archive(staging, archive, root_name)
        (out / MANIFEST_NAME).write_text(manifest_text, encoding="utf-8")

    external_entries = entries(out, [archive_name, MANIFEST_NAME])
    (out / SUMS_NAME).write_text(sums_text(external_entries), encoding="utf-8")
    verify_bundle(out, args.source_commit, args.expected_version)
    print(f"assembled {archive_name}")
    print(f"archive_sha256={external_entries[archive_name]['sha256']}")
    print(f"archive_size={external_entries[archive_name]['size']}")
    print(f"package_files={len(package_entries)}")


def verify_bundle(dist: Path, expected_commit: str, expected_version: str) -> None:
    if not COMMIT_RE.fullmatch(expected_commit):
        fail("expected commit must be a full lowercase Git SHA")
    manifest = load_json(dist / MANIFEST_NAME)
    if manifest.get("schema") != 1 or manifest.get("package") != "nexusq-wasm":
        fail("unsupported artifact manifest identity or schema")
    if manifest.get("version") != expected_version:
        fail("artifact manifest version does not match expected version")
    if manifest.get("distribution") != "github-actions-artifact":
        fail("artifact manifest distribution is not github-actions-artifact")
    source = manifest.get("source")
    if not isinstance(source, dict) or source.get("commit") != expected_commit:
        fail("artifact manifest source commit does not match expected commit")
    archive_info = manifest.get("archive")
    if not isinstance(archive_info, dict):
        fail("artifact manifest archive block is missing")
    root_name = f"nexusq-wasm-{expected_version}-{expected_commit[:12]}"
    archive_name = f"{root_name}.tar.gz"
    if archive_info.get("filename") != archive_name:
        fail("artifact archive filename does not identify version and commit")
    if archive_info.get("root_directory") != root_name:
        fail("artifact archive root directory mismatch")

    actual_dist = sorted(p.name for p in dist.iterdir())
    expected_dist = sorted([archive_name, MANIFEST_NAME, SUMS_NAME])
    if actual_dist != expected_dist:
        fail(f"distribution files mismatch: expected={expected_dist}, actual={actual_dist}")
    check_sums(dist, [archive_name, MANIFEST_NAME])

    with tempfile.TemporaryDirectory() as temporary:
        extracted = Path(temporary)
        try:
            with tarfile.open(dist / archive_name, "r:gz") as tar:
                members = tar.getmembers()
                expected_members = [root_name] + [
                    f"{root_name}/{name}" for name in sorted(BUNDLE_FILES + [SUMS_NAME])
                ]
                actual_members = [member.name.rstrip("/") for member in members]
                if actual_members != expected_members:
                    fail(
                        "archive members mismatch: "
                        f"expected={expected_members}, actual={actual_members}"
                    )
                for member in members:
                    pure = PurePosixPath(member.name)
                    if pure.is_absolute() or ".." in pure.parts:
                        fail(f"unsafe archive member: {member.name}")
                    if member.name.rstrip("/") == root_name:
                        if not member.isdir():
                            fail("archive root is not a directory")
                        continue
                    if not member.isfile() or member.issym() or member.islnk():
                        fail(f"archive member is not a regular file: {member.name}")
                    source_file = tar.extractfile(member)
                    if source_file is None:
                        fail(f"cannot read archive member: {member.name}")
                    (extracted / pure.name).write_bytes(source_file.read())
        except (OSError, tarfile.TarError) as error:
            fail(f"invalid artifact archive: {error}")

        internal_actual = check_sums(extracted, BUNDLE_FILES)
        internal_manifest = load_json(extracted / MANIFEST_NAME)
        if internal_manifest != manifest:
            fail("manifest inside archive differs from manifest beside archive")
        if manifest.get("files") != {
            name: internal_actual[name]
            for name in PACKAGE_FILES + ["build-info.json"]
        }:
            fail("manifest file hashes and sizes do not match archive contents")
        build_info = load_json(extracted / "build-info.json")
        validate_package(extracted, build_info, expected_version)
        provenance = manifest.get("provenance")
        if not isinstance(provenance, dict):
            fail("artifact manifest provenance block is missing")
        expected_provenance = {
            "build_info_producer": build_info["producer"],
            "binary_input_digest_sha256": build_info["binary_input_digest_sha256"],
            "cargo_lock_sha256": build_info["cargo_lock_sha256"],
            "tools": build_info["tools"],
            "build_flags": build_info["build_flags"],
        }
        if provenance != expected_provenance:
            fail("artifact manifest provenance does not match build-info.json")


def verify(args: argparse.Namespace) -> None:
    verify_bundle(Path(args.dist), args.expected_commit, args.expected_version)
    print("wasm artifact bundle check passed")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    assemble_parser = subparsers.add_parser("assemble")
    assemble_parser.add_argument("--pkg", required=True)
    assemble_parser.add_argument("--build-info", required=True)
    assemble_parser.add_argument("--out", required=True)
    assemble_parser.add_argument("--expected-version", required=True)
    assemble_parser.add_argument("--repository", required=True)
    assemble_parser.add_argument("--source-commit", required=True)
    assemble_parser.add_argument("--source-ref", required=True)
    assemble_parser.add_argument("--workflow", required=True)
    assemble_parser.add_argument("--workflow-run-id", required=True)
    assemble_parser.add_argument("--workflow-run-attempt", required=True)

    verify_parser = subparsers.add_parser("verify")
    verify_parser.add_argument("--dist", required=True)
    verify_parser.add_argument("--expected-commit", required=True)
    verify_parser.add_argument("--expected-version", required=True)

    args = parser.parse_args()
    if args.command == "assemble":
        assemble(args)
    else:
        verify(args)


if __name__ == "__main__":
    main()
