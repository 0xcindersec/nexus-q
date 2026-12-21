#!/usr/bin/env python3
"""Negative tests for check-rust-toolchain-policy.py (run in CI)."""
from __future__ import annotations
import importlib.util, shutil, tempfile
from pathlib import Path
ROOT=Path.cwd()
spec=importlib.util.spec_from_file_location("checker", ROOT/".github/scripts/check-rust-toolchain-policy.py")
checker=importlib.util.module_from_spec(spec); spec.loader.exec_module(checker)
FILES=[".github/rust-toolchain-policy.toml","Cargo.toml","crates/nexusq-ml-kem/Cargo.toml","crates/nexusq-ml-dsa/Cargo.toml","Dockerfile",".github/workflows/ci.yml",".github/workflows/publish-packages.yml",".github/workflows/publish-image.yml",".github/workflows/sdk-runtime.yml",".github/workflows/release.yml",".github/dependabot.yml","docs/TOOLCHAIN_POLICY.md","compose.yaml"]
def fixture():
    td=tempfile.TemporaryDirectory(); base=Path(td.name)
    for rel in FILES:
        dst=base/rel; dst.parent.mkdir(parents=True,exist_ok=True); shutil.copyfile(ROOT/rel,dst)
    return td,base
def mutate(base,rel,old,new):
    p=base/rel; t=p.read_text(); assert old in t,(rel,old); p.write_text(t.replace(old,new,1))
cases=[
 ("wrong MSRV", lambda b: mutate(b,"Cargo.toml",'rust-version = "1.88"','rust-version = "1.89"')),
 ("wrong standalone", lambda b: mutate(b,"crates/nexusq-ml-kem/Cargo.toml",'rust-version = "1.85"','rust-version = "1.88"')),
 ("wrong builder digest", lambda b: mutate(b,"Dockerfile","sha256:e8e9a265","sha256:0000a265")),
 ("stable producer", lambda b: mutate(b,".github/workflows/sdk-runtime.yml","toolchain: 1.100.1","toolchain: stable")),
 ("stable tag producer", lambda b: (b/".github/workflows/sdk-runtime.yml").write_text((b/".github/workflows/sdk-runtime.yml").read_text()+"\n# dtolnay/rust-toolchain@stable\n")),
 ("unpinned action", lambda b: mutate(b,".github/workflows/sdk-runtime.yml","d915a31d3cb64096b97269d1c7dd6373c82e7d31","master")),
 ("policy MSRV diverges", lambda b: mutate(b,".github/rust-toolchain-policy.toml",'msrv = "1.88"','msrv = "1.89"')),
 ("policy builder diverges", lambda b: mutate(b,".github/rust-toolchain-policy.toml",'builder_rust = "1.100.1"','builder_rust = "1.100.2"')),
 ("compose provenance arg missing", lambda b: mutate(b,"compose.yaml","CARGO_LOCK_SHA256: ${CARGO_LOCK_SHA256:-unknown}","CARGO_LOCK_SHA256: unknown")),
 ("sdk manifest builder_rust diverges", lambda b: mutate(b,".github/workflows/sdk-runtime.yml",'"builder_rust": "1.100.1"','"builder_rust": "1.100.2"')),
 ("dockerfile rustc version check diverges", lambda b: mutate(b,"Dockerfile",'grep -Fx "rustc 1.100.1"','grep -Fx "rustc 1.100.2"')),
 ("release builder digest diverges", lambda b: mutate(b,".github/workflows/release.yml","sha256:e8e9a265","sha256:0000a265")),
 ("release environment missing", lambda b: mutate(b,".github/workflows/release.yml","environment: release-production","environment: production")),
 ("release action unpinned", lambda b: mutate(b,".github/workflows/release.yml","actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1","actions/checkout@v7")),
 ("release draft missing", lambda b: mutate(b,".github/workflows/release.yml","--draft \\","--prerelease \\")),
 ("release environment on wrong job", lambda b: mutate(b,".github/workflows/release.yml","    environment: release-production\n","")),
 ("release apt snapshot diverges", lambda b: mutate(b,".github/workflows/release.yml",'APT_SNAPSHOT: "20261213T000000Z"','APT_SNAPSHOT: "20261214T000000Z"')),
 ("release provenance fabricates tag", lambda b: mutate(b,".github/workflows/release.yml",'RELEASE_TAG="${{ needs.validate.outputs.release_tag }}"','RELEASE_TAG="v${VERSION}"')),
 ("release sbom validation missing", lambda b: mutate(b,".github/workflows/release.yml","scripts/validate-release-sbom.py","scripts/validate-sbom.py")),
 ("dockerfile rustc version fallback diverges", lambda b: mutate(b,"Dockerfile",r"'^rustc 1\.100\.1 \('",r"'^rustc 1\.100\.2 \('")),
]
assert checker.validate(ROOT)==[], checker.validate(ROOT)
for name,fn in cases:
    td,base=fixture()
    with td:
        fn(base); errors=checker.validate(base)
        assert errors, f"negative case did not fail: {name}"
        print(f"negative OK: {name}: {errors[0]}")
print("toolchain policy negative tests OK")
