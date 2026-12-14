#!/usr/bin/env python3
"""Check NEXUS-Q Rust toolchain policy consistency.

Fails closed when the machine-readable policy, Cargo manifests,
Dockerfile, Dependabot config, or official-producer workflows diverge.
`@stable` is allowed only for non-official CI detection jobs; the
historical v4.2.0 workflow is the single documented exemption.
"""
from __future__ import annotations
import re, sys, tomllib
from pathlib import Path

def validate(root: Path) -> list[str]:
    errors=[]
    def err(m): errors.append(m)
    def text(p):
        f=root/p
        if not f.is_file(): err(f"missing {p}"); return ""
        return f.read_text(encoding="utf-8")
    try:
        policy=tomllib.loads(text(".github/rust-toolchain-policy.toml"))
    except Exception as e:
        return [f"invalid policy TOML: {e}"]
    msrv=policy.get("msrv"); standalone=policy.get("standalone_msrv")
    builder=policy.get("builder_rust"); image=policy.get("builder_image")
    digest=policy.get("builder_image_digest")
    action=policy.get("rust_toolchain_action"); action_sha=policy.get("rust_toolchain_action_sha")
    if msrv!="1.88": err(f"policy msrv must be 1.88, got {msrv!r}")
    if standalone!="1.85": err(f"policy standalone_msrv must be 1.85, got {standalone!r}")
    if builder!="1.100.1": err(f"policy builder_rust must be 1.100.1, got {builder!r}")
    if image!=f"rust:{builder}-bookworm": err("policy builder_image does not match builder_rust")
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", digest or ""): err("policy builder digest malformed")
    if not re.fullmatch(r"[0-9a-f]{40}", action_sha or ""): err("rust-toolchain action SHA malformed")
    if (root/"rust-toolchain.toml").exists(): err("root rust-toolchain.toml is forbidden by policy")
    cargo=text("Cargo.toml")
    if not re.search(rf'(?m)^rust-version = "{re.escape(msrv or "")}"$', cargo): err("workspace rust-version != policy MSRV")
    for crate in policy.get("standalone_crates",[]):
        t=text(f"crates/{crate}/Cargo.toml")
        if not re.search(rf'(?m)^rust-version = "{re.escape(standalone or "")}"$', t): err(f"{crate} rust-version != standalone MSRV")
    docker=text("Dockerfile")
    if f"FROM {image}@{digest} AS builder" not in docker: err("Dockerfile builder image/digest != policy")
    if f'io.nexusq.builder.rust-version="{builder}"' not in docker: err("Dockerfile missing builder rust-version label")
    if f'io.nexusq.builder.image-digest="{digest}"' not in docker: err("Dockerfile missing builder digest label")
    if "cargo-lock-sha256" not in docker: err("Dockerfile missing Cargo.lock provenance label")
    ci=text(".github/workflows/ci.yml")
    if "dtolnay/rust-toolchain@1.88.0" not in ci: err("CI MSRV job must use Rust 1.88.0")
    if "check-rust-toolchain-policy.py" not in ci: err("CI must run toolchain policy checker")
    if "check-rust-toolchain-policy.test.py" not in ci: err("CI must run toolchain policy negative tests")
    pub=text(".github/workflows/publish-packages.yml")
    if "dtolnay/rust-toolchain@1.88.0" not in pub: err("publish-packages must stay on Rust 1.88.0")
    if "rustc --version" not in pub or "1.88.0" not in pub: err("publish-packages must explicitly validate MSRV rustc")
    dep=text(".github/dependabot.yml")
    if 'dependency-name: "dtolnay/rust-toolchain"' not in dep: err("Dependabot must ignore dtolnay/rust-toolchain")
    if 'dependency-name: "rust"' not in dep: err("Dependabot must constrain Docker rust updates")
    for upd in ("version-update:semver-minor","version-update:semver-major"):
        if upd not in dep: err(f"Dependabot Docker rust ignore missing {upd}")
    producers=policy.get("official_producer_workflows",[])
    for name in producers:
        p=root/".github/workflows"/name
        if not p.is_file():
            if name=="release.yml": continue
            err(f"official producer workflow missing: {name}"); continue
        t=p.read_text(encoding="utf-8")
        if "rust-toolchain@stable" in t: err(f"{name}: @stable must not produce official artifacts")
        if "rust-toolchain@1.100.1" in t: err(f"{name}: dtolnay tag must not be used as toolchain version")
        if "dtolnay/rust-toolchain@" in t:
            if f"{action}@{action_sha}" not in t: err(f"{name}: rust-toolchain action not pinned to policy SHA")
            if f"toolchain: {builder}" not in t: err(f"{name}: missing explicit toolchain: {builder}")
    docs=text("docs/TOOLCHAIN_POLICY.md")
    for needle in ("1.88","1.85","1.100.1","quarterly","Dependabot","reproducib"):
        if needle.lower() not in docs.lower(): err(f"docs/TOOLCHAIN_POLICY.md missing {needle}")
    return errors

def main():
    root=Path(sys.argv[1]) if len(sys.argv)>1 else Path.cwd()
    errors=validate(root)
    if errors:
        for e in errors: print(f"::error::{e}")
        return 1
    print("Rust toolchain policy OK: MSRV 1.88, standalone 1.85, builder 1.100.1")
    return 0
if __name__=="__main__": raise SystemExit(main())
