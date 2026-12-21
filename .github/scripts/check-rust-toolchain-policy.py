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
    def version_tuple(value):
        if not isinstance(value,str) or not re.fullmatch(r"\d+\.\d+(?:\.\d+)?",value): return None
        return tuple(int(x) for x in value.split("."))
    msrv_v, standalone_v, builder_v = map(version_tuple,(msrv,standalone,builder))
    if msrv_v is None: err(f"policy msrv malformed: {msrv!r}")
    if standalone_v is None: err(f"policy standalone_msrv malformed: {standalone!r}")
    if builder_v is None or len(builder_v)!=3: err(f"policy builder_rust must be an exact x.y.z version: {builder!r}")
    if msrv_v and standalone_v and standalone_v>msrv_v: err("standalone MSRV must not exceed workspace MSRV")
    if msrv_v and builder_v and builder_v<msrv_v: err("builder Rust must not be older than workspace MSRV")
    msrv_toolchain = msrv if msrv_v and len(msrv_v)==3 else f"{msrv}.0"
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
    builder_escaped = re.escape(builder or "")
    if f'RUN rustc --version | grep -Fx "rustc {builder}"' not in docker: err("Dockerfile rustc --version check != policy builder_rust")
    if f"rustc --version | grep -E '^rustc {builder_escaped} \\('" not in docker: err("Dockerfile rustc --version fallback check != policy builder_rust")
    if f'io.nexusq.builder.rust-version="{builder}"' not in docker: err("Dockerfile missing builder rust-version label")
    if f'io.nexusq.builder.image-digest="{digest}"' not in docker: err("Dockerfile missing builder digest label")
    if "cargo-lock-sha256" not in docker: err("Dockerfile missing Cargo.lock provenance label")
    ci=text(".github/workflows/ci.yml")
    if f"dtolnay/rust-toolchain@{msrv_toolchain}" not in ci: err(f"CI MSRV job must use Rust {msrv_toolchain} from policy")
    if "check-rust-toolchain-policy.py" not in ci: err("CI must run toolchain policy checker")
    if "check-rust-toolchain-policy.test.py" not in ci: err("CI must run toolchain policy negative tests")
    pub=text(".github/workflows/publish-packages.yml")
    if f"dtolnay/rust-toolchain@{msrv_toolchain}" not in pub: err(f"publish-packages must stay on policy MSRV Rust {msrv_toolchain}")
    if "rustc --version" not in pub or msrv_toolchain not in pub: err("publish-packages must explicitly validate policy MSRV rustc")
    dep=text(".github/dependabot.yml")
    if 'dependency-name: "dtolnay/rust-toolchain"' not in dep: err("Dependabot must ignore dtolnay/rust-toolchain")
    if 'dependency-name: "rust"' not in dep: err("Dependabot must constrain Docker rust updates")
    for upd in ("version-update:semver-minor","version-update:semver-major"):
        if upd not in dep: err(f"Dependabot Docker rust ignore missing {upd}")
    producers=policy.get("official_producer_workflows",[])
    for name in producers:
        p=root/".github/workflows"/name
        if not p.is_file():
            err(f"official producer workflow missing: {name}"); continue
        t=p.read_text(encoding="utf-8")
        if "rust-toolchain@stable" in t: err(f"{name}: @stable must not produce official artifacts")
        if f"rust-toolchain@{builder}" in t: err(f"{name}: dtolnay tag must not be used as toolchain version")
        if "dtolnay/rust-toolchain@" in t:
            if f"{action}@{action_sha}" not in t: err(f"{name}: rust-toolchain action not pinned to policy SHA")
            if f"toolchain: {builder}" not in t: err(f"{name}: missing explicit toolchain: {builder}")
        if name=="sdk-runtime.yml" and f'"builder_rust": "{builder}"' not in t:
            err(f"{name}: generated manifest builder_rust != policy builder_rust {builder}")
    release=text(".github/workflows/release.yml")
    if release:
        if f"BUILDER_IMAGE: {image}@{digest}" not in release: err("release.yml BUILDER_IMAGE != policy builder container digest")
        if f"image: {image}@{digest}" not in release: err("release.yml must build inside policy builder container digest")
        if release.count(f"image: {image}@{digest}") < 3: err("release.yml quality and both builds must use pinned builder container")
        if "environment: release-production" not in release: err("release.yml publish approval must use release-production environment")
        if 'APT_SNAPSHOT: "20261213T000000Z"' not in release: err("release.yml APT snapshot must be pinned")
        if release.count("snapshot.debian.org/archive/debian/${APT_SNAPSHOT}") < 3: err("release.yml quality and both builds must use Debian snapshot")
        if release.count("snapshot.debian.org/archive/debian-security/${APT_SNAPSHOT}") < 3: err("release.yml quality and both builds must use Debian security snapshot")
        if "deb.debian.org" in release or "security.debian.org" in release: err("release.yml must not use moving Debian mirrors")
        if 'RELEASE_REF="${{ needs.validate.outputs.release_ref }}"' not in release: err("release.yml provenance must record real GITHUB_REF via validate output")
        if 'RELEASE_TAG="${{ needs.validate.outputs.release_tag }}"' not in release: err("release.yml provenance tag must come from verified tag identity")
        if 'RELEASE_REF="refs/tags/v${VERSION}"' in release or 'RELEASE_TAG="v${VERSION}"' in release: err("release.yml must not fabricate tag provenance in dry-run")
        if release.count("scripts/validate-release-sbom.py") < 2: err("release.yml both builds must validate CycloneDX SBOM schema")
        if "inputs.mode == 'publish'" not in release: err("release.yml publish jobs must be mode-gated")
        if "inputs.mode == 'dry-run'" not in release: err("release.yml dry-run verification must be mode-gated")
        if "--draft \\" not in release or "--draft=false" not in release: err("release.yml must draft, verify, then finalise")
        if "docs/releases/v${{ needs.validate.outputs.version }}.md" not in release and "docs/releases/v${VERSION}.md" not in release: err("release.yml must require versioned release notes")
        for line in release.splitlines():
            s=line.strip()
            if s.startswith("- uses:") or s.startswith("uses:"):
                ref=s.split("uses:",1)[1].strip().split()[0]
                if "@" not in ref or not re.fullmatch(r"[0-9a-f]{40}", ref.rsplit("@",1)[1]):
                    err(f"release.yml action not pinned by SHA: {ref}")
        # Write permissions only in attest-and-publish job section.
        sections=re.split(r"(?m)^  (?=[a-z][a-z0-9-]*:\n)", release)
        for sec in sections:
            if "contents: write" in sec and not sec.startswith("attest-and-publish:"):
                err("release.yml contents: write outside attest-and-publish")
            if "attestations: write" in sec and not sec.startswith("attest-and-publish:"):
                err("release.yml attestations: write outside attest-and-publish")
            if sec.startswith("attest-and-publish:") and "environment: release-production" not in sec:
                err("release.yml environment release-production must be on attest-and-publish job")
            if "environment: release-production" in sec and not sec.startswith("attest-and-publish:"):
                err("release.yml environment release-production outside attest-and-publish")
    compose=text("compose.yaml")
    for arg in ("CARGO_LOCK_SHA256","IMAGE_REVISION"):
        if f"{arg}: ${{{arg}:-unknown}}" not in compose:
            err(f"compose.yaml must pass {arg} build arg with honest unknown default")
    docs=text("docs/TOOLCHAIN_POLICY.md")
    for needle in (msrv,standalone,builder,"quarterly","Dependabot","reproducib"):
        if needle.lower() not in docs.lower(): err(f"docs/TOOLCHAIN_POLICY.md missing {needle}")
    return errors

def main():
    root=Path(sys.argv[1]) if len(sys.argv)>1 else Path.cwd()
    errors=validate(root)
    if errors:
        for e in errors: print(f"::error::{e}")
        return 1
    policy=tomllib.loads((root/".github/rust-toolchain-policy.toml").read_text(encoding="utf-8"))
    print(f"Rust toolchain policy OK: MSRV {policy.get('msrv')}, standalone {policy.get('standalone_msrv')}, builder {policy.get('builder_rust')}")
    return 0
if __name__=="__main__": raise SystemExit(main())
