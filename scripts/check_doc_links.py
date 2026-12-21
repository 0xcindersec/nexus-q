#!/usr/bin/env python3
"""Check relative Markdown links in the contributor and user documentation.

Standard library only; no network access. Scans README.md, CONTRIBUTING.md,
SUPPORT.md and docs/user/**/*.md. Relative links must resolve from the
Markdown file that contains them (including paths with spaces, percent-encoded
targets and <angle-bracket> destinations). External URLs, anchors and mailto:
links are ignored. Exits 1 with "file:line -> missing target" on any failure.

Usage: python3 scripts/check_doc_links.py [--root REPO_ROOT]
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import urllib.parse
from pathlib import Path

ROOT_FILES = ("README.md", "CONTRIBUTING.md", "SUPPORT.md")
SCOPE_DIR = "docs/user"
# Strictly necessary exclusions only: (source_file, raw_target) pairs.
# Keep this empty unless a link is intentionally unresolved in the repo.
ALLOWLIST: frozenset[tuple[str, str]] = frozenset()

# Inline Markdown links/images: [text](dest "title") or ![alt](<dest with spaces>)
LINK_RE = re.compile(
    r"!?\[(?:[^\[\]\\]|\\.)*\]\(\s*(<[^>\n]*>|[^)\s]+)(?:\s+[\"'][^)]*[\"'])?\s*\)"
)
# Reference-style definitions: [id]: dest
REF_RE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*(<[^>\n]*>|\S+)(?:\s+[\"'][^)]*[\"'])?\s*$")
SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")
FENCE_RE = re.compile(r"^\s{0,3}(`{3,}|~{3,})")


def scope_files(root: Path) -> list[str]:
    files = [f for f in ROOT_FILES if (root / f).is_file()]
    docs = root / SCOPE_DIR
    if docs.is_dir():
        files.extend(
            sorted(p.relative_to(root).as_posix() for p in docs.rglob("*.md") if p.is_file())
        )
    return files


def normalize_dest(raw: str) -> str | None:
    """Return a repo-relative path candidate, or None if the link is out of scope."""
    dest = raw.strip()
    if dest.startswith("<") and dest.endswith(">"):
        dest = dest[1:-1].strip()
    if not dest or dest.startswith("#") or dest.startswith("/") or dest.startswith("//"):
        return None
    if SCHEME_RE.match(dest):
        return None
    # Drop fragment and query, then decode percent-encoding (e.g. %20 -> space).
    dest = dest.split("#", 1)[0].split("?", 1)[0]
    if not dest:
        return None
    return urllib.parse.unquote(dest)


def check(root: Path) -> tuple[int, int, list[str]]:
    errors: list[str] = []
    checked_links = 0
    files = scope_files(root)
    for rel in files:
        path = root / rel
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            errors.append(f"{rel}:0 -> cannot read file: {exc}")
            continue
        in_fence = False
        fence_marker = ""
        for lineno, line in enumerate(lines, 1):
            fence = FENCE_RE.match(line)
            if fence:
                marker = fence.group(1)[0]
                if not in_fence:
                    in_fence, fence_marker = True, marker
                elif marker == fence_marker:
                    in_fence, fence_marker = False, ""
                continue
            if in_fence:
                continue
            dests = [m.group(1) for m in LINK_RE.finditer(line)]
            ref = REF_RE.match(line)
            if ref:
                dests.append(ref.group(1))
            for raw in dests:
                if (rel, raw) in ALLOWLIST:
                    continue
                target = normalize_dest(raw)
                if target is None:
                    continue
                checked_links += 1
                resolved = os.path.normpath(os.path.join(os.path.dirname(rel), target))
                if resolved.startswith("..") or not (root / resolved).exists():
                    errors.append(f"{rel}:{lineno} -> missing target: {raw} (resolved: {resolved})")
    return len(files), checked_links, errors


def main(argv: list[str] | None = None) -> int:
    default_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=str(default_root), help="repository root (default: script parent directory)")
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()
    n_files, n_links, errors = check(root)
    if errors:
        for err in errors:
            print(err, file=sys.stderr)
        print(f"FAIL: {len(errors)} broken relative link(s) in {n_files} files ({n_links} links checked)", file=sys.stderr)
        return 1
    print(f"OK: checked {n_links} relative links in {n_files} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
