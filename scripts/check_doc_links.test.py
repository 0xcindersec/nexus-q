#!/usr/bin/env python3
"""Regression tests for scripts/check_doc_links.py (stdlib unittest, no network)."""

from __future__ import annotations

import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "check_doc_links.py"


class CheckDocLinksTest(unittest.TestCase):
    def run_checker(self, root: Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(SCRIPT), "--root", str(root)],
            text=True,
            capture_output=True,
            check=False,
        )

    def write(self, root: Path, rel: str, text: str) -> None:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")

    def test_valid_links_and_ignored_kinds_pass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "docs/guide.md", "# Guide\n")
            self.write(root, "docs/with space.md", "# Space\n")
            self.write(root, "docs/user/README.md", "# User\n")
            self.write(root, "SUPPORT.md", "Mailto: [us](mailto:test@example.com)\n")
            self.write(root, "CONTRIBUTING.md", "External: [site](https://example.com/x) and [anchor](#top)\n")
            self.write(
                root,
                "README.md",
                textwrap.dedent(
                    """\
                    # Project
                    [guide](docs/guide.md)
                    [guide anchor](docs/guide.md#section)
                    [space](<docs/with space.md>)
                    [encoded](docs/with%20space.md)
                    [user docs](docs/user/README.md "User docs")
                    [web](https://example.com)
                    [mail](mailto:test@example.com)
                    [anchor](#local)
                    ![logo](docs/guide.md)
                    ```
                    [not a link](docs/missing-inside-fence.md)
                    ```
                    """
                ),
            )
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertIn("OK:", proc.stdout)

    def test_broken_link_in_root_file_fails_with_file_line_and_target(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "README.md", "# Project\nGood: [g](docs/guide.md)\nBroken: [b](docs/missing.md)\n")
            self.write(root, "docs/guide.md", "# Guide\n")
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("README.md:3 -> missing target: docs/missing.md", proc.stderr)
            self.assertIn("FAIL:", proc.stderr)

    def test_broken_link_in_docs_user_scans_nested_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "README.md", "# Project\n")
            self.write(root, "docs/user/sub/page.md", "Broken: [x](../nope.md#frag)\n")
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("docs/user/sub/page.md:1 -> missing target: ../nope.md#frag", proc.stderr)

    def test_broken_link_with_spaces_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "README.md", "Broken: [x](<docs/missing file.md>)\n")
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("README.md:1 -> missing target: <docs/missing file.md>", proc.stderr)

    def test_parentheses_in_destination_are_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "docs/guide(v2).md", "# v2\n")
            self.write(
                root,
                "README.md",
                "Good: [v2](docs/guide(v2).md) and [angle](<docs/guide(v2).md>)\nBroken: [bad](docs/missing(v2).md)\n",
            )
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("README.md:2 -> missing target: docs/missing(v2).md", proc.stderr)

    def test_path_starting_with_dotdot_inside_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "..notes.md", "# Notes\n")
            self.write(root, "README.md", "Inside: [notes](..notes.md)\n")
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_path_escaping_repo_root_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            outer = Path(tmp)
            root = outer / "repo"
            self.write(root, "README.md", "Escape: [outside](../outside.md)\n")
            self.write(outer, "outside.md", "# Outside\n")
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("README.md:1 -> missing target: ../outside.md", proc.stderr)

    def test_reference_definition_is_checked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.write(root, "README.md", "See [guide][g].\n\n[g]: docs/missing.md\n")
            proc = self.run_checker(root)
            self.assertEqual(proc.returncode, 1)
            self.assertIn("README.md:3 -> missing target: docs/missing.md", proc.stderr)


if __name__ == "__main__":
    unittest.main()
