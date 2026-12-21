#!/usr/bin/env bash
set -Eeuo pipefail
printf '%s\n' \
  'The legacy multi-registry publishing script is retired.' \
  'NEXUS-Q routine releases are Rust-first and are managed through reviewed GitHub Actions workflows.' \
  'See docs/user/PUBLISHING.md and .github/workflows/publish-packages.yml.' \
  'No registry publication was attempted.' >&2
exit 2
