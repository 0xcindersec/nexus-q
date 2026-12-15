#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if ! command -v wasm-pack >/dev/null 2>&1; then
  echo "wasm-pack 0.13.1 is required" >&2
  exit 1
fi
if ! command -v wasm-opt >/dev/null 2>&1; then
  echo "Binaryen wasm-opt version 124 is required for the reproducible package" >&2
  exit 1
fi
wasm-pack --version | grep -Fx 'wasm-pack 0.13.1' >/dev/null
wasm-opt --version | grep -F 'wasm-opt version 124' >/dev/null
wasm-pack build crates/nexusq-wasm --target web --release --out-dir "$ROOT/site/playground/pkg" --out-name nexusq_wasm
printf '\nWASM browser package created at site/playground/pkg\n'
