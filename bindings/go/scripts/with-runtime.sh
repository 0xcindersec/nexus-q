#!/usr/bin/env bash
# Download and verify the version-matched SDK runtime (native by default;
# rustcrypto for fallback builds), then run
# a Go command with the cgo header/library paths configured for this process.
set -euo pipefail

VERSION="4.1.2"
OS="$(uname -s)"
ARCH="$(uname -m)"
case "$OS/$ARCH" in
  Linux/x86_64|Linux/amd64) TARGET="x86_64-unknown-linux-gnu"; LIB="libnexusq.so"; LOADER_VAR="LD_LIBRARY_PATH" ;;
  Linux/aarch64|Linux/arm64) TARGET="aarch64-unknown-linux-gnu"; LIB="libnexusq.so"; LOADER_VAR="LD_LIBRARY_PATH" ;;
  Darwin/arm64|Darwin/aarch64) TARGET="aarch64-apple-darwin"; LIB="libnexusq.dylib"; LOADER_VAR="DYLD_LIBRARY_PATH" ;;
  *) echo "NEXUS-Q Go cgo prebuilt runtime is unavailable for $OS/$ARCH; use a supported target or build/install libnexusq manually." >&2; exit 2 ;;
esac
if [[ "$OS" == Linux ]] && ldd --version 2>&1 | head -n 1 | grep -qi musl; then
  echo "NEXUS-Q prebuilt Linux runtime requires glibc, not musl/Alpine." >&2
  exit 2
fi
if [[ $# -eq 0 ]]; then
  echo "Usage: $0 <go command> [arguments...] (for example: $0 test ./...)" >&2
  exit 2
fi

BASE="https://github.com/lecodev-26/nexus-q/releases/download/v${VERSION}"
ARCHIVE="nexusq-sdk-runtime-${TARGET}.tar.gz"
CACHE_ROOT="${XDG_CACHE_HOME:-$HOME/.cache}/nexusq/${VERSION}/${TARGET}"
RUNTIME_DIR="${CACHE_ROOT}/nexusq-sdk-runtime-${TARGET}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'
  fi
}
verify_runtime() {
  [[ -f "$RUNTIME_DIR/runtime.json" && -f "$RUNTIME_DIR/SHA256SUMS" && -f "$RUNTIME_DIR/lib/$LIB" && -f "$RUNTIME_DIR/include/nexusq.h" ]] || return 1
  grep -Fq "\"target\": \"$TARGET\"" "$RUNTIME_DIR/runtime.json" || return 1
  grep -Eq '"provider": "(native|rustcrypto)"' "$RUNTIME_DIR/runtime.json" || return 1
  grep -Fq '"experimental": false' "$RUNTIME_DIR/runtime.json" || return 1
  (cd "$RUNTIME_DIR" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi) >/dev/null
}

if ! verify_runtime; then
  mkdir -p "$CACHE_ROOT"
  TEMP="$(mktemp -d)"
  trap 'rm -rf "$TEMP"' EXIT
  curl -fsSL --connect-timeout 10 --max-time 30 "$BASE/NATIVE-RUNTIME-SHA256SUMS" -o "$TEMP/release-sums"
  curl -fsSL --connect-timeout 10 --max-time 120 "$BASE/$ARCHIVE" -o "$TEMP/$ARCHIVE"
  EXPECTED="$(awk -v file="$ARCHIVE" '$2 == file {print $1}' "$TEMP/release-sums")"
  [[ -n "$EXPECTED" ]] || { echo "No release checksum found for $ARCHIVE" >&2; exit 1; }
  ACTUAL="$(sha256_file "$TEMP/$ARCHIVE")"
  [[ "${ACTUAL,,}" == "${EXPECTED,,}" ]] || { echo "SHA-256 mismatch for $ARCHIVE" >&2; exit 1; }
  tar -xzf "$TEMP/$ARCHIVE" -C "$TEMP"
  NEW_DIR="$TEMP/nexusq-sdk-runtime-$TARGET"
  [[ -d "$NEW_DIR" ]] || { echo "Runtime archive has an unexpected layout" >&2; exit 1; }
  grep -Fq "\"target\": \"$TARGET\"" "$NEW_DIR/runtime.json" || { echo "Runtime target metadata mismatch" >&2; exit 1; }
  grep -Eq '"provider": "(native|rustcrypto)"' "$NEW_DIR/runtime.json" || { echo "Runtime provider is not native (default) or rustcrypto (fallback)" >&2; exit 1; }
  grep -Fq '"experimental": false' "$NEW_DIR/runtime.json" || { echo "Refusing an experimental runtime" >&2; exit 1; }
  (cd "$NEW_DIR" && if command -v sha256sum >/dev/null 2>&1; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi)
  rm -rf "$RUNTIME_DIR"
  mv "$NEW_DIR" "$RUNTIME_DIR"
fi

export CGO_CFLAGS="-I$RUNTIME_DIR/include ${CGO_CFLAGS:-}"
if [[ -n "${NEXUSQ_LIBRARY:-}" ]]; then
  OVERRIDE_DIR="$(cd "$(dirname "$NEXUSQ_LIBRARY")" && pwd)"
  if [[ "$(basename "$NEXUSQ_LIBRARY")" != "$LIB" ]]; then
    echo "NEXUSQ_LIBRARY must point to a file named $LIB for cgo linking on $OS/$ARCH." >&2
    exit 2
  fi
  export CGO_LDFLAGS="-L$OVERRIDE_DIR -lnexusq ${CGO_LDFLAGS:-}"
  export "$LOADER_VAR"="$OVERRIDE_DIR${!LOADER_VAR:+:${!LOADER_VAR}}"
else
  export CGO_LDFLAGS="-L$RUNTIME_DIR/lib -lnexusq ${CGO_LDFLAGS:-}"
  export "$LOADER_VAR"="$RUNTIME_DIR/lib${!LOADER_VAR:+:${!LOADER_VAR}}"
fi
exec "$@"
