#!/usr/bin/env bash
set -euo pipefail

# Pinned release of https://github.com/vennemp/trivy-runtime-detector (analyzer-only build).
RUNTIME_WASM_VERSION="${RUNTIME_WASM_VERSION:-v0.2.0}"
RUNTIME_WASM_REPO="${RUNTIME_WASM_REPO:-vennemp/trivy-runtime-detector}"
RUNTIME_WASM_ASSET="trivy-runtime-detector-analyzer.wasm"
RUNTIME_WASM_SHA256="${RUNTIME_WASM_SHA256:-fa0a37a15d3257d28afb06c3b5c345b0c9cc1f909163528160a85237c49b1e93}"

DEST="${1:-internal/scanner/runtimewasm/${RUNTIME_WASM_ASSET}}"
URL="https://github.com/${RUNTIME_WASM_REPO}/releases/download/${RUNTIME_WASM_VERSION}/${RUNTIME_WASM_ASSET}"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

if [[ "${2:-}" == "--verify-only" ]]; then
  if [[ ! -f "$DEST" ]]; then
    echo "missing bundled WASM module: $DEST" >&2
    exit 1
  fi
  got="$(sha256_file "$DEST")"
  if [[ "$got" != "$RUNTIME_WASM_SHA256" ]]; then
    echo "SHA-256 mismatch for $DEST: got $got, want $RUNTIME_WASM_SHA256" >&2
    exit 1
  fi
  echo "verified $DEST ($RUNTIME_WASM_VERSION, sha256=$got)"
  exit 0
fi

mkdir -p "$(dirname "$DEST")"
tmp="$(mktemp "${DEST}.tmp.XXXXXX")"
trap 'rm -f "$tmp"' EXIT

echo "Downloading ${URL}..."
curl -fsSL "$URL" -o "$tmp"

got="$(sha256_file "$tmp")"
if [[ "$got" != "$RUNTIME_WASM_SHA256" ]]; then
  echo "SHA-256 mismatch for ${URL}: got $got, want $RUNTIME_WASM_SHA256" >&2
  exit 1
fi

mv "$tmp" "$DEST"
echo "installed $DEST ($RUNTIME_WASM_VERSION, sha256=$got)"
