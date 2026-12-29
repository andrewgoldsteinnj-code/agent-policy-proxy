#!/usr/bin/env bash
# Builds playground/playground.wasm from cmd/playground-wasm and copies Go's
# own wasm_exec.js next to it. Both are committed so the page works from any
# static host. `--check` rebuilds and fails if the committed files differ, so a
# change to the mandate code can't leave the page on an old engine.
set -euo pipefail
cd "$(dirname "$0")/.."
out=playground
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
GOOS=js GOARCH=wasm go build -buildvcs=false -trimpath -ldflags="-s -w -buildid=" -o "$tmp/playground.wasm" ./cmd/playground-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$tmp/wasm_exec.js"
if [ "${1:-}" = "--check" ]; then
  cmp "$tmp/playground.wasm" "$out/playground.wasm" && cmp "$tmp/wasm_exec.js" "$out/wasm_exec.js" && echo "playground files match the source"
else
  cp "$tmp/playground.wasm" "$tmp/wasm_exec.js" "$out/"
  sha256sum "$out/playground.wasm" "$out/wasm_exec.js"
fi
