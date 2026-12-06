#!/usr/bin/env bash
# Regenerate gen/ from proto/. Generated code is committed, so building and
# testing never need this. Needs protoc, protoc-gen-go v1.36.12 and
# protoc-gen-go-grpc v1.6.2 on PATH (DECISIONS.md D4).
set -euo pipefail
cd "$(dirname "$0")/.."
PROTOC="${PROTOC:-protoc}"
rm -rf gen
mkdir -p gen
$PROTOC -I proto \
  --go_out=gen --go_opt=paths=source_relative \
  --go-grpc_out=gen --go-grpc_opt=paths=source_relative \
  proto/toolcall/v1/toolcall.proto
