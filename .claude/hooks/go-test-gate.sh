#!/usr/bin/env bash
# Stop hook: block Claude from finishing while vet or tests fail.
# Exit 0 = allow stop. Exit 2 = block stop; stderr is shown to Claude.
cd "${CLAUDE_PROJECT_DIR:-.}" || exit 2

if ! command -v go >/dev/null 2>&1; then
  echo "go not found. Install Go 1.26 or later." >&2
  exit 2
fi

if ! out=$(go vet ./... 2>&1); then
  echo "go vet failed. Fix it before finishing:" >&2
  echo "$out" | tail -n 40 >&2
  exit 2
fi

if ! out=$(go test -race -count=1 ./... 2>&1); then
  echo "go test failed. Fix the tests before finishing:" >&2
  echo "$out" | tail -n 40 >&2
  exit 2
fi
exit 0
