# Agent policy proxy: rules for Claude Code

Read DECISIONS.md before starting work. Log finished work in PROGRESS.md.

## Rules
- Build fresh. No code, configs or client details from any company or college. Agents, tools, documents and tokens are fictional samples and labelled as samples.
- No secrets ever. Keys are generated at runtime. Never commit keys, tokens or .env files. Point nothing at real accounts.
- Honest labels: the gRPC API is shaped after MCP but is not the MCP gRPC transport. The README lists known limits and says it was built with Claude Code and reviewed by Andrew Goldstein.
- Keep personal names, handles and emails out of committed files, except the README credit line above.
- Andrew reviews and merges every change. Ask before adding any Go module, tool, or anything that costs money.
- Generated code in `gen/` is never edited by hand. Change `proto/` and run `scripts/gen.sh`.
- Small and done beats big. New ideas go in NEXT.md, not into the current task.

## Workflow
- Work on a feature branch and open a draft PR. Never push to main.
- One session from the plan per branch. Stay inside its scope.
- `go vet ./...` and `go test -race ./...` must pass before finishing (a Stop hook runs them).
- Go 1.26 or later; `go.mod` names the toolchain, so `GOTOOLCHAIN=auto` fetches it.
