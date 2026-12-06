# How this was built

Built with Claude Code and reviewed by Andrew Goldstein. Claude Code wrote the code, tests and docs. Andrew set the scope (a four-session plan), approved the repo and each Go module before it was added, and reviewed and merged every pull request. Decisions he made are marked "approved by Andrew" in DECISIONS.md.

## Rules the AI worked under
`CLAUDE.md` is read at the start of every session: build fresh, no secrets, honest labels, ask before adding any module or tool, one session per branch, draft PRs only, never push to `main`.

`.claude/settings.json` denies reading `.env*`, `*.pem` and `*.key` files and denies `git push` to `main`. A Stop hook (`.claude/hooks/go-test-gate.sh`) runs `go vet` and `go test -race`, and sends the agent back if either fails.

## How the tests were checked
A passing test can test nothing. For each security check, the check was switched off on purpose and the tests were run again; each time at least one test failed. The PR descriptions list which checks were tried this way.

## Checked by hand, outside the test suite
- Tokens minted by the Identity Lab's Python issuer were accepted by this Go proxy; missing and altered ones were refused.
- The Identity Lab's Sigma rules were run over an audit log written by this proxy, and fired on the same events they fire on in the lab.
- `govulncheck` v1.10.0 was run locally (Andrew chose local runs over a CI step). It found two advisories in `golang.org/x/net` v0.60.0, an indirect dependency, in code this project doesn't call; the module was updated to v0.62.0 and the scan is now clean.
- The Docker demo was run end to end.

## Where this is weak
- CI was set up but could not run during these sessions because of an account billing block, so every result above is from local runs.
- The build sandbox couldn't download `protoc` or verify TLS inside Docker builds without its own certificate authority. Workarounds were used locally and are not in the repo: DECISIONS.md D4 and D18.
