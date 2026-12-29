# Progress

## Session 1 (Dec 6): scaffold and pass-through proxy
- Repo created (private) with house rules, Stop hook (`go vet`, `go test -race`), CI, Dependabot, CODEOWNERS, PR template.
- `proto/toolcall/v1/toolcall.proto` and generated Go code.
- `internal/tools`: sample tool server with `search_docs`, `read_doc`, `publish` over a fictional corpus; doc id pattern enforced.
- `internal/proxy`: pass-through proxy with size limit, upstream timeout, no metadata forwarding, generic transport errors.
- `cmd/toolserver`, `cmd/proxy`.
- 13 tests over in-memory gRPC (`bufconn`), all passing with `-race`.

## 2026-12-06: dependency fix from a local AppSec pipeline run
- Ran appsec-pipeline@48f21b9's four stages locally (this repo doesn't call the pipeline yet). gitleaks: no leaks. Semgrep (`p/golang`, `p/security-audit`): 4 WARNING `use-of-unsafe-block` hits, all in generated `gen/toolcall/v1/toolcall.pb.go` (protobuf's own reflection code), not blocking. SBOM built.
- OSV: `golang.org/x/net` v0.60.0 (indirect) has GO-2026-6860 and GO-2026-6866, both fixed in v0.62.0. Bumped with `go get golang.org/x/net@v0.62.0` and `go mod tidy`, which also moved `golang.org/x/sys` to v0.49.0 and `golang.org/x/text` to v0.43.0. No new modules. Rescan: no findings. `go vet` and `go test -race` pass.
- For session 4: the pipeline handles Go (OSV reads `go.mod`), so the CI can call it with `semgrep-configs: "p/golang p/security-audit"`.
## Session 2 (Dec 6): token checks
- `internal/auth`: JWKS parsing with strict key checks, RS256 verifier with the lab's deny reasons, `Bearer` header parsing.
- Proxy checks the token on every call before anything else; failures are `Unauthenticated` with the reason only.
- `cmd/proxy` reads the JWKS from the lab issuer's URL or a file; `-issuer` and `-audience` flags.
- Attack table: 19 refused-token cases (`alg: none`, HS256 with the public key as secret, foreign key under our `kid`, swapped payload, stripped signature, wrong issuer or audience, expired, missing or future `iat`, `nbf`, bad claim types) plus 7 through the proxy, each checking the tool server saw nothing.
- Mutation checks: turning off the leeway, the alg check, the `iat` requirement, the audience check, the two-header check or the proxy's token check each fails tests.
- Smoke test by hand: tokens from the Identity Lab's Python issuer are accepted by the Go proxy; a missing or altered token is refused.

## Session 3 (Dec 6): Cedar policy, audit log, attack table
- `internal/policy`: the Identity Lab's `lab.cedar`, embedded and hash-pinned, evaluated with cedar-go v1.9.4; lab reasons.
- `internal/audit`: JSON lines identical to the lab's format; write and sync errors reported.
- Proxy gate: token, request, policy, scope, allow line, forward; fail closed on audit errors and panics. `ListTools` filtered per agent.
- `cmd/proxy -audit-log` (default `audit.jsonl`, mode 0600).
- Attack table: lab cases 01, 05 to 11 and 13 that act at this layer, plus scope and identity cases; each checks the status, exactly one audit line with the right agent and reason, and that the tool server saw nothing.
- Mutation checks: skipping the policy, the backup scope check, the allow-line error check, the null agent on token failures, the `ListTools` filter or the logged panic each fails tests.
- By hand: tokens from the lab's Python issuer through the Go proxy, then the lab's Sigma rules over the Go audit log. Each rule fired on the matching lines.

## Session 4 (Dec 6): demo, scan, threat model
- `cmd/demo-issuer` (DEV-ONLY) and `cmd/demo-agent` (scripted pass/fail scenario).
- Dockerfile (scratch, static, non-root) and `docker-compose.yml` (read-only, no capabilities, no published ports). Demo run end to end: 10 of 10 steps as expected, audit trail as expected.
- `govulncheck` run locally; `golang.org/x/net` updated to v0.62.0 to clear two advisories; clean.
- THREAT_MODEL.md, HOW_THIS_WAS_BUILT.md, README demo section and limits.
- Dependabot watches the Docker base image.

## Plan
All four planned sessions are done. Further ideas are in NEXT.md.

## Dec 7: local check
- Added `scripts/check.sh` (copied from agent-identity-lab) and `.appsec-check.env`: tests (`go vet`, `go test -race`), gitleaks, OSV-Scanner on `go.mod`, and Semgrep, on the developer machine. Run in a cloud sandbox: tests and gitleaks pass; the OSV and Semgrep stages could not run there (no route to api.osv.dev, no Docker), so run `scripts/check.sh` on a normal machine before merging. CI is unchanged.

## Dec 7: recorded demo (D20)
- Added `demo/`: a video of about 2 minutes with closed captions (a second copy has the captions burned in) and a click-through page. It shows normal calls allowed, five refused attempts by a fooled researcher, a call with no token and one with a forged token, and the audit trail. 76 Go tests (counting subtests) passed during the capture. No voice yet.

## 2026-12-16: portfolio wording cleanup
- Removed billing and sandbox detail from the README limits.

## 2026-12-29: mandate limits for purchases (D21)
- `internal/mandate`: budget with in-flight holds, merchant list, approval line, expiry, idempotency keys, strict config and approvals files. Standard library only.
- `purchase` tool in the sample tool server, `payments.cedar` for a sample `buyer` agent, and a proxy step after the scope check. A purchase with no limits loaded is denied.
- `demo-agent -scenario payments`: retry loop, injected expensive task, duplicate charge, with a made-up action cost beside each payment. Run by hand against local binaries: 12 of 12 steps as expected.
- Mutation checks: 13 of 14 changes failed tests. The one that did not (dropping the argument-count check) is covered by the per-name check after it.
- Left out on purpose: tamper-evident audit log, threat-warning feed, browser playground (NEXT.md).

## 2026-12-29: browser playground (D22)
- `playground/`: static page running the real mandate code as WebAssembly, five situations, editable mandate and attempts, deny reasons explained. Checked in Chromium with Playwright: all five situations give the expected results, bad JSON shows an error, no console output or failed requests.
- `internal/mandate` lost its protobuf import (arguments are decoded JSON; `Hold.Settle(Outcome)`), which cut the wasm from 8.5 MB to 5 MB. `internal/playground` and `cmd/playground-wasm` are new. A test fails if the committed wasm differs from the source.

## 2026-12-29: tamper-evident audit log (D23)
- `internal/audit/chain.go`, `-audit-chain` on the proxy, and `cmd/audit-verify`. The lab-format line is unchanged. The proxy refuses to start on a broken chain; a chain write failure stops the log.
- By hand with the real proxy and the payments scenario: 12 lines chain and verify; an edited line fails at line 5; files cut to 8 lines verify without an anchor and fail with the saved head; a tampered file stops the proxy from starting.
- Mutation checks: 10 changes, 1 survived at first (previous-link check); a test was added and it is now killed.

## 2026-12-29: threat-warning feed (D24)
- `internal/warning` (guard, feed, keyring), `cmd/warn` (sample publisher: keygen, publish), `-warnings`, `-warnings-keys` and `-warnings-mode` on the proxy, and `-scenario warning` in the demo agent. Ed25519 from the Go standard library; no new module.
- A warning only blocks one known tool or agent, for at most the key's TTL (hard cap 1 hour), with per-key hourly limits, an 8-block cap, replay refusal and revocation by keyring edit. Every warning line is audited in the lab format.
- By hand with the real binaries: the block took effect and ended after 4 seconds, a warning from an unpinned key and a 50-minute warning were refused and audited, and an unaffected tool kept working.
- Mutation checks: 19 changes, 1 survived (equivalent: the feed's size check is repeated on the bytes read). Two real gaps found and given tests (absolute TTL cap, extension when the table is full).
- Not done: a real transport, a real honeypot publisher, and the default (block or alert) is still the user's call.


## 2026-12-29: playground phone layout, dark Run button, credit line
- `playground/playground.css`: below 40rem the results table scrolls sideways instead of squeezing; in dark mode the Run button text is dark so it reads on the light accent. Both were fixed only on the hosted copy; the source now matches.
- `playground/index.html`: dropped "reviewed by Andrew Goldstein" from the page until the user has read it. The README line stays.
- Checked in Chromium at 375 px wide in dark mode: page does not overflow, table scrolls, Run text is rgb(15, 19, 24) on rgb(121, 184, 255), no console errors.
