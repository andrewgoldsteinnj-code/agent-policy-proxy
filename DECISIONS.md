# Decisions

## D1: separate repo, four Go modules (Dec 6, approved by Andrew)
A repo of its own so GitHub shows it as Go and it has its own toolchain, CI and Stop hook. Approved modules: `google.golang.org/grpc` v1.85.0 (Apache-2.0), `google.golang.org/protobuf` v1.36.12 (BSD-3), `github.com/cedar-policy/cedar-go` v1.9.4 (Apache-2.0) and `github.com/golang-jwt/jwt/v5` v5.4.0 (MIT). Session 1 uses only the first two; the others come in with the sessions that need them. JWT checks could be written on the standard library, but hand-written token checks are a known source of bugs, so the library is used with the algorithm pinned.

## D2: our own proto, shaped after MCP, labelled as not MCP
`toolcall.v1.ToolService` has `ListTools` and `CallTool`, with arguments as a `google.protobuf.Struct` like MCP's JSON arguments. A gRPC transport for MCP was proposed by Google in January 2026 but was not in the MCP spec when this was written, so the README says plainly this is not it.

## D3: tool names and doc id rule match the Identity Lab
`search_docs`, `read_doc`, `publish`, and the doc id pattern `[a-z0-9][a-z0-9_-]{0,63}` (the lab's D23). That lets the lab's Cedar file and attack cases carry over unchanged in session 3. Tool names are matched exactly: no case folding or trimming, so `Publish` and `publish` plus a zero-width space are unknown tools.

## D4: generated code is committed
`gen/` is built by `scripts/gen.sh` with protoc-gen-go v1.36.12 and protoc-gen-go-grpc v1.6.2 and committed, so building and testing need only Go. The protoc release binaries were not downloadable from the sandbox (403), so the `protoc` bundled in `grpcio-tools` 1.86.0 (libprotoc 35.1) was run from a throwaway venv. It is the same compiler; nothing from it is in the repo or the build.

## D5: the agent's metadata never reaches the tool server
The proxy calls upstream with a fresh context: it keeps the agent's deadline and cancellation but no incoming metadata, so the agent's `authorization` header is never forwarded. The tool server should trust the proxy's channel, not the agent's token. `TestAgentTokenNotForwarded` checks this; it was confirmed to fail when forwarding was added on purpose.

## D6: CI uses the runner's Go plus `GOTOOLCHAIN=auto`, no setup-go
`go.mod` names `toolchain go1.27.4`. Go downloads that toolchain and checks it against the Go checksum database, so CI needs only the pinned checkout action. One less third-party action. Steps: `go mod verify`, `gofmt`, `go vet`, `go test -race`.

## D7: limits in session 1
16 KB max message both ways (the lab's `/mcp` limit), 5 second upstream timeout or the agent's own deadline if shorter, empty tool names refused before upstream. Transport failures upstream become a generic `upstream_unavailable` or `upstream_timeout` so connection details don't leak to agents; the tool server's own status codes pass through.

## D8: token checks match the Identity Lab's, reasons included (session 2)
`internal/auth` accepts only RS256, picks the key by `kid` from the JWKS, and requires `iss`, `aud`, `exp`, `iat` and `sub`, with time checked on an injectable clock and zero leeway (lab D1, D5). It uses the lab's deny reasons (`missing_token`, `invalid_signature`, `wrong_issuer`, `wrong_audience`, `token_expired`, `invalid_token`) so the lab's Sigma rules can read either gate's log. golang-jwt reports a disallowed algorithm as a bad signature; the verifier checks the header's `alg` first so `alg: none` and HS256 are `invalid_token`, as in the lab. The key function also refuses any other algorithm, as a second guard in case the parser options change. Exactly one `authorization` value is accepted; two are `invalid_token`, since a second header is either a mistake or a smuggling attempt.

## D9: every token failure is `Unauthenticated` with only the reason as message
The agent learns the reason (as the lab's `/call` does) but not the library's detail, which stays on the proxy side. The token is checked before anything else in the request, so an unauthenticated caller learns nothing about whether its request was well formed. `ListTools` needs a valid token too.

## D10: the JWKS must be clean or the proxy won't start
`ParseJWKS` refuses the whole document if any key is not RSA, has private parts, names another `alg` or a `use` other than `sig`, repeats a `kid`, is under 2048 bits, or has an even or out-of-range exponent. The proxy fetches it once at startup with a 5 second timeout, a 64 KB cap and no redirects, or reads it from a file. No refresh yet (NEXT.md).

## D11: the sample token minter lives in `internal/auth/authtest`
Tests in more than one package need to mint tokens, so the helper is a package, not a `_test.go` file. It generates its key in memory per run. Since session 4 the two demo binaries import it too (D17); the proxy and tool server never do.

## D12: the policy is the Identity Lab's `lab.cedar`, copied and pinned (session 3)
`internal/policy/lab.cedar` is the lab's file as of its commit 28f3064 (Dec 5), embedded with `go:embed` and evaluated by cedar-go v1.9.4 (approved Dec 6). A test pins its sha256, so a change has to be made on purpose, in both repos. The logic mirrors the lab's `policy.py`: the tool registry (tool to scope) is in Go, the allowlist is derived from the policy, unknown agents and tools are denied before Cedar is asked, and the same four reasons come back. An evaluation error counts as a deny. A policy that parses but allows nothing is refused at load.

## D13: the audit line matches the lab's byte for byte
Same keys and order (`time`, `agent`, `tool`, `decision`, `reason`), Python's `", "` and `": "` separators, ASCII-only escaping like `json.dumps(ensure_ascii=True)` (so a zero-width space shows as `\u200b` and a newline can't start a forged line), Python's `isoformat()` time, and the same 128-character clip. Tests compare against lines from the lab's encoder. Checked by hand on Dec 6: the lab's single-event Sigma rules (`detections/rules/` there) matched a log written by this proxy the same way they match the lab's.

## D14: one gate order, one line per outcome, fail closed
Token, request shape, Cedar, scope, then the allow line, then forward. Every deny is logged; an unverified caller is logged as null (lab D8). If a deny line can't be written the agent gets `audit_unavailable`; if the allow line can't be written the call is denied and never forwarded. A panic inside the gate is recovered as a logged `internal_error` deny. The scope is checked again outside Cedar (lab D19), and a test with an allow-everything policy shows that check working alone. Status codes: `Unauthenticated` for token failures, `InvalidArgument` for a missing name, `PermissionDenied` for policy and scope, `Unavailable` for the audit log, `Internal` for a panic. The message is only the reason.

## D15: `ListTools` is filtered and not audited
It shows only the tools the caller may call, so a fooled agent isn't shown tools it can't use. It writes no audit line, as the lab's `tools/list` doesn't (lab D18).

## D16: the audit file is synced after every line
`*os.File` gets `Sync()` after each write, opened append-only with mode 0600. The lab only flushes. A sync per call is slow under load, but this is a lab and a line that isn't on disk shouldn't count as written.

## D17: a Go demo issuer and a scripted demo agent (session 4)
`cmd/demo-issuer` serves the Identity Lab issuer's two routes with a key made at startup, so the demo needs nothing from the other repo; the lab's own issuer still works in its place. It is labelled DEV-ONLY everywhere it prints. `cmd/demo-agent` runs a fixed scenario and exits 1 if any step doesn't get the expected result, so the demo is pass/fail, not a log to read. The "forged" step signs with a key the proxy has never seen.

## D18: one scratch image, hardened compose
A two-stage Dockerfile: `golang:1.27.4` builds static binaries (`CGO_ENABLED=0`, `-trimpath`, `GOTOOLCHAIN=local`), and they run from `scratch`: no shell, no package manager, uid 10001. Compose runs every service with a read-only root filesystem, all capabilities dropped and `no-new-privileges`, on a private network with no published ports; only the audit volume is writable. Dependabot watches the Docker base image. Sandbox-only, not committed: the build sandbox intercepts TLS, so the local test build mounted its CA bundle as a BuildKit secret during `go mod download`.

## D19: govulncheck by hand, not in CI (Dec 6, chosen by Andrew)
`govulncheck` v1.10.0 is run locally before each PR and its result goes in the PR description. Its first run found GO-2026-6866 and GO-2026-6860 in `golang.org/x/net` v0.60.0 (an indirect dependency through grpc, in HTML code this project doesn't call); `golang.org/x/net` was updated to v0.62.0, which pulled `x/sys` and `x/text` along, and the scan is clean.

## D20: recorded demo (2026-12-07)
`demo/` holds a captioned video and a click-through page, built with the same scripts as the other portfolio demos. The terminal in the video replays `demo/build/session.json`, written by `demo/build/capture.py` from a real local run: it builds the programs, starts the DEV-ONLY issuer, the sample tool server and the proxy on 127.0.0.1 without Docker, runs the scripted agent, reads the proxy's audit log and runs the Go tests. `record.mjs` stops if the file no longer matches what the cards say. Labels kept: the agent is a script, the issuer is a stand-in, and the interface is not the MCP gRPC transport. The voice is Kokoro-82M (af_heart). `narrate.py` refuses any Kokoro file whose SHA-256 differs from the vetting report; the files used were the vetted safetensors from the vetting repo, and their hashes matched. The demo page has its own security policy (no network, no storage, no third-party scripts).

## D21: mandate limits after Cedar, for the `purchase` tool (2026-12-29)
Cedar answers who may call a tool. A payment also needs a check on what the call says, so `internal/mandate` runs after Cedar and the scope check and before the allow line. Standard library only; no new Go module.
- A mandate belongs to one agent: currency, budget, merchants, an approval line and an expiry, read from a strict JSON file (unknown fields, trailing text and out-of-range values are refused, so a typo can't mean "no limit"). `mandates.sample.json` is a fictional sample.
- Money is whole minor units. The amount must be a whole JSON number from 1 to 100,000,000. Arguments must be exactly merchant, currency, amount_minor and idempotency_key: a missing or extra one is `mandate_invalid_args`, so the agent can't send its own "approved".
- Check order: no mandate, argument shape, expiry, currency, merchant, duplicate key, budget, approval. Budget comes before approval because a person's yes can't add budget. "Above the line" means strictly above.
- A passing call takes a hold on the budget under a lock, so concurrent calls can't pass the budget together. The hold is committed when the tool server answers. It is released if the audit line can't be written, or if the tool server clearly refused (InvalidArgument, NotFound and similar). On a timeout or a dropped connection it is committed, because the money may have moved; the retry is then a duplicate, not a second charge.
- Approvals are a file a person edits, read on each call above the line. Each names mandate, key, merchant and amount. A missing or malformed file approves nothing.
- A guarded tool with no limiter configured is denied (`mandate_unavailable`). `policy.WithPayments` adds `payments.cedar` (the `buyer` agent) to `lab.cedar` in memory; `lab.cedar` and its pinned hash are untouched.
- Not done on purpose: the audit line keeps the lab's format (D13), so amounts are not in it. Spend state is in memory. Both are in NEXT.md. The "action cost" in the demo is a made-up constant in the script, not something the proxy measures.
- Checked by mutation: removing the missing-limiter check, the merchant, budget, in-flight hold, approval, approval line, duplicate, expiry or currency check, or making the hold settle the wrong way each fails tests. Removing the extra-argument length check alone does not, because the per-name check after it refuses the same input.

## D22: browser playground runs the real mandate code as WebAssembly (2026-12-29)
The playground must show what the proxy does, not a JavaScript copy of it that could drift. `internal/mandate` has no protobuf or gRPC import (`Reserve` takes decoded JSON arguments as `map[string]any`, and `Hold.Settle` takes an `Outcome`), so it compiles to wasm at about 5 MB. The proxy maps its upstream errors to an `Outcome` (`proxy.outcome`); the page picks the outcome directly (`ok`, `refused`, `timeout`).
- `internal/playground` plays a list of steps through `mandate.Limiter`; `cmd/playground-wasm` exposes it as one function. The page only moves text in and out and writes with `textContent`.
- The built `playground.wasm` and Go's own `wasm_exec.js` are committed so any static host works. The build is reproducible (`-trimpath`, `-buildvcs=false` so the commit hash is not stamped in, no build id), and `TestCommittedWasmMatchesSource` fails if either file differs from what the source builds, with `scripts/build-playground.sh` as the fix. This ties the files to the Go toolchain in `go.mod`.
- The page's CSP allows only its own files and `wasm-unsafe-eval`, and it makes no network calls beyond loading its own files. It stores nothing.
- Simulated on purpose, and said on the page: the tool server, the person who approves, the payment, and the action cost (a made-up constant). The Cedar check, the token check and the audit log are not on the page.

## D23: an optional hash chain beside the audit log (2026-12-29)
The audit line is pinned to the lab's format (D13), so integrity can't go inside it. A second file, enabled with `-audit-chain`, holds one record per line: `{seq, line_sha256, prev, hash}` with `hash = SHA-256(prev, seq, line_sha256)` and an all-zero `prev` for the first. Standard library only.
- Detects: a line edited, deleted, inserted or moved; a record edited, deleted or moved; a line with no record. Verification names the first line or record that fails. A partial recompute (one edited line and its own record) still fails, at the next record's `prev`.
- Does not detect, and the tests say so: the same number of lines cut off the end of both files, unless the head (`seq:hash`) was kept somewhere the proxy host can't write, and passed as `-anchor`; and a full recompute of the chain by someone who can write both files. A keyed chain wouldn't help while the key sits on the same host. Shipping the head or the log off the host is the real fix, and stays in NEXT.md.
- Fail closed: the line is written and synced first, then its record. If the record can't be written the log refuses every later call (the proxy denies them as `audit_unavailable`) until it is restarted, and restart verification then reports the line with no record.
- At start the proxy verifies both files and refuses to start on a mismatch, or on an audit log that has lines but no chain, so it never appends to a log that was already altered. The two files must be different. It prints the head at start so an operator can copy it elsewhere.
- Off by default, so the existing demo and compose setup are unchanged. `cmd/audit-verify` exits 0 (ok), 1 (problem found) or 2 (could not read or bad flags).
- Checked by mutation: skipping the line-hash, record-hash, sequence, previous-link, anchor, missing-line or unchained-line checks, never marking the chain broken, not advancing the head, or ignoring the startup check each fails tests. The previous-link mutation first survived; `TestPartialRecomputeBreaksTheNextLink` was added to kill it.

## D24: signed threat warnings can tighten the proxy for a short time (2026-12-29)
The idea (portfolio-ideas #107): a detector, such as a honeypot, sees an attack on a tool and tells proxies, which block that tool briefly. A feed that can block agents is also a target, so the rules are about what a false or stolen-key warning can do.
- A warning only restricts. It names one exact tool or one exact agent the proxy already knows. No wildcards, no allow, no raised limit. It cannot open anything the policy, scope or mandate checks deny. Checked: `TestWarningCannotLoosenWhatPolicyDenies`.
- Signed with Ed25519 (Go standard library, no new module). The signature covers the exact payload bytes. Only keys pinned in a keyring file count. The payload is read only after the signature passes, and strictly (unknown fields are refused, even when signed).
- Bounded in time: a block lasts at most the key's `max_ttl_seconds` (default 15 minutes, never above 1 hour), a warning issued more than 60 seconds ahead is refused, and an expired one is refused. A block ends by itself. Re-warning the same subject can extend it, never shorten it.
- Bounded in volume: at most 8 blocks at once, and each key has a per-hour limit (default 6). Refused warnings don't use up a key's allowance. Ids are remembered until they expire, so a replayed line is refused (`warning_replay`) and after expiry it is just expired.
- Revocation: remove the key from the keyring file. The proxy re-reads it when it changes and drops that key's blocks. A keyring edit that doesn't parse keeps the old keys and logs it; at start a bad keyring stops the proxy.
- Audit: every warning line, accepted or refused, gets one audit line in the lab's format (`agent` null, `tool` `warning:<id>`, a `warning_*` reason). The id is logged only after the signature passed; before that the tool is `warning:unreadable`, so unverified text never reaches the log. A call stopped by a warning is a deny with `warning_blocked`. If the audit write for a warning line fails the block still applies.
- Default is block. `-warnings-mode alert` lets the call through and writes `allowed_under_warning` in its audit line. The coordinator asked the user which default they want; this is the safe-to-change choice until they answer.
- Delivery is a file the proxy re-reads (64 KB and 1000 lines at most). It is a stand-in for a transport. The demo's detector is a script that signs warnings, not a real honeypot.
- What this does not solve, on purpose: a signature shows who said it, not that the warning is true. A stolen key can still take a tool down for up to its TTL, as often as its rate limit allows, until someone removes the key. The rate limit and the 8-block cap keep that small, not zero. Both go in the README limits.
- Checked by mutation: skipping the signature, expiry, not-yet-valid, per-key TTL, absolute TTL, replay, known-subject, active-cap, extension, rate-limit, never-shorten, strict-decode, revocation or audit-once checks, matching an agent by tool name, not enforcing the block, not marking alert mode, and not filtering the tool list. One survived: the feed's stat-based size check, which is equivalent because the same limit is checked again on the bytes read.

