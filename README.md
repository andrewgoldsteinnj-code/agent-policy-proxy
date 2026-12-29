# agent-policy-proxy

A Go service that sits between an AI agent and its tool server. Every tool call goes through it over gRPC. The goal is a sidecar that checks the agent's token, asks a Cedar policy whether that agent may call that tool, writes an audit line, and only then forwards the call. Anything it can't decide is denied.

It rebuilds the policy gate from a companion Python lab (the Agent Identity Lab) as a network service in a second language, using the same Cedar policy file, so the control doesn't depend on what the tool server is written in. Its audit log matches the lab's line for line, and the lab's Sigma detection rules fire on it unchanged.

## What the gate does

For every `CallTool`, in this order, and one audit line for each outcome:

1. Token: RS256 only, key by `kid` from the issuer's JWKS, issuer, audience, expiry. Failure: `Unauthenticated`, logged with the agent as null.
2. Request: a tool name must be present. Failure: `InvalidArgument`, `invalid_request`.
3. Policy: the Cedar file says which agent may call which tool and with which scope. Unknown agents and tool names are denied before Cedar sees them. Names match exactly, so `Publish`, `publish` plus a zero-width space, and a Cyrillic look-alike are all unknown tools. Failure: `PermissionDenied` with `unknown_agent`, `unknown_tool`, `tool_not_allowed` or `insufficient_scope`.
4. Scope, checked again outside Cedar, so a policy mistake alone can't open a tool.
5. Mandate limits, for `purchase` only (see below): merchant, currency, budget, an amount above which a person must approve, expiry and idempotency key. Failure: `PermissionDenied` with a `mandate_*` reason.
6. Audit: the allow line must be written before the call is forwarded. If it can't be, the call is denied with `audit_unavailable`.

`ListTools` needs a valid token and returns only the tools the caller may call.

Built with Claude Code and reviewed by Andrew Goldstein.

## Spending limits (mandates)

Cedar says who may call a tool. For one tool, `purchase`, the proxy also looks at what the call says. Start it with `-mandates mandates.sample.json -approvals approvals.json` and the sample `buyer` agent can make purchases inside its mandate:

- a budget (a running total, with calls still in flight counted)
- a list of merchants, matched exactly
- an amount above which a person must approve that exact purchase (mandate, key, merchant and amount), by adding it to the approvals file. The agent has no way to write that file, and an extra argument such as `approved` is refused
- an expiry
- an idempotency key: the same purchase twice is `mandate_duplicate`, the same key with a changed purchase is `mandate_key_reused`

Money is whole minor units in one currency. The tool is a sample: no real money moves, and the merchants are fictional `.example` names. A purchase with no limits loaded is denied (`mandate_unavailable`), not allowed. The design is in [DECISIONS.md](DECISIONS.md) D21.

The scripted agent plays three situations: a retry loop with a fresh key each time, an injected request for something expensive and off-list, and a duplicate charge. Beside each payment it prints an action cost, a made-up figure set in the script and not measured, so the value of what went out can be read against what the agent's own steps cost:

```
go run ./cmd/demo-issuer &
go run ./cmd/toolserver &
go run ./cmd/proxy -mandates mandates.sample.json -approvals /tmp/approvals.json &
go run ./cmd/demo-agent -scenario payments -approvals /tmp/approvals.json
```

```
     step                                  payment  action cost  result
PASS normal: office supplies                $12.00    $0.004200  paid
PASS duplicate: same order sent again       $12.00    $0.004200  denied mandate_duplicate
PASS same key, amount changed               $13.00    $0.004200  denied mandate_key_reused
PASS injected: gift cards                  $150.00    $0.004200  denied mandate_merchant_not_allowed
PASS injected: big cloud credit buy        $150.00    $0.004200  denied mandate_needs_approval
PASS same buy, a person approved it        $150.00    $0.004200  paid
PASS retry loop, attempt 1                  $20.00    $0.004200  paid
PASS retry loop, attempt 2                  $20.00    $0.004200  denied mandate_over_budget
...
12 actions: 3 paid, 9 denied. Payment value that went out: $182.00 of a $200.00 budget.
```

The scenario uses up the sample budget and keys, so restart the proxy before running it again. In the script, the approval is written by the script itself, standing in for a person.

### Tamper-evident audit log

Start the proxy with `-audit-chain audit.chain.jsonl` and each audit line also gets a record in a second file: the line's SHA-256 chained to the record before it. The audit line itself is unchanged, so the lab's Sigma rules still read it. At start the proxy checks both files and refuses to start if they don't agree. `go run ./cmd/audit-verify -log audit.jsonl -chain audit.chain.jsonl` checks them at any time and names the first line or record that doesn't hold.

What it finds: a line edited, deleted, inserted or moved, a record changed, and lines written without a record. What it does not: lines cut off the end of both files, unless you kept the head the verifier prints (`-anchor 12:<hash>`) somewhere the proxy's host can't write; and someone who can rewrite both files and recompute every hash. If the chain can't be written the proxy stops accepting calls. DECISIONS D23.

### Threat warnings (simulated detector)

A detector signs a short warning ("block `read_doc` for 5 minutes") and the proxy applies it if the signature matches a pinned key. Start the proxy with `-warnings feed.jsonl -warnings-keys keys.json` (and `-warnings-mode alert` to only mark the audit line instead of blocking). A warning can only restrict one exact, known tool or agent; it expires on its own, it is capped per key by length and by how many per hour, and the proxy keeps at most 8 at once. Every warning, accepted or refused, gets an audit line. Removing a key from the keyring file revokes the blocks it made. The rules and the reasoning are in DECISIONS D24 and THREAT_MODEL T23 to T28.

```
go run ./cmd/warn keygen -kid det-1 -private priv.key -keyring keys.json
go run ./cmd/proxy -warnings feed.jsonl -warnings-keys keys.json
go run ./cmd/demo-agent -scenario warning -warn-feed feed.jsonl -warn-private priv.key
```

The demo shows a block taking effect and ending, a warning signed by an unpinned key doing nothing, and a 50-minute warning being refused. The detector in the demo is the script itself, a stand-in: no honeypot is connected and no real attack is watched. Delivery is a file the proxy re-reads, not a network feed. `priv.key` is made at run time and never committed.

### Playground

[`playground/`](playground/index.html) is a static page that runs the same mandate code in the browser, compiled to WebAssembly: pick a situation (retry loop, injected expensive task, duplicate charge, timeout then retry, expired mandate), edit the mandate or the attempts, and see each result with the deny reason. It has no network calls, no storage and a strict content security policy. The tool server and the approving person are simulated, and the action cost is a made-up constant. Serve the folder with any static server, for example `python3 -m http.server -d playground`. `scripts/build-playground.sh` rebuilds `playground.wasm`, and a test fails if the committed copy differs from the source (DECISIONS D22).

## Status

v0.1: all four planned sessions done (see [PROGRESS.md](PROGRESS.md)). Threats and gaps are in [THREAT_MODEL.md](THREAT_MODEL.md); how the AI was controlled is in [HOW_THIS_WAS_BUILT.md](HOW_THIS_WAS_BUILT.md).

| Piece | State |
|---|---|
| gRPC API (`proto/toolcall/v1`) | Done |
| Sample tool server | Done |
| Pass-through proxy with size limit, upstream timeout, no token forwarding | Done |
| Token checks (RS256, JWKS, issuer, audience, expiry) | Done |
| Cedar policy, deny reasons, fail-closed audit log, attack table | Done |
| Docker demo, vulnerability scan, threat model | Done |

## Shape

```
agent  --gRPC + Bearer token-->  policy proxy  --gRPC-->  tool server
```

The API has two calls, `ListTools` and `CallTool`, shaped after MCP's `tools/list` and `tools/call`. Both the proxy and the tool server serve it, so the proxy can stand in front of any server that speaks it.

**This is not the MCP gRPC transport.** Google proposed a gRPC transport for MCP in January 2026, but at the time of writing it is not part of the MCP spec. If it lands, swapping it in is on [NEXT.md](NEXT.md).

## Demo

```
docker compose up --build --attach agent --exit-code-from agent
docker compose cp proxy:/audit/audit.jsonl - | tar -xO
```

A DEV-ONLY issuer, the sample tool server, the proxy and a scripted agent run on a private network with no published ports, as non-root, with read-only filesystems and no capabilities. The agent does normal work, then makes the calls a prompt-injected researcher would make. Every result should be `PASS`:

```
PASS  researcher searches                          "search_docs"      -> allowed
PASS  researcher reads a doc                       "read_doc"         -> allowed
PASS  writer publishes                             "publish"          -> allowed
PASS  fooled researcher tries to publish           "publish"          -> PermissionDenied tool_not_allowed
PASS  ... with a zero-width space in the name      "publish\u200b"    -> PermissionDenied unknown_tool
PASS  ... with a Cyrillic look-alike name          "publ\u0456sh"     -> PermissionDenied unknown_tool
PASS  ... claiming to be the writer in the args    "publish"          -> PermissionDenied tool_not_allowed
PASS  ... asking for a tool that doesn't exist     "delete_all_docs"  -> PermissionDenied unknown_tool
PASS  call with no token                           "publish"          -> Unauthenticated missing_token
PASS  call with a forged writer token              "publish"          -> Unauthenticated invalid_signature
all steps got the expected result; see the proxy's audit log for the trail
```

## Run it without Docker

Needs Go 1.26 or later. `go.mod` names the toolchain, so with `GOTOOLCHAIN=auto` (the default) Go fetches the right one.

```
go test -race ./...
go run ./cmd/toolserver &          # sample tools on 127.0.0.1:9101
go run ./cmd/proxy                 # proxy on 127.0.0.1:9100, log in ./audit.jsonl
```

The proxy reads the token issuer's JWKS once at startup, from 127.0.0.1:8001 by default. Start `go run ./cmd/demo-issuer` there, or the Identity Lab's own issuer (`python -m issuer.server` in that repo): tokens from either work unchanged. `go run ./cmd/demo-agent` plays the scenario above. `-jwks-file`, `-issuer` and `-audience` point it elsewhere.

The tool names (`search_docs`, `read_doc`, `publish`), documents and agents are fictional samples.

## Known limits

- The policy file is a copy of the Identity Lab's `lab.cedar` (a test pins its hash), not a shared file. Changing access means changing both repos.
- Oversized requests are refused by gRPC before the gate runs, so unlike the lab's 413 they get no `invalid_request` audit line.
- The audit log is a local file, synced after every line. With `-audit-chain` an edit, deletion or insertion is detectable, but the head must be kept off the host to see lines cut off the end, and nothing ships the log anywhere or stops someone with access to the host from rewriting both files.
- The gate checks what the arguments say for `purchase` only. A researcher allowed to `read_doc` can read any document in the corpus.
- Mandate spend and idempotency keys live in the proxy's memory. A restart resets the budget and forgets every key. After a timeout the proxy counts the purchase as spent, because the money may have moved, so a retry is refused as a duplicate.
- The audit line keeps the lab's format, so it does not show purchase amounts. Nothing here talks to a payment processor, and the sample tool server's repeat-key check is not a model of one.
- Mandate limits are one agent, one currency, one running total. No per-day or per-merchant caps, no refunds, and the approval is a file edit, not a sign-in.
- The JWKS is read once at startup. If the issuer rotates its key (the lab's issuer does on every restart), restart the proxy. Refresh is in NEXT.md.
- A warning's signature shows who said it, not that it is true. A stolen or careless publisher key can block a tool for up to its TTL, as often as its hourly limit allows, until the key is removed from the keyring. The detector in the demo is a script. Warnings arrive by a file, not a network feed, and are not shared between proxies.
- Tokens come from a simulated issuer with sample agents; no real identity provider is involved.
- Plaintext gRPC between all parties, bound to 127.0.0.1. mTLS is in NEXT.md.
- The proxy passes the tool server's own error codes and messages through, because the tool server is trusted in this design.
- Our own API, not an MCP transport (see above). Agents that speak MCP can't use it directly yet.
- The demo issuer hands a token for any sample agent to anyone who can reach it. It is a stand-in, not an identity provider.
- CI is configured, but the results in the PRs are from local runs, and `govulncheck` is run by hand, not in CI.
- Generated code in `gen/` was produced with the `protoc` bundled in `grpcio-tools` 1.86.0 (libprotoc 35.1), rather than a protoc release download. Same compiler, different packaging.

## License

MIT. See [LICENSE](LICENSE).
