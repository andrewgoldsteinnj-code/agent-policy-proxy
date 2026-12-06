# agent-policy-proxy

A Go service that sits between an AI agent and its tool server. Every tool call goes through it over gRPC. The goal is a sidecar that checks the agent's token, asks a Cedar policy whether that agent may call that tool, writes an audit line, and only then forwards the call. Anything it can't decide is denied.

It rebuilds the policy gate from a companion Python lab (the Agent Identity Lab) as a network service in a second language, using the same Cedar policy file, so the control doesn't depend on what the tool server is written in.

Built with Claude Code and reviewed by Andrew Goldstein.

## Status

Session 2 of 4 (see [PROGRESS.md](PROGRESS.md)).

| Piece | State |
|---|---|
| gRPC API (`proto/toolcall/v1`) | Done |
| Sample tool server | Done |
| Pass-through proxy with size limit, upstream timeout, no token forwarding | Done |
| Token checks (RS256, JWKS, issuer, audience, expiry) | Done |
| Cedar policy, deny reasons, fail-closed audit log, attack table | Session 3 |
| Docker demo, vulnerability scan, threat model | Session 4 |

## Shape

```
agent  --gRPC + Bearer token-->  policy proxy  --gRPC-->  tool server
```

The API has two calls, `ListTools` and `CallTool`, shaped after MCP's `tools/list` and `tools/call`. Both the proxy and the tool server serve it, so the proxy can stand in front of any server that speaks it.

**This is not the MCP gRPC transport.** Google proposed a gRPC transport for MCP in January 2026, but at the time of writing it is not part of the MCP spec. If it lands, swapping it in is on [NEXT.md](NEXT.md).

## Run it

Needs Go 1.26 or later. `go.mod` names the toolchain, so with `GOTOOLCHAIN=auto` (the default) Go fetches the right one.

```
go test -race ./...
go run ./cmd/toolserver &          # sample tools on 127.0.0.1:9101
go run ./cmd/proxy                 # proxy on 127.0.0.1:9100
```

The proxy reads the token issuer's JWKS once at startup. By default it expects the Identity Lab's simulated OIDC issuer (`python -m issuer.server` in that repo, on 127.0.0.1:8001), and tokens minted there work here unchanged. `-jwks-file`, `-issuer` and `-audience` point it elsewhere.

The tool names (`search_docs`, `read_doc`, `publish`), documents and agents are fictional samples.

## Known limits

- Authentication only, no authorization yet: any agent with a valid token can call any tool, so the researcher can still `publish`. The Cedar policy comes in session 3. Do not use it as a security boundary yet.
- The JWKS is read once at startup. If the issuer rotates its key (the lab's issuer does on every restart), restart the proxy. Refresh is in NEXT.md.
- Tokens come from a simulated issuer with sample agents; no real identity provider is involved.
- Plaintext gRPC between all parties, bound to 127.0.0.1. mTLS is in NEXT.md.
- The proxy passes the tool server's own error codes and messages through, because the tool server is trusted in this design.
- Our own API, not an MCP transport (see above). Agents that speak MCP can't use it directly yet.
- Generated code in `gen/` was produced with the `protoc` bundled in `grpcio-tools` 1.86.0 (libprotoc 35.1), because the protoc release downloads were not reachable from the build sandbox. Same compiler, different packaging.
