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
