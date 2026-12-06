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
Tests in more than one package need to mint tokens, so the helper is a package, not a `_test.go` file. It generates its key in memory per run. It is not imported by any binary.
