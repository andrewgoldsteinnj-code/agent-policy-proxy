# Progress

## Session 1 (Dec 6): scaffold and pass-through proxy
- Repo created (private) with house rules, Stop hook (`go vet`, `go test -race`), CI, Dependabot, CODEOWNERS, PR template.
- `proto/toolcall/v1/toolcall.proto` and generated Go code.
- `internal/tools`: sample tool server with `search_docs`, `read_doc`, `publish` over a fictional corpus; doc id pattern enforced.
- `internal/proxy`: pass-through proxy with size limit, upstream timeout, no metadata forwarding, generic transport errors.
- `cmd/toolserver`, `cmd/proxy`.
- 13 tests over in-memory gRPC (`bufconn`), all passing with `-race`.

## Plan
- Session 2: token checks (RS256, `kid` from JWKS, issuer, audience, expiry with an injectable clock), deny reasons and status codes.
- Session 3: cedar-go with the Identity Lab's `lab.cedar`, fail-closed audit log, the attack table.
- Session 4: Docker demo, govulncheck, the shared appsec pipeline if it handles Go, THREAT_MODEL.md.
