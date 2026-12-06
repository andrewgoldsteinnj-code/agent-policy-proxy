# Progress

## Session 1 (Dec 6): scaffold and pass-through proxy
- Repo created (private) with house rules, Stop hook (`go vet`, `go test -race`), CI, Dependabot, CODEOWNERS, PR template.
- `proto/toolcall/v1/toolcall.proto` and generated Go code.
- `internal/tools`: sample tool server with `search_docs`, `read_doc`, `publish` over a fictional corpus; doc id pattern enforced.
- `internal/proxy`: pass-through proxy with size limit, upstream timeout, no metadata forwarding, generic transport errors.
- `cmd/toolserver`, `cmd/proxy`.
- 13 tests over in-memory gRPC (`bufconn`), all passing with `-race`.

## Session 2 (Dec 6): token checks
- `internal/auth`: JWKS parsing with strict key checks, RS256 verifier with the lab's deny reasons, `Bearer` header parsing.
- Proxy checks the token on every call before anything else; failures are `Unauthenticated` with the reason only.
- `cmd/proxy` reads the JWKS from the lab issuer's URL or a file; `-issuer` and `-audience` flags.
- Attack table: 19 refused-token cases (`alg: none`, HS256 with the public key as secret, foreign key under our `kid`, swapped payload, stripped signature, wrong issuer or audience, expired, missing or future `iat`, `nbf`, bad claim types) plus 7 through the proxy, each checking the tool server saw nothing.
- Mutation checks: turning off the leeway, the alg check, the `iat` requirement, the audience check, the two-header check or the proxy's token check each fails tests.
- Smoke test by hand: tokens from the Identity Lab's Python issuer are accepted by the Go proxy; a missing or altered token is refused.

## Plan
- Session 3: cedar-go with the Identity Lab's `lab.cedar`, fail-closed audit log, the attack table.
- Session 4: Docker demo, govulncheck, the shared appsec pipeline if it handles Go, THREAT_MODEL.md.
