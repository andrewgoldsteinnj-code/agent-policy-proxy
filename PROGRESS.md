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

## Plan
- Session 2: token checks (RS256, `kid` from JWKS, issuer, audience, expiry with an injectable clock), deny reasons and status codes.
- Session 3: cedar-go with the Identity Lab's `lab.cedar`, fail-closed audit log, the attack table.
- Session 4: Docker demo, govulncheck, the shared appsec pipeline if it handles Go, THREAT_MODEL.md.
