# Next

- MCP over streamable HTTP on the agent side, so the Identity Lab's Python agents can use the proxy unchanged.
- mTLS between proxy and tool server, with SPIFFE-style ids.
- A Kubernetes sidecar manifest next to the Identity Lab's `deploy/kubernetes/`.
- Swap in the official MCP gRPC transport if it lands in the spec.
- A check in CI that `gen/` matches `proto/` (needs protoc in CI).
- JWKS refresh when a token names an unknown `kid` (rate limited), so the proxy survives an issuer key rotation.
- A small committed agent CLI for the demo (session 4 may need it).
- Log oversized requests as `invalid_request` with a stats handler or interceptor, as the lab does for 413.
- Argument-level rules (which document ids an agent may read), as Cedar resource attributes.
- Ship the audit log, or at least the chain head, off the host (syslog or OpenTelemetry) so the host can't quietly rewrite both files. Today the head must be copied by hand.
- Run the shared appsec-pipeline workflow here (gitleaks, OSV on go.mod, Semgrep p/golang) once CI can run.
- Rate limiting per agent.
- Mandates: keep spend and idempotency keys across restarts (a small file or a database), with a test that kills the proxy mid-run.
- Mandates: put purchase amounts in a second record (the chain only covers the lab-format line, which has no amounts).
- Mandates: per-day and per-merchant caps, several currencies, and a person signing approvals instead of editing a file.
- Playground: a shareable link that carries the edited mandate and attempts, and a recorded walkthrough.
- Warnings: a real transport between instances (and a honeypot publishing to it), several publishers with their own limits, and a way for an operator to confirm or clear a warning by hand.
- Warnings: block only some agents or arguments, not a whole tool; a signed "clear" that can end a block early (it would only loosen, so it needs its own rules).
