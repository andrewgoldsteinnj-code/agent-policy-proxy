# Next

- MCP over streamable HTTP on the agent side, so the Identity Lab's Python agents can use the proxy unchanged.
- mTLS between proxy and tool server, with SPIFFE-style ids.
- A Kubernetes sidecar manifest next to the Identity Lab's `deploy/kubernetes/`.
- Swap in the official MCP gRPC transport if it lands in the spec.
- A check in CI that `gen/` matches `proto/` (needs protoc in CI).
