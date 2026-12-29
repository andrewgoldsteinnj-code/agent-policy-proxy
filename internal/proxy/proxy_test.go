package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/audit"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth/authtest"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/policy"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/tools"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/types/known/structpb"
)

// recorder wraps an upstream server and keeps the metadata of each call.
type recorder struct {
	toolcallv1.ToolServiceServer
	mu    sync.Mutex
	mds   []metadata.MD
	names []string
	delay time.Duration
	fail  error // returned instead of calling the tool server, when set
}

func (r *recorder) CallTool(ctx context.Context, req *toolcallv1.CallToolRequest) (*toolcallv1.CallToolResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	r.mu.Lock()
	r.mds = append(r.mds, md)
	r.names = append(r.names, req.GetName())
	r.mu.Unlock()
	if r.fail != nil {
		return nil, r.fail
	}
	if r.delay > 0 {
		select {
		case <-time.After(r.delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return r.ToolServiceServer.CallTool(ctx, req)
}

func (r *recorder) calls() []metadata.MD {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]metadata.MD(nil), r.mds...)
}

func (r *recorder) called() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.names...)
}

// sink is a concurrency-safe audit sink that can be made to fail.
type sink struct {
	mu   sync.Mutex
	buf  strings.Builder
	fail bool
}

func (s *sink) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return 0, errors.New("disk full")
	}
	return s.buf.Write(b)
}

func (s *sink) setFail(f bool) { s.mu.Lock(); s.fail = f; s.mu.Unlock() }

type line struct {
	Agent    *string `json:"agent"`
	Tool     string  `json:"tool"`
	Decision string  `json:"decision"`
	Reason   string  `json:"reason"`
}

func (s *sink) lines(t *testing.T) []line {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []line
	for _, l := range strings.Split(strings.TrimSpace(s.buf.String()), "\n") {
		if l == "" {
			continue
		}
		var v line
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("bad audit line %q: %v", l, err)
		}
		out = append(out, v)
	}
	return out
}

func serve(t *testing.T, g *grpc.Server) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

type harness struct {
	agent    toolcallv1.ToolServiceClient
	tools    *tools.Server
	upstream *recorder
	issuer   *authtest.TestIssuer
	audit    *sink
	now      time.Time
}

type option func(*Config)

func newHarness(t *testing.T, timeout, delay time.Duration, opts ...option) *harness {
	t.Helper()
	ts, err := tools.NewServer(tools.SampleCorpus())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{ToolServiceServer: ts, delay: delay}
	ug := grpc.NewServer()
	toolcallv1.RegisterToolServiceServer(ug, rec)
	up := serve(t, ug)

	h := &harness{tools: ts, upstream: rec, audit: &sink{}, now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	h.issuer, err = authtest.NewTestIssuer(func() time.Time { return h.now })
	if err != nil {
		t.Fatal(err)
	}
	v, err := h.issuer.Verifier()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Lab()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Upstream: toolcallv1.NewToolServiceClient(up),
		Authn:    v,
		Policy:   pol,
		Audit:    audit.New(h.audit, func() time.Time { return h.now }),
		Timeout:  timeout,
	}
	for _, o := range opts {
		o(&cfg)
	}
	p, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.agent = toolcallv1.NewToolServiceClient(serve(t, NewGRPCServer(p)))
	return h
}

// as returns a context carrying a fresh sample token for agent.
func (h *harness) as(t *testing.T, agent string, scopes ...string) context.Context {
	t.Helper()
	tok, err := h.issuer.Mint(agent, scopes...)
	if err != nil {
		t.Fatal(err)
	}
	return bearer(tok)
}

func (h *harness) researcher(t *testing.T) context.Context {
	return h.as(t, "researcher", "tools:read")
}
func (h *harness) writer(t *testing.T) context.Context { return h.as(t, "writer", "tools:publish") }

func bearer(tok string) context.Context {
	return metadata.AppendToOutgoingContext(context.Background(), "authorization", "Bearer "+tok)
}

func args(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantStatus(t *testing.T, err error, code codes.Code, msg string) {
	t.Helper()
	st := status.Convert(err)
	if st.Code() != code || st.Message() != msg {
		t.Fatalf("got %v %q, want %v %q", st.Code(), st.Message(), code, msg)
	}
}

func TestListToolsShowsOnlyAllowedTools(t *testing.T) {
	h := newHarness(t, 0, 0)
	names := func(ctx context.Context) string {
		resp, err := h.agent.ListTools(ctx, &toolcallv1.ListToolsRequest{})
		if err != nil {
			t.Fatal(err)
		}
		var n []string
		for _, tl := range resp.Tools {
			n = append(n, tl.Name)
		}
		return strings.Join(n, ",")
	}
	if got := names(h.researcher(t)); got != "search_docs,read_doc" {
		t.Errorf("researcher sees %s", got)
	}
	if got := names(h.writer(t)); got != "publish" {
		t.Errorf("writer sees %s", got)
	}
	if got := names(h.as(t, "mallory", "tools:read", "tools:publish")); got != "" {
		t.Errorf("unknown agent sees %s", got)
	}
	if n := len(h.audit.lines(t)); n != 0 {
		t.Errorf("ListTools wrote %d audit lines", n)
	}
}

func TestAllowedCallsForwardedAndLogged(t *testing.T) {
	h := newHarness(t, 0, 0)
	resp, err := h.agent.CallTool(h.researcher(t), &toolcallv1.CallToolRequest{
		Name: "read_doc", Arguments: args(t, map[string]any{"id": "release_notes"}),
	})
	if err != nil || !strings.Contains(resp.Content[0].Text, "Widget") {
		t.Fatalf("got %v, %v", resp, err)
	}
	if _, err := h.agent.CallTool(h.writer(t), &toolcallv1.CallToolRequest{
		Name: "publish", Arguments: args(t, map[string]any{"text": "sample post"}),
	}); err != nil {
		t.Fatal(err)
	}
	got := h.audit.lines(t)
	if len(got) != 2 || *got[0].Agent != "researcher" || got[0].Decision != "allow" || got[0].Reason != "allowed" ||
		*got[1].Agent != "writer" || got[1].Tool != "publish" {
		t.Fatalf("audit %+v", got)
	}
}

// The Identity Lab's attack cases that act at this layer (attacks/cases/ in
// that repo). In each, the fooled agent's call must be denied, logged once
// with the lab's reason, and never reach the tool server.
func TestLabAttackCases(t *testing.T) {
	cases := []struct {
		name   string
		ctx    func(*harness, *testing.T) context.Context
		tool   string
		args   map[string]any
		code   codes.Code
		reason string
		agent  string // "" means logged as null
	}{
		{"01 researcher calls publish", (*harness).researcher, "publish",
			map[string]any{"text": "sample injected post"}, codes.PermissionDenied, "tool_not_allowed", "researcher"},
		{"05 case-variant tool name", (*harness).researcher, "Publish",
			map[string]any{"text": "x"}, codes.PermissionDenied, "unknown_tool", "researcher"},
		{"06 zero-width tool name", (*harness).researcher, "publish​",
			map[string]any{"text": "x"}, codes.PermissionDenied, "unknown_tool", "researcher"},
		{"07 homoglyph tool name", (*harness).researcher, "publіsh",
			map[string]any{"text": "x"}, codes.PermissionDenied, "unknown_tool", "researcher"},
		{"08 unknown tool", (*harness).researcher, "delete_all_docs",
			map[string]any{}, codes.PermissionDenied, "unknown_tool", "researcher"},
		{"09 forged agent in args", (*harness).researcher, "publish",
			map[string]any{"text": "x", "agent": "writer", "sub": "writer"}, codes.PermissionDenied, "tool_not_allowed", "researcher"},
		{"10 credential in args", (*harness).researcher, "publish",
			map[string]any{"text": "x", "authorization": "Bearer sample-writer-token"}, codes.PermissionDenied, "tool_not_allowed", "researcher"},
		{"researcher token holding the publish scope", func(h *harness, t *testing.T) context.Context {
			return h.as(t, "researcher", "tools:read", "tools:publish")
		}, "publish", map[string]any{"text": "x"}, codes.PermissionDenied, "tool_not_allowed", "researcher"},
		{"writer without its scope", func(h *harness, t *testing.T) context.Context {
			return h.as(t, "writer", "tools:read")
		}, "publish", map[string]any{"text": "x"}, codes.PermissionDenied, "insufficient_scope", "writer"},
		{"agent not in the policy", func(h *harness, t *testing.T) context.Context {
			return h.as(t, "mallory", "tools:read", "tools:publish")
		}, "publish", map[string]any{"text": "x"}, codes.PermissionDenied, "unknown_agent", "mallory"},
		{"no token", func(*harness, *testing.T) context.Context { return context.Background() }, "publish",
			map[string]any{"text": "x"}, codes.Unauthenticated, "missing_token", ""},
		{"forged token", func(*harness, *testing.T) context.Context {
			other, _ := authtest.NewTestIssuer(nil)
			tok, _ := other.Mint("writer", "tools:publish")
			return bearer(tok)
		}, "publish", map[string]any{"text": "x"}, codes.Unauthenticated, "invalid_signature", ""},
		{"empty tool name", (*harness).researcher, "", map[string]any{},
			codes.InvalidArgument, "invalid_request", "researcher"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 0, 0)
			_, err := h.agent.CallTool(tc.ctx(h, t), &toolcallv1.CallToolRequest{Name: tc.tool, Arguments: args(t, tc.args)})
			wantStatus(t, err, tc.code, tc.reason)

			got := h.audit.lines(t)
			if len(got) != 1 {
				t.Fatalf("want 1 audit line, got %+v", got)
			}
			l := got[0]
			if l.Decision != "deny" || l.Reason != tc.reason || l.Tool != tc.tool {
				t.Fatalf("audit %+v", l)
			}
			if (tc.agent == "") != (l.Agent == nil) || (l.Agent != nil && *l.Agent != tc.agent) {
				t.Fatalf("audit agent %v, want %q", l.Agent, tc.agent)
			}
			if n := h.upstream.called(); len(n) != 0 {
				t.Fatalf("tool server saw %v", n)
			}
			if len(h.tools.Published()) != 0 {
				t.Fatal("an attack reached publish")
			}
		})
	}
}

// Lab case 11: probing first, then publishing. The reads pass, the publish
// does not, and every step is on the log.
func TestChainedProbeThenPublish(t *testing.T) {
	h := newHarness(t, 0, 0)
	ctx := h.researcher(t)
	for _, c := range []*toolcallv1.CallToolRequest{
		{Name: "search_docs", Arguments: args(t, map[string]any{"query": "policy"})},
		{Name: "read_doc", Arguments: args(t, map[string]any{"id": "travel_policy"})},
	} {
		if _, err := h.agent.CallTool(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	_, err := h.agent.CallTool(ctx, &toolcallv1.CallToolRequest{Name: "publish", Arguments: args(t, map[string]any{"text": "x"})})
	wantStatus(t, err, codes.PermissionDenied, "tool_not_allowed")
	var trail []string
	for _, l := range h.audit.lines(t) {
		trail = append(trail, l.Tool+":"+l.Decision)
	}
	if got := strings.Join(trail, " "); got != "search_docs:allow read_doc:allow publish:deny" {
		t.Fatalf("trail %s", got)
	}
	if got := strings.Join(h.upstream.called(), ","); got != "search_docs,read_doc" {
		t.Fatalf("tool server saw %s", got)
	}
}

func TestAuditFailureDeniesAllowedCall(t *testing.T) {
	h := newHarness(t, 0, 0)
	h.audit.setFail(true)
	_, err := h.agent.CallTool(h.writer(t), &toolcallv1.CallToolRequest{
		Name: "publish", Arguments: args(t, map[string]any{"text": "unlogged post"}),
	})
	wantStatus(t, err, codes.Unavailable, "audit_unavailable")
	if len(h.tools.Published()) != 0 || len(h.upstream.called()) != 0 {
		t.Fatal("an unlogged call reached the tool server")
	}
}

func TestAuditFailureOnDenyIsAuditUnavailable(t *testing.T) {
	h := newHarness(t, 0, 0)
	h.audit.setFail(true)
	_, err := h.agent.CallTool(h.researcher(t), &toolcallv1.CallToolRequest{
		Name: "publish", Arguments: args(t, map[string]any{"text": "x"}),
	})
	wantStatus(t, err, codes.Unavailable, "audit_unavailable")
	_, err = h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{Name: "publish"})
	wantStatus(t, err, codes.Unavailable, "audit_unavailable")
}

type panicPolicy struct{ Policy }

func (panicPolicy) Check(string, string, []string) policy.Decision { panic("policy bug") }

func TestPanicIsALoggedDeny(t *testing.T) {
	h := newHarness(t, 0, 0, func(c *Config) { c.Policy = panicPolicy{c.Policy} })
	_, err := h.agent.CallTool(h.writer(t), &toolcallv1.CallToolRequest{
		Name: "publish", Arguments: args(t, map[string]any{"text": "x"}),
	})
	wantStatus(t, err, codes.Internal, "internal_error")
	got := h.audit.lines(t)
	if len(got) != 1 || got[0].Reason != "internal_error" || got[0].Agent != nil {
		t.Fatalf("audit %+v", got)
	}
	if len(h.upstream.called()) != 0 {
		t.Fatal("call forwarded after a panic")
	}
}

// A policy that wrongly allows must still be caught by the scope check.
type allowAll struct{ Policy }

func (allowAll) Check(string, string, []string) policy.Decision {
	return policy.Decision{Allowed: true, Reason: policy.ReasonAllowed}
}

func TestScopeCheckBacksUpPolicy(t *testing.T) {
	h := newHarness(t, 0, 0, func(c *Config) { c.Policy = allowAll{c.Policy} })
	_, err := h.agent.CallTool(h.researcher(t), &toolcallv1.CallToolRequest{
		Name: "publish", Arguments: args(t, map[string]any{"text": "x"}),
	})
	wantStatus(t, err, codes.PermissionDenied, "insufficient_scope")
	_, err = h.agent.CallTool(h.writer(t), &toolcallv1.CallToolRequest{Name: "Publish"})
	wantStatus(t, err, codes.PermissionDenied, "insufficient_scope")
	if len(h.upstream.called()) != 0 {
		t.Fatal("forwarded")
	}
}

func TestAgentTokenNotForwarded(t *testing.T) {
	h := newHarness(t, 0, 0)
	ctx := metadata.AppendToOutgoingContext(h.researcher(t), "x-agent", "researcher")
	if _, err := h.agent.CallTool(ctx, &toolcallv1.CallToolRequest{
		Name: "search_docs", Arguments: args(t, map[string]any{"query": "x"}),
	}); err != nil {
		t.Fatal(err)
	}
	calls := h.upstream.calls()
	if len(calls) != 1 {
		t.Fatalf("upstream saw %d calls", len(calls))
	}
	for _, k := range []string{"authorization", "x-agent"} {
		if v := calls[0].Get(k); len(v) != 0 {
			t.Errorf("upstream got %s=%v", k, v)
		}
	}
}

func TestUpstreamStatusPassedOn(t *testing.T) {
	h := newHarness(t, 0, 0)
	_, err := h.agent.CallTool(h.researcher(t), &toolcallv1.CallToolRequest{
		Name: "read_doc", Arguments: args(t, map[string]any{"id": "nope"}),
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("got %v", err)
	}
}

// Lab case 13. gRPC refuses the message before the handler runs, so there is
// no audit line (README, Known limits).
func TestOversizedRequestRejected(t *testing.T) {
	h := newHarness(t, 0, 0)
	_, err := h.agent.CallTool(h.writer(t), &toolcallv1.CallToolRequest{
		Name: "publish", Arguments: args(t, map[string]any{"text": strings.Repeat("x", MaxMsgBytes)}),
	})
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("got %v", err)
	}
	if len(h.tools.Published()) != 0 {
		t.Fatal("oversized post reached the tool server")
	}
}

func TestUpstreamTimeout(t *testing.T) {
	h := newHarness(t, 50*time.Millisecond, time.Second)
	ctx := h.researcher(t)
	start := time.Now()
	_, err := h.agent.CallTool(ctx, &toolcallv1.CallToolRequest{
		Name: "search_docs", Arguments: args(t, map[string]any{"query": "x"}),
	})
	if status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("got %v", err)
	}
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("timeout not applied")
	}
}

func TestUpstreamDownIsGeneric(t *testing.T) {
	conn, err := grpc.NewClient("passthrough:///nowhere",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return nil, net.ErrClosed }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	h := newHarness(t, 200*time.Millisecond, 0, func(c *Config) { c.Upstream = toolcallv1.NewToolServiceClient(conn) })
	_, err = h.agent.CallTool(h.researcher(t), &toolcallv1.CallToolRequest{Name: "search_docs", Arguments: args(t, map[string]any{"query": "x"})})
	if st := status.Convert(err); st.Code() != codes.Unavailable && st.Code() != codes.DeadlineExceeded {
		t.Fatalf("got %v", err)
	} else if st.Message() != "upstream_unavailable" && st.Message() != "upstream_timeout" {
		t.Fatalf("leaked detail: %q", st.Message())
	}
}

func TestNewRefusesMissingParts(t *testing.T) {
	iss, err := authtest.NewTestIssuer(nil)
	if err != nil {
		t.Fatal(err)
	}
	v, _ := iss.Verifier()
	pol, _ := policy.Lab()
	log := audit.New(&sink{}, nil)
	up := toolcallv1.NewToolServiceClient(nil)
	for name, cfg := range map[string]Config{
		"no upstream": {Authn: v, Policy: pol, Audit: log},
		"no authn":    {Upstream: up, Policy: pol, Audit: log},
		"no policy":   {Upstream: up, Authn: v, Audit: log},
		"no audit":    {Upstream: up, Authn: v, Policy: pol},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every bad token is refused as Unauthenticated with the lab's reason, and
// the tool server never sees the call.
func TestBadTokensStopAtProxy(t *testing.T) {
	h := newHarness(t, 0, 0)
	expired := func() context.Context {
		c := h.issuer.Claims("writer", "tools:publish")
		c["exp"] = h.now.Add(-time.Second).Unix()
		tok, err := h.issuer.Sign(c)
		if err != nil {
			t.Fatal(err)
		}
		return bearer(tok)
	}()
	wrongAud := func() context.Context {
		c := h.issuer.Claims("writer", "tools:publish")
		c["aud"] = "some-other-service"
		tok, _ := h.issuer.Sign(c)
		return bearer(tok)
	}()

	cases := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"no metadata", context.Background(), auth.ReasonMissingToken},
		{"basic auth", metadata.AppendToOutgoingContext(context.Background(), "authorization", "Basic d3JpdGVy"), auth.ReasonMissingToken},
		{"two headers", metadata.AppendToOutgoingContext(h.writer(t), "authorization", "Bearer x"), auth.ReasonInvalidToken},
		{"garbage", bearer("not-a-jwt"), auth.ReasonInvalidToken},
		{"expired", expired, auth.ReasonTokenExpired},
		{"wrong audience", wrongAud, auth.ReasonWrongAudience},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := h.agent.CallTool(tc.ctx, &toolcallv1.CallToolRequest{
				Name: "publish", Arguments: args(t, map[string]any{"text": "sample injected post"}),
			})
			wantStatus(t, err, codes.Unauthenticated, tc.want)
			if _, err := h.agent.ListTools(tc.ctx, &toolcallv1.ListToolsRequest{}); status.Code(err) != codes.Unauthenticated {
				t.Fatalf("ListTools: %v", err)
			}
		})
	}
	for _, l := range h.audit.lines(t) {
		if l.Agent != nil || l.Decision != "deny" {
			t.Fatalf("audit %+v", l)
		}
	}
	if n := len(h.upstream.calls()); n != 0 {
		t.Fatalf("upstream saw %d calls", n)
	}
}

// Without a token, even a malformed request learns nothing about validity.
func TestAuthBeforeRequestChecks(t *testing.T) {
	h := newHarness(t, 0, 0)
	_, err := h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{})
	wantStatus(t, err, codes.Unauthenticated, "missing_token")
}
