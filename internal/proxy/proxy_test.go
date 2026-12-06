package proxy

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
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
	delay time.Duration
}

func (r *recorder) CallTool(ctx context.Context, req *toolcallv1.CallToolRequest) (*toolcallv1.CallToolResponse, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	r.mu.Lock()
	r.mds = append(r.mds, md)
	r.mu.Unlock()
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
}

func newHarness(t *testing.T, timeout time.Duration, delay time.Duration) *harness {
	t.Helper()
	ts, err := tools.NewServer(tools.SampleCorpus())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recorder{ToolServiceServer: ts, delay: delay}
	ug := grpc.NewServer()
	toolcallv1.RegisterToolServiceServer(ug, rec)
	up := serve(t, ug)

	p := New(toolcallv1.NewToolServiceClient(up), timeout)
	pc := serve(t, NewGRPCServer(p))
	return &harness{agent: toolcallv1.NewToolServiceClient(pc), tools: ts, upstream: rec}
}

func args(t *testing.T, m map[string]any) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(m)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestListToolsForwarded(t *testing.T) {
	h := newHarness(t, 0, 0)
	resp, err := h.agent.ListTools(context.Background(), &toolcallv1.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range resp.Tools {
		names = append(names, tl.Name)
	}
	if got := strings.Join(names, ","); got != "search_docs,read_doc,publish" {
		t.Fatalf("tools %s", got)
	}
}

func TestCallToolForwarded(t *testing.T) {
	h := newHarness(t, 0, 0)
	resp, err := h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{
		Name: "read_doc", Arguments: args(t, map[string]any{"id": "release_notes"}),
	})
	if err != nil || !strings.Contains(resp.Content[0].Text, "Widget") {
		t.Fatalf("got %v, %v", resp, err)
	}
}

func TestAgentTokenNotForwarded(t *testing.T) {
	h := newHarness(t, 0, 0)
	ctx := metadata.AppendToOutgoingContext(context.Background(),
		"authorization", "Bearer sample-token", "x-agent", "researcher")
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
	_, err := h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{
		Name: "read_doc", Arguments: args(t, map[string]any{"id": "nope"}),
	})
	if status.Code(err) != codes.NotFound {
		t.Fatalf("got %v", err)
	}
}

func TestEmptyNameRejectedBeforeUpstream(t *testing.T) {
	h := newHarness(t, 0, 0)
	_, err := h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("got %v", err)
	}
	if n := len(h.upstream.calls()); n != 0 {
		t.Fatalf("upstream saw %d calls", n)
	}
}

func TestOversizedRequestRejected(t *testing.T) {
	h := newHarness(t, 0, 0)
	_, err := h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{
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
	start := time.Now()
	_, err := h.agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{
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
	agent := toolcallv1.NewToolServiceClient(serve(t, NewGRPCServer(New(toolcallv1.NewToolServiceClient(conn), 200*time.Millisecond))))
	_, err = agent.CallTool(context.Background(), &toolcallv1.CallToolRequest{Name: "search_docs"})
	if st := status.Convert(err); st.Code() != codes.Unavailable && st.Code() != codes.DeadlineExceeded {
		t.Fatalf("got %v", err)
	} else if st.Message() != "upstream_unavailable" && st.Message() != "upstream_timeout" {
		t.Fatalf("leaked detail: %q", st.Message())
	}
}
