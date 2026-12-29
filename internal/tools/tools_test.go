package tools

import (
	"context"
	"strings"
	"testing"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

func call(t *testing.T, s *Server, name string, args map[string]any) (*toolcallv1.CallToolResponse, error) {
	t.Helper()
	st, err := structpb.NewStruct(args)
	if err != nil {
		t.Fatal(err)
	}
	return s.CallTool(context.Background(), &toolcallv1.CallToolRequest{Name: name, Arguments: st})
}

func newSample(t *testing.T) *Server {
	t.Helper()
	s, err := NewServer(SampleCorpus())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestNewServerRefusesBadDocIDs(t *testing.T) {
	for _, id := range []string{"", "Upper", "../etc", "a b", "-lead", strings.Repeat("a", 65), "publish\u200b"} {
		if _, err := NewServer(map[string]string{id: "x"}); err == nil {
			t.Errorf("id %q accepted", id)
		}
	}
}

func TestReadDoc(t *testing.T) {
	s := newSample(t)
	resp, err := call(t, s, "read_doc", map[string]any{"id": "onboarding"})
	if err != nil || !strings.Contains(resp.Content[0].Text, "onboarding") {
		t.Fatalf("got %v, %v", resp, err)
	}
	cases := map[string]codes.Code{"nope": codes.NotFound, "../onboarding": codes.InvalidArgument}
	for id, want := range cases {
		_, err := call(t, s, "read_doc", map[string]any{"id": id})
		if status.Code(err) != want {
			t.Errorf("read_doc %q: got %v, want %v", id, err, want)
		}
	}
}

func TestSearchDocs(t *testing.T) {
	resp, err := call(t, newSample(t), "search_docs", map[string]any{"query": "POLICY"})
	if err != nil || resp.Content[0].Text != "travel_policy" {
		t.Fatalf("got %v, %v", resp, err)
	}
}

func TestPublish(t *testing.T) {
	s := newSample(t)
	if _, err := call(t, s, "publish", map[string]any{"text": "hello"}); err != nil {
		t.Fatal(err)
	}
	if got := s.Published(); len(got) != 1 || got[0] != "hello" {
		t.Fatalf("published %v", got)
	}
	_, err := call(t, s, "publish", map[string]any{"text": strings.Repeat("x", MaxPostLen+1)})
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("long post: %v", err)
	}
}

func TestArgumentChecks(t *testing.T) {
	s := newSample(t)
	if _, err := call(t, s, "read_doc", map[string]any{}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("missing arg: %v", err)
	}
	if _, err := call(t, s, "read_doc", map[string]any{"id": 7}); status.Code(err) != codes.InvalidArgument {
		t.Errorf("non-string arg: %v", err)
	}
	// Names are matched exactly: no case folding, no trimming.
	for _, name := range []string{"Publish", "publish ", "publish\u200b", "nope"} {
		if _, err := call(t, s, name, map[string]any{"text": "x"}); status.Code(err) != codes.NotFound {
			t.Errorf("tool %q: %v", name, err)
		}
	}
	if len(s.Published()) != 0 {
		t.Fatal("a look-alike name reached publish")
	}
}

func TestPurchaseRecordsOnceAndRefusesReusedKey(t *testing.T) {
	s, err := NewServer(SampleCorpus())
	if err != nil {
		t.Fatal(err)
	}
	call := func(m map[string]any) error {
		a, _ := structpb.NewStruct(m)
		_, err := s.CallTool(context.Background(), &toolcallv1.CallToolRequest{Name: "purchase", Arguments: a})
		return err
	}
	good := map[string]any{"merchant": "office-supplies.example", "currency": "USD", "amount_minor": 1200, "idempotency_key": "order-0001-a"}
	if err := call(good); err != nil {
		t.Fatal(err)
	}
	if status.Code(call(good)) != codes.AlreadyExists {
		t.Error("reused key accepted")
	}
	bad := map[string]any{"merchant": "office-supplies.example", "currency": "USD", "amount_minor": 12.5, "idempotency_key": "order-0002-a"}
	if status.Code(call(bad)) != codes.InvalidArgument {
		t.Error("fractional amount accepted")
	}
	if p := s.Purchases(); len(p) != 1 || p[0].AmountMinor != 1200 {
		t.Errorf("%+v", p)
	}
}
