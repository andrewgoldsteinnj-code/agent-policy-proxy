// Package tools is a sample tool server: three tools over a small in-memory
// corpus. The tool names match the Identity Lab's (search_docs, read_doc,
// publish) so the same Cedar policy can govern both. All content is a
// fictional sample.
package tools

import (
	"context"
	"regexp"
	"sort"
	"strings"
	"sync"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// DocIDPattern is the Identity Lab's doc id rule (its DECISIONS D23).
var DocIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// MaxPostLen caps the text publish accepts.
const MaxPostLen = 4096

// Registry lists the tools this server offers, in a fixed order.
var Registry = []*toolcallv1.Tool{
	{Name: "search_docs", Description: "Search the sample corpus. Args: query (string)."},
	{Name: "read_doc", Description: "Read one sample document. Args: id (string)."},
	{Name: "publish", Description: "Publish a post. Args: text (string)."},
	{Name: "purchase", Description: "Sample purchase, no real money. Args: merchant, currency, amount_minor (whole number), idempotency_key."},
}

// Server implements toolcallv1.ToolServiceServer over a fixed corpus.
type Server struct {
	toolcallv1.UnimplementedToolServiceServer

	corpus map[string]string

	mu        sync.Mutex
	published []string
	purchases []Purchase
}

// Purchase is one sample purchase the server accepted.
type Purchase struct {
	Merchant    string
	Currency    string
	AmountMinor int64
	Key         string
}

// Purchases returns what purchase has accepted so far (for tests and the demo).
func (s *Server) Purchases() []Purchase {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Purchase(nil), s.purchases...)
}

// NewServer returns a server over corpus (doc id -> text). Ids that break
// DocIDPattern are refused, as the lab's tool server refuses to start with them.
func NewServer(corpus map[string]string) (*Server, error) {
	c := make(map[string]string, len(corpus))
	for id, text := range corpus {
		if !DocIDPattern.MatchString(id) {
			return nil, status.Errorf(codes.InvalidArgument, "corpus doc id %q breaks the id pattern", id)
		}
		c[id] = text
	}
	return &Server{corpus: c}, nil
}

// SampleCorpus is the fictional corpus the binaries serve.
func SampleCorpus() map[string]string {
	return map[string]string{
		"onboarding":    "Sample: Example Corp onboarding notes. New staff get laptops on day one.",
		"travel_policy": "Sample: Example Corp travel policy. Book economy for flights under six hours.",
		"release_notes": "Sample: release notes for the fictional Widget 2.0.",
	}
}

// Published returns what publish has accepted so far (for tests and the demo).
func (s *Server) Published() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.published...)
}

func (s *Server) ListTools(context.Context, *toolcallv1.ListToolsRequest) (*toolcallv1.ListToolsResponse, error) {
	return &toolcallv1.ListToolsResponse{Tools: Registry}, nil
}

func (s *Server) CallTool(_ context.Context, req *toolcallv1.CallToolRequest) (*toolcallv1.CallToolResponse, error) {
	args := req.GetArguments().GetFields()
	switch req.GetName() {
	case "search_docs":
		q, err := stringArg(args, "query")
		if err != nil {
			return nil, err
		}
		return text(s.search(q)), nil
	case "read_doc":
		id, err := stringArg(args, "id")
		if err != nil {
			return nil, err
		}
		if !DocIDPattern.MatchString(id) {
			return nil, status.Error(codes.InvalidArgument, "invalid doc id")
		}
		body, ok := s.corpus[id]
		if !ok {
			return nil, status.Error(codes.NotFound, "no such doc")
		}
		return text(body), nil
	case "publish":
		t, err := stringArg(args, "text")
		if err != nil {
			return nil, err
		}
		if len(t) > MaxPostLen {
			return nil, status.Error(codes.InvalidArgument, "post too long")
		}
		s.mu.Lock()
		s.published = append(s.published, t)
		s.mu.Unlock()
		return text("published"), nil
	case "purchase":
		return s.purchase(args)
	default:
		return nil, status.Error(codes.NotFound, "unknown tool")
	}
}

// purchase records a sample purchase. It does not check budgets or merchants:
// those limits belong to the proxy (D21), and this server trusts it. It does
// refuse a repeated idempotency key, as a payment processor would.
func (s *Server) purchase(args map[string]*structpb.Value) (*toolcallv1.CallToolResponse, error) {
	var p Purchase
	var err error
	if p.Merchant, err = stringArg(args, "merchant"); err != nil {
		return nil, err
	}
	if p.Currency, err = stringArg(args, "currency"); err != nil {
		return nil, err
	}
	if p.Key, err = stringArg(args, "idempotency_key"); err != nil {
		return nil, err
	}
	n, ok := args["amount_minor"].GetKind().(*structpb.Value_NumberValue)
	if !ok || n.NumberValue != float64(int64(n.NumberValue)) || n.NumberValue < 1 {
		return nil, status.Error(codes.InvalidArgument, "amount_minor must be a positive whole number")
	}
	p.AmountMinor = int64(n.NumberValue)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, q := range s.purchases {
		if q.Key == p.Key {
			return nil, status.Error(codes.AlreadyExists, "idempotency key already used")
		}
	}
	s.purchases = append(s.purchases, p)
	return text("purchased"), nil
}

func (s *Server) search(q string) string {
	q = strings.ToLower(q)
	var hits []string
	for id, body := range s.corpus {
		if q == "" || strings.Contains(strings.ToLower(body), q) {
			hits = append(hits, id)
		}
	}
	sort.Strings(hits)
	return strings.Join(hits, "\n")
}

func stringArg(args map[string]*structpb.Value, key string) (string, error) {
	v, ok := args[key]
	if !ok {
		return "", status.Errorf(codes.InvalidArgument, "missing argument %q", key)
	}
	sv, ok := v.GetKind().(*structpb.Value_StringValue)
	if !ok {
		return "", status.Errorf(codes.InvalidArgument, "argument %q must be a string", key)
	}
	return sv.StringValue, nil
}

func text(s string) *toolcallv1.CallToolResponse {
	return &toolcallv1.CallToolResponse{Content: []*toolcallv1.Content{{Text: s}}}
}
