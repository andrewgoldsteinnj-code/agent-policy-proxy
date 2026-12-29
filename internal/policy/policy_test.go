package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"
)

// The embedded file must stay the Identity Lab's lab.cedar as of commit
// 28f3064 (Dec 5). Changing it here on purpose means updating this hash and
// DECISIONS.md D12 in the same change.
const labPolicySHA256 = "02c98dce0713fef61324eccd9582035ab3c5b8dea9442a0267092dff0dd09d9f"

func TestEmbeddedPolicyIsTheLabs(t *testing.T) {
	sum := sha256.Sum256(labPolicy)
	if got := hex.EncodeToString(sum[:]); got != labPolicySHA256 {
		t.Fatalf("lab.cedar changed: sha256 %s", got)
	}
}

func lab(t *testing.T) *Policy {
	t.Helper()
	p, err := Lab()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAllowlistDerivedFromPolicy(t *testing.T) {
	p := lab(t)
	if got := p.AllowedTools("researcher"); !reflect.DeepEqual(got, []string{"read_doc", "search_docs"}) {
		t.Errorf("researcher: %v", got)
	}
	if got := p.AllowedTools("writer"); !reflect.DeepEqual(got, []string{"publish"}) {
		t.Errorf("writer: %v", got)
	}
	if got := p.AllowedTools("mallory"); got != nil {
		t.Errorf("unknown agent: %v", got)
	}
}

func TestCheck(t *testing.T) {
	p := lab(t)
	read, pub := []string{"tools:read"}, []string{"tools:publish"}
	both := []string{"tools:read", "tools:publish"}
	cases := []struct {
		agent, tool string
		scopes      []string
		want        Decision
	}{
		{"researcher", "search_docs", read, Decision{true, ReasonAllowed}},
		{"researcher", "read_doc", read, Decision{true, ReasonAllowed}},
		{"writer", "publish", pub, Decision{true, ReasonAllowed}},
		// The allowlist and the scope must both hold (lab D7).
		{"researcher", "publish", both, Decision{false, ReasonToolNotAllowed}},
		{"researcher", "publish", pub, Decision{false, ReasonToolNotAllowed}},
		{"writer", "read_doc", both, Decision{false, ReasonToolNotAllowed}},
		{"researcher", "read_doc", nil, Decision{false, ReasonInsufficientScope}},
		{"researcher", "read_doc", pub, Decision{false, ReasonInsufficientScope}},
		{"writer", "publish", []string{"tools:Publish"}, Decision{false, ReasonInsufficientScope}},
		// Exact names only.
		{"Researcher", "read_doc", read, Decision{false, ReasonUnknownAgent}},
		{"researcher\u200b", "read_doc", read, Decision{false, ReasonUnknownAgent}},
		{"", "read_doc", read, Decision{false, ReasonUnknownAgent}},
		{"writer", "Publish", pub, Decision{false, ReasonUnknownTool}},
		{"writer", "publish\u200b", pub, Decision{false, ReasonUnknownTool}},
		{"writer", "publ\u0456sh", pub, Decision{false, ReasonUnknownTool}}, // Cyrillic i
		{"writer", "delete_all", pub, Decision{false, ReasonUnknownTool}},
		{"writer", "", pub, Decision{false, ReasonUnknownTool}},
	}
	for _, c := range cases {
		if got := p.Check(c.agent, c.tool, c.scopes); got != c.want {
			t.Errorf("%q %q %v: got %+v, want %+v", c.agent, c.tool, c.scopes, got, c.want)
		}
	}
}

func TestLoadRefusesUselessPolicies(t *testing.T) {
	if _, err := Load("bad", []byte("permit (")); err == nil {
		t.Error("parse error accepted")
	}
	if _, err := Load("empty", []byte("")); err == nil {
		t.Error("empty policy accepted")
	}
	forbidAll := []byte(`permit (principal == Agent::"writer", action, resource);
forbid (principal, action, resource);`)
	if _, err := Load("forbid", forbidAll); err == nil {
		t.Error("policy that allows nothing accepted")
	}
}

// A policy that errors at evaluation time must deny, not allow.
func TestEvaluationErrorDenies(t *testing.T) {
	doc := []byte(`permit (principal == Agent::"writer", action == Action::"publish", resource)
when { context.scopes.contains("tools:publish") };
permit (principal == Agent::"writer", action == Action::"read_doc", resource)
when { context.missing_attribute == 1 };`)
	p, err := Load("err", doc)
	if err != nil {
		t.Fatal(err)
	}
	if d := p.Check("writer", "read_doc", []string{"tools:read"}); d.Allowed {
		t.Fatalf("evaluation error allowed the call: %+v", d)
	}
}

func TestPaymentsPolicyAddsOnlyTheBuyer(t *testing.T) {
	p, err := WithPayments()
	if err != nil {
		t.Fatal(err)
	}
	if got := p.AllowedTools("buyer"); !reflect.DeepEqual(got, []string{"purchase", "read_doc"}) {
		t.Errorf("buyer: %v", got)
	}
	// The lab's two agents keep exactly what they had.
	if got := p.AllowedTools("researcher"); !reflect.DeepEqual(got, []string{"read_doc", "search_docs"}) {
		t.Errorf("researcher: %v", got)
	}
	if got := p.AllowedTools("writer"); !reflect.DeepEqual(got, []string{"publish"}) {
		t.Errorf("writer: %v", got)
	}
	spend, read := []string{"payments:spend"}, []string{"tools:read"}
	cases := []struct {
		agent, tool string
		scopes      []string
		want        Decision
	}{
		{"buyer", "purchase", spend, Decision{true, ReasonAllowed}},
		{"buyer", "purchase", read, Decision{false, ReasonInsufficientScope}},
		{"buyer", "publish", []string{"tools:publish"}, Decision{false, ReasonToolNotAllowed}},
		{"buyer", "search_docs", read, Decision{false, ReasonToolNotAllowed}},
		{"researcher", "purchase", spend, Decision{false, ReasonToolNotAllowed}},
		{"writer", "purchase", spend, Decision{false, ReasonToolNotAllowed}},
		{"buyer", "Purchase", spend, Decision{false, ReasonUnknownTool}},
	}
	for _, c := range cases {
		if got := p.Check(c.agent, c.tool, c.scopes); got != c.want {
			t.Errorf("%q %q %v: got %+v, want %+v", c.agent, c.tool, c.scopes, got, c.want)
		}
	}
}

// The plain lab policy never learns about the buyer.
func TestLabPolicyHasNoBuyer(t *testing.T) {
	if got := lab(t).Check("buyer", "purchase", []string{"payments:spend"}); got.Allowed || got.Reason != ReasonUnknownAgent {
		t.Errorf("%+v", got)
	}
}
