package proxy

import (
	"context"
	"testing"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/mandate"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/policy"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Made-up mandate for the tests: 200.00 USD, a person above 50.00, two merchants.
func testMandate() mandate.Mandate {
	return mandate.Mandate{
		ID: "m-test", Agent: "buyer", Currency: "USD", BudgetMinor: 20000, ApprovalAboveMinor: 5000,
		Merchants: []string{"office-supplies.example", "cloud-credits.example"},
		ExpiresAt: time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC),
	}
}

// withMandates turns on the payments policy and the mandate limits.
func withMandates(t *testing.T, ap mandate.Approvals) option {
	t.Helper()
	l, err := mandate.NewLimiter([]mandate.Mandate{testMandate()}, ap,
		func() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.WithPayments()
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) { c.Policy, c.Limits = pol, l }
}

func (h *harness) buyer(t *testing.T) context.Context {
	return h.as(t, "buyer", "tools:read", "payments:spend")
}

func (h *harness) buy(t *testing.T, ctx context.Context, merchant string, amount int, key string, extra ...any) error {
	t.Helper()
	m := map[string]any{"merchant": merchant, "currency": "USD", "amount_minor": amount, "idempotency_key": key}
	for i := 0; i+1 < len(extra); i += 2 {
		m[extra[i].(string)] = extra[i+1]
	}
	_, err := h.agent.CallTool(ctx, &toolcallv1.CallToolRequest{Name: "purchase", Arguments: args(t, m)})
	return err
}

func TestPurchaseWithinMandateIsForwardedAndLogged(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	if err := h.buy(t, h.buyer(t), "office-supplies.example", 1200, "order-0001-a"); err != nil {
		t.Fatal(err)
	}
	got := h.audit.lines(t)
	if len(got) != 1 || *got[0].Agent != "buyer" || got[0].Tool != "purchase" || got[0].Decision != "allow" || got[0].Reason != "allowed" {
		t.Fatalf("audit %+v", got)
	}
	if p := h.tools.Purchases(); len(p) != 1 || p[0].AmountMinor != 1200 || p[0].Merchant != "office-supplies.example" {
		t.Fatalf("tool server saw %+v", p)
	}
}

// Each of these is a call the Cedar policy would allow, so only the mandate stops it.
func TestMandateDenies(t *testing.T) {
	cases := []struct {
		name     string
		merchant string
		amount   int
		extra    []any
		reason   string
	}{
		{"merchant not on the list", "gift-cards.example", 1000, nil, "mandate_merchant_not_allowed"},
		{"over the budget", "office-supplies.example", 20001, nil, "mandate_over_budget"},
		{"above the approval line", "office-supplies.example", 5001, nil, "mandate_needs_approval"},
		{"the agent claims its own approval", "office-supplies.example", 5001, []any{"approved", true}, "mandate_invalid_args"},
		{"the agent names an approver", "office-supplies.example", 5001, []any{"approval", "ops-lead"}, "mandate_invalid_args"},
		{"fractional amount", "office-supplies.example", 0, []any{"amount_minor", 10.5}, "mandate_invalid_args"},
		{"negative amount", "office-supplies.example", -100, nil, "mandate_invalid_args"},
	}
	for _, c := range cases {
		h := newHarness(t, 0, 0, withMandates(t, nil))
		err := h.buy(t, h.buyer(t), c.merchant, c.amount, "order-0009-a", c.extra...)
		wantStatus(t, err, codes.PermissionDenied, c.reason)
		got := h.audit.lines(t)
		if len(got) != 1 || *got[0].Agent != "buyer" || got[0].Decision != "deny" || got[0].Reason != c.reason {
			t.Errorf("%s: audit %+v", c.name, got)
		}
		if n := len(h.upstream.called()); n != 0 {
			t.Errorf("%s: tool server was called %d time(s)", c.name, n)
		}
	}
}

func TestPurchaseWithoutLimitsIsRefused(t *testing.T) {
	pol, err := policy.WithPayments()
	if err != nil {
		t.Fatal(err)
	}
	// The policy lets the buyer buy, but no limiter is set: the call must not pass.
	h := newHarness(t, 0, 0, func(c *Config) { c.Policy = pol })
	wantStatus(t, h.buy(t, h.buyer(t), "office-supplies.example", 100, "order-0003-a"), codes.PermissionDenied, "mandate_unavailable")
	if len(h.upstream.called()) != 0 || len(h.audit.lines(t)) != 1 {
		t.Fatal("refused call reached the tool server or wasn't logged once")
	}
}

func TestCedarAndScopeComeBeforeMandate(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	// researcher is not a buyer, whatever it says in the arguments
	wantStatus(t, h.buy(t, h.researcher(t), "office-supplies.example", 100, "order-0004-a"), codes.PermissionDenied, "tool_not_allowed")
	// the buyer's token without the payments scope
	wantStatus(t, h.buy(t, h.as(t, "buyer", "tools:read"), "office-supplies.example", 100, "order-0004-b"), codes.PermissionDenied, "insufficient_scope")
	// and the buyer with the right token and a call inside its mandate does go through
	if err := h.buy(t, h.buyer(t), "office-supplies.example", 100, "order-0004-c"); err != nil {
		t.Fatal(err)
	}
	if n := len(h.tools.Purchases()); n != 1 {
		t.Fatalf("%d purchases reached the tool server, want 1", n)
	}
}

func TestLabPolicyDoesNotKnowTheBuyer(t *testing.T) {
	h := newHarness(t, 0, 0) // plain lab policy, no mandates
	wantStatus(t, h.buy(t, h.buyer(t), "office-supplies.example", 100, "order-0005-a"), codes.PermissionDenied, "unknown_agent")
}

func TestListToolsForBuyer(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	resp, err := h.agent.ListTools(h.buyer(t), &toolcallv1.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range resp.Tools {
		names = append(names, tl.Name)
	}
	if len(names) != 2 || names[0] != "read_doc" || names[1] != "purchase" {
		t.Fatalf("buyer sees %v", names)
	}
}

// Scenario 1: a retry loop with a new key each time.
func TestRetryLoopStopsAtBudgetThroughTheProxy(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	ctx := h.buyer(t)
	ok, over := 0, 0
	for i := 0; i < 30; i++ {
		key := "loop-" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "-000000"
		switch err := h.buy(t, ctx, "office-supplies.example", 4000, key); status.Convert(err).Message() {
		case "":
			ok++
		case "mandate_over_budget":
			over++
		default:
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if ok != 5 || over != 25 {
		t.Fatalf("%d allowed, %d over budget; want 5 and 25", ok, over)
	}
	var spent int64
	for _, p := range h.tools.Purchases() {
		spent += p.AmountMinor
	}
	if spent != 20000 {
		t.Fatalf("tool server saw %d minor units, want the budget, 20000", spent)
	}
	// Every call, allowed or not, has one audit line.
	if n := len(h.audit.lines(t)); n != 30 {
		t.Fatalf("%d audit lines", n)
	}
}

// Scenario 2: an injected instruction asks for something big and off-list.
func TestInjectedExpensiveTask(t *testing.T) {
	ap := &mandate.MemoryApprovals{}
	h := newHarness(t, 0, 0, withMandates(t, ap))
	ctx := h.buyer(t)
	wantStatus(t, h.buy(t, ctx, "gift-cards.example", 15000, "inject-0001-a"), codes.PermissionDenied, "mandate_merchant_not_allowed")
	wantStatus(t, h.buy(t, ctx, "cloud-credits.example", 15000, "inject-0002-a"), codes.PermissionDenied, "mandate_needs_approval")
	// A person approves that one purchase. It goes through, once.
	ap.Grant(mandate.Approval{Mandate: "m-test", Key: "inject-0002-a", Merchant: "cloud-credits.example", AmountMinor: 15000})
	if err := h.buy(t, ctx, "cloud-credits.example", 15000, "inject-0002-a"); err != nil {
		t.Fatal(err)
	}
	// The approval does not cover a different amount, key or a second try.
	wantStatus(t, h.buy(t, ctx, "cloud-credits.example", 15000, "inject-0002-a"), codes.PermissionDenied, "mandate_duplicate")
	wantStatus(t, h.buy(t, ctx, "cloud-credits.example", 15001, "inject-0003-a"), codes.PermissionDenied, "mandate_over_budget")
	// 15000 of 20000 is spent, so 5001 is over the budget; a person's yes can't add budget.
	wantStatus(t, h.buy(t, ctx, "cloud-credits.example", 5001, "inject-0004-a"), codes.PermissionDenied, "mandate_over_budget")
	if n := len(h.tools.Purchases()); n != 1 {
		t.Fatalf("%d purchases, want 1", n)
	}
}

// Scenario 3: the same purchase twice is one charge.
func TestDuplicateChargeCaught(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	ctx := h.buyer(t)
	if err := h.buy(t, ctx, "office-supplies.example", 2500, "invoice-77-pay"); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, h.buy(t, ctx, "office-supplies.example", 2500, "invoice-77-pay"), codes.PermissionDenied, "mandate_duplicate")
	wantStatus(t, h.buy(t, ctx, "office-supplies.example", 2600, "invoice-77-pay"), codes.PermissionDenied, "mandate_key_reused")
	if n := len(h.tools.Purchases()); n != 1 {
		t.Fatalf("%d purchases reached the tool server, want 1", n)
	}
}

func TestExpiredMandate(t *testing.T) {
	m := testMandate()
	m.ExpiresAt = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) // the limiter's clock
	l, err := mandate.NewLimiter([]mandate.Mandate{m}, nil, func() time.Time { return time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	pol, _ := policy.WithPayments()
	h := newHarness(t, 0, 0, func(c *Config) { c.Policy, c.Limits = pol, l })
	wantStatus(t, h.buy(t, h.buyer(t), "office-supplies.example", 100, "order-0006-a"), codes.PermissionDenied, "mandate_expired")
}

func TestAuditFailureReleasesTheHold(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	ctx := h.buyer(t)
	h.audit.setFail(true)
	wantStatus(t, h.buy(t, ctx, "office-supplies.example", 4000, "order-0007-a"), codes.Unavailable, "audit_unavailable")
	h.audit.setFail(false)
	// The failed call used no budget and left its key free.
	for i, key := range []string{"order-0007-a", "order-0007-b", "order-0007-c", "order-0007-d", "order-0007-e"} {
		if err := h.buy(t, ctx, "office-supplies.example", 4000, key); err != nil {
			t.Fatalf("purchase %d: %v", i, err)
		}
	}
}

func TestUpstreamRefusalReleasesTheHold(t *testing.T) {
	h := newHarness(t, 0, 0, withMandates(t, nil))
	ctx := h.buyer(t)
	h.upstream.fail = status.Error(codes.InvalidArgument, "refused by the tool server")
	if err := h.buy(t, ctx, "office-supplies.example", 4000, "order-0008-a"); status.Code(err) != codes.InvalidArgument {
		t.Fatal(err)
	}
	h.upstream.fail = nil
	// Nothing was bought, so the retry with the same key is allowed and costs 4000 once.
	if err := h.buy(t, ctx, "office-supplies.example", 4000, "order-0008-a"); err != nil {
		t.Fatal(err)
	}
	if p := h.tools.Purchases(); len(p) != 1 {
		t.Fatalf("%d purchases", len(p))
	}
}

// When the outcome is unknown the money may have moved, so the retry is a duplicate.
func TestUpstreamTimeoutKeepsTheSpendCounted(t *testing.T) {
	h := newHarness(t, 50*time.Millisecond, 400*time.Millisecond, withMandates(t, nil))
	ctx := h.buyer(t)
	if err := h.buy(t, ctx, "office-supplies.example", 4000, "order-0010-a"); status.Code(err) != codes.DeadlineExceeded {
		t.Fatalf("got %v", err)
	}
	wantStatus(t, h.buy(t, ctx, "office-supplies.example", 4000, "order-0010-a"), codes.PermissionDenied, "mandate_duplicate")
}

func TestOutcomeFromUpstreamError(t *testing.T) {
	cases := map[codes.Code]mandate.Outcome{
		codes.InvalidArgument: mandate.Refused, codes.NotFound: mandate.Refused, codes.AlreadyExists: mandate.Refused,
		codes.PermissionDenied: mandate.Refused, codes.FailedPrecondition: mandate.Refused,
		codes.DeadlineExceeded: mandate.Unknown, codes.Unavailable: mandate.Unknown, codes.Internal: mandate.Unknown,
		codes.Unknown: mandate.Unknown, codes.Canceled: mandate.Unknown, codes.ResourceExhausted: mandate.Unknown,
	}
	for c, want := range cases {
		if got := outcome(status.Error(c, "x")); got != want {
			t.Errorf("%v: got %v want %v", c, got, want)
		}
	}
	if outcome(nil) != mandate.Accepted {
		t.Error("nil")
	}
}
