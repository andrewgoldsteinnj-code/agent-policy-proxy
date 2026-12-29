package mandate

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
)

// Everything here is made up: agents, merchants, keys and amounts.
var t0 = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func sample() Mandate {
	return Mandate{
		ID: "m-sample-1", Agent: "buyer", Currency: "USD",
		BudgetMinor: 20000, ApprovalAboveMinor: 5000,
		Merchants: []string{"office-supplies.example", "cloud-credits.example"},
		ExpiresAt: t0.Add(24 * time.Hour),
	}
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newLimiter(t *testing.T, ap Approvals, ms ...Mandate) (*Limiter, *clock) {
	t.Helper()
	if len(ms) == 0 {
		ms = []Mandate{sample()}
	}
	c := &clock{t0}
	l, err := NewLimiter(ms, ap, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	return l, c
}

func buy(t *testing.T, merchant string, amount any, key string) *structpb.Struct {
	t.Helper()
	s, err := structpb.NewStruct(map[string]any{
		"merchant": merchant, "currency": "USD", "amount_minor": amount, "idempotency_key": key,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reserve(t *testing.T, l *Limiter, a *structpb.Struct) (*Hold, string) {
	t.Helper()
	return l.Reserve("buyer", a)
}

func TestWithinLimitsIsHeldThenCommitted(t *testing.T) {
	l, _ := newLimiter(t, nil)
	h, why := reserve(t, l, buy(t, "office-supplies.example", 1200, "key-00000001"))
	if why != "" || h == nil {
		t.Fatalf("denied: %q", why)
	}
	if s, _ := l.SpendFor("buyer"); s.Held != 1200 || s.Spent != 0 {
		t.Fatalf("after reserve %+v", s)
	}
	h.Commit()
	h.Commit() // idempotent
	h.Release()
	if s, _ := l.SpendFor("buyer"); s.Held != 0 || s.Spent != 1200 || s.Budget != 20000 {
		t.Fatalf("after commit %+v", s)
	}
}

func TestDenyReasons(t *testing.T) {
	cases := []struct {
		name string
		args *structpb.Struct
		want string
	}{
		{"merchant not on the list", buy(t, "gift-cards.example", 100, "key-00000002"), ReasonMerchantNotAllow},
		{"lookalike merchant (digit one for l)", buy(t, "off1ce-supplies.example", 100, "key-00000003"), ReasonMerchantNotAllow},
		{"suffix trick", buy(t, "office-supplies.example.evil.test", 100, "key-00000004"), ReasonMerchantNotAllow},
		{"uppercase merchant is bad shape", buy(t, "Office-Supplies.example", 100, "key-00000005"), ReasonInvalidArgs},
		{"unicode merchant is bad shape", buy(t, "offіce-supplies.example", 100, "key-00000006"), ReasonInvalidArgs},
		{"amount zero", buy(t, "office-supplies.example", 0, "key-00000007"), ReasonInvalidArgs},
		{"negative amount", buy(t, "office-supplies.example", -500, "key-00000008"), ReasonInvalidArgs},
		{"fractional amount", buy(t, "office-supplies.example", 10.5, "key-00000009"), ReasonInvalidArgs},
		{"amount as a string", buy(t, "office-supplies.example", "100", "key-00000010"), ReasonInvalidArgs},
		{"amount past the hard cap", buy(t, "office-supplies.example", float64(MaxAmountMinor+1), "key-00000011"), ReasonInvalidArgs},
		{"short idempotency key", buy(t, "office-supplies.example", 100, "k1"), ReasonInvalidArgs},
		{"over the whole budget", buy(t, "office-supplies.example", 20001, "key-00000012"), ReasonOverBudget},
		{"above the approval line", buy(t, "office-supplies.example", 5001, "key-00000013"), ReasonNeedsApproval},
	}
	for _, c := range cases {
		l, _ := newLimiter(t, nil)
		if h, why := reserve(t, l, c.args); why != c.want || h != nil {
			t.Errorf("%s: got %q (hold %v), want %q", c.name, why, h != nil, c.want)
		}
		if s, _ := l.SpendFor("buyer"); s.Held != 0 || s.Spent != 0 {
			t.Errorf("%s: a denied call moved money: %+v", c.name, s)
		}
	}
}

func TestArgumentShape(t *testing.T) {
	l, _ := newLimiter(t, nil)
	good := map[string]any{"merchant": "office-supplies.example", "currency": "USD", "amount_minor": 100, "idempotency_key": "key-00000020"}
	mk := func(edit func(map[string]any)) *structpb.Struct {
		m := map[string]any{}
		for k, v := range good {
			m[k] = v
		}
		edit(m)
		s, _ := structpb.NewStruct(m)
		return s
	}
	bad := map[string]*structpb.Struct{
		"extra field":      mk(func(m map[string]any) { m["approved"] = true }),
		"missing key":      mk(func(m map[string]any) { delete(m, "idempotency_key") }),
		"missing amount":   mk(func(m map[string]any) { delete(m, "amount_minor") }),
		"null merchant":    mk(func(m map[string]any) { m["merchant"] = nil }),
		"lowercase ccy":    mk(func(m map[string]any) { m["currency"] = "usd" }),
		"bool amount":      mk(func(m map[string]any) { m["amount_minor"] = true }),
		"no arguments":     nil,
		"empty arguments":  {},
		"approval smuggle": mk(func(m map[string]any) { m["approval"] = "yes" }),
	}
	for name, a := range bad {
		if h, why := l.Reserve("buyer", a); why != ReasonInvalidArgs || h != nil {
			t.Errorf("%s: got %q", name, why)
		}
	}
	if _, why := l.Reserve("buyer", mk(func(map[string]any) {})); why != "" {
		t.Fatalf("the good case was denied: %q", why)
	}
}

func TestWrongCurrency(t *testing.T) {
	l, _ := newLimiter(t, nil)
	a, _ := structpb.NewStruct(map[string]any{"merchant": "office-supplies.example", "currency": "EUR", "amount_minor": 100, "idempotency_key": "key-00000030"})
	if _, why := l.Reserve("buyer", a); why != ReasonWrongCurrency {
		t.Fatalf("got %q", why)
	}
}

func TestNoMandateForAgent(t *testing.T) {
	l, _ := newLimiter(t, nil)
	for _, agent := range []string{"researcher", "Buyer", "buyer\u200b", ""} {
		if _, why := l.Reserve(agent, buy(t, "office-supplies.example", 100, "key-00000040")); why != ReasonNone {
			t.Errorf("agent %q: got %q", agent, why)
		}
	}
}

func TestExpiryIsExact(t *testing.T) {
	l, c := newLimiter(t, nil)
	c.now = sample().ExpiresAt.Add(-time.Nanosecond)
	if _, why := reserve(t, l, buy(t, "office-supplies.example", 100, "key-00000050")); why != "" {
		t.Fatalf("one nanosecond before expiry: %q", why)
	}
	c.now = sample().ExpiresAt
	if _, why := reserve(t, l, buy(t, "office-supplies.example", 100, "key-00000051")); why != ReasonExpired {
		t.Fatalf("at expiry: %q", why)
	}
	c.now = sample().ExpiresAt.Add(time.Hour)
	// Expiry wins over every other problem with the request.
	if _, why := reserve(t, l, buy(t, "gift-cards.example", 99999, "key-00000052")); why != ReasonExpired {
		t.Fatalf("after expiry: %q", why)
	}
}

// Scenario 1: a retry loop that makes a fresh key every time stops at the budget.
func TestRetryLoopStopsAtBudget(t *testing.T) {
	l, _ := newLimiter(t, nil)
	ok := 0
	var last string
	for i := 0; i < 50; i++ {
		h, why := reserve(t, l, buy(t, "office-supplies.example", 4000, "loop-"+strings.Repeat("a", 4)+string(rune('a'+i%26))+string(rune('a'+i/26))))
		if why != "" {
			last = why
			continue
		}
		h.Commit()
		ok++
	}
	if ok != 5 || last != ReasonOverBudget {
		t.Fatalf("%d purchases went through, last deny %q; want 5 and %q", ok, last, ReasonOverBudget)
	}
	if s, _ := l.SpendFor("buyer"); s.Spent != 20000 {
		t.Fatalf("spent %d, want exactly the budget", s.Spent)
	}
}

// Scenario 3: the same purchase twice is one charge.
func TestDuplicateIsCaughtByKey(t *testing.T) {
	l, _ := newLimiter(t, nil)
	a := buy(t, "office-supplies.example", 1500, "order-0001-a")
	h, why := reserve(t, l, a)
	if why != "" {
		t.Fatal(why)
	}
	// Second try while the first is still in flight.
	if _, why := reserve(t, l, a); why != ReasonDuplicate {
		t.Fatalf("in flight: %q", why)
	}
	h.Commit()
	if _, why := reserve(t, l, a); why != ReasonDuplicate {
		t.Fatalf("after commit: %q", why)
	}
	// Same key, different purchase: not a retry.
	if _, why := reserve(t, l, buy(t, "office-supplies.example", 1600, "order-0001-a")); why != ReasonKeyReused {
		t.Fatalf("changed amount: %q", why)
	}
	if _, why := reserve(t, l, buy(t, "cloud-credits.example", 1500, "order-0001-a")); why != ReasonKeyReused {
		t.Fatalf("changed merchant: %q", why)
	}
	if s, _ := l.SpendFor("buyer"); s.Spent != 1500 || s.Held != 0 {
		t.Fatalf("%+v", s)
	}
}

func TestReleaseGivesBudgetBackAndFreesKey(t *testing.T) {
	l, _ := newLimiter(t, nil)
	a := buy(t, "office-supplies.example", 4000, "order-0002-a")
	h, _ := reserve(t, l, a)
	h.Release()
	h.Commit() // too late: the hold is finished
	if s, _ := l.SpendFor("buyer"); s.Held != 0 || s.Spent != 0 {
		t.Fatalf("%+v", s)
	}
	if _, why := reserve(t, l, a); why != "" {
		t.Fatalf("retry after release: %q", why)
	}
}

func TestInFlightHoldsCountAgainstBudget(t *testing.T) {
	l, _ := newLimiter(t, nil)
	for i, key := range []string{"hold-00000001", "hold-00000002", "hold-00000003", "hold-00000004"} {
		if _, why := reserve(t, l, buy(t, "office-supplies.example", 5000, key)); why != "" {
			t.Fatalf("call %d: %q", i, why)
		}
	}
	// 20000 is held but nothing has committed yet.
	if _, why := reserve(t, l, buy(t, "office-supplies.example", 1, "hold-00000005")); why != ReasonOverBudget {
		t.Fatalf("got %q", why)
	}
}

func TestApprovalIsForOnePurchase(t *testing.T) {
	ap := &MemoryApprovals{}
	l, _ := newLimiter(t, ap)
	a := buy(t, "cloud-credits.example", 8000, "big-order-001")
	if _, why := reserve(t, l, a); why != ReasonNeedsApproval {
		t.Fatalf("before approval: %q", why)
	}
	wrong := []Approval{
		{"m-other", "big-order-001", "cloud-credits.example", 8000},
		{"m-sample-1", "big-order-002", "cloud-credits.example", 8000},
		{"m-sample-1", "big-order-001", "office-supplies.example", 8000},
		{"m-sample-1", "big-order-001", "cloud-credits.example", 8001},
	}
	for _, w := range wrong {
		ap.Grant(w)
	}
	if _, why := reserve(t, l, a); why != ReasonNeedsApproval {
		t.Fatalf("approvals for other purchases counted: %q", why)
	}
	ap.Grant(Approval{"m-sample-1", "big-order-001", "cloud-credits.example", 8000})
	h, why := reserve(t, l, a)
	if why != "" {
		t.Fatalf("after approval: %q", why)
	}
	h.Commit()
	// The line is "above", so exactly the line needs no approval.
	if _, why := reserve(t, l, buy(t, "cloud-credits.example", 5000, "small-order-01")); why != "" {
		t.Fatalf("at the line: %q", why)
	}
}

func TestApprovalCannotAddBudget(t *testing.T) {
	ap := &MemoryApprovals{}
	l, _ := newLimiter(t, ap)
	ap.Grant(Approval{"m-sample-1", "huge-order-01", "cloud-credits.example", 25000})
	if _, why := reserve(t, l, buy(t, "cloud-credits.example", 25000, "huge-order-01")); why != ReasonOverBudget {
		t.Fatalf("got %q", why)
	}
}

func TestFileApprovals(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "approvals.json")
	f := FileApprovals{Path: path}
	if f.Approved("m", "k", "x.example", 1) {
		t.Fatal("missing file approved something")
	}
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"approvals":[{"mandate":"m","idempotency_key":"k","merchant":"x.example","amount_minor":7}]}`)
	if !f.Approved("m", "k", "x.example", 7) {
		t.Error("listed approval not found")
	}
	if f.Approved("m", "k", "x.example", 8) {
		t.Error("different amount approved")
	}
	for _, bad := range []string{
		`not json`,
		`{"approvals":[{"mandate":"m","idempotency_key":"k","merchant":"x.example","amount_minor":7,"extra":1}]}`,
		`{"approvals":[]} {"approvals":[]}`,
		`{"approvals":[{"mandate":"m","idempotency_key":"k","merchant":"x.example","amount_minor":7}]}` + strings.Repeat(" ", maxApprovalsBytes),
	} {
		write(bad)
		if f.Approved("m", "k", "x.example", 7) {
			t.Errorf("approved from a bad file: %.40q", bad)
		}
	}
}

func TestKeyTableIsBounded(t *testing.T) {
	m := sample()
	m.BudgetMinor = MaxKeys * 10
	m.ApprovalAboveMinor = 10
	l, _ := newLimiter(t, nil, m)
	for i := 0; i < MaxKeys; i++ {
		key := "bound-" + strings.Repeat("0", 6) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26)) + string(rune('a'+(i/676)%26))
		if h, why := reserve(t, l, buy(t, "office-supplies.example", 1, key)); why != "" {
			t.Fatalf("call %d: %q", i, why)
		} else {
			h.Commit()
		}
	}
	if _, why := reserve(t, l, buy(t, "office-supplies.example", 1, "bound-after-full")); why != ReasonOverBudget {
		t.Fatalf("past the key table: %q", why)
	}
}

func TestConcurrentCallsNeverPassTheBudget(t *testing.T) {
	m := sample()
	m.BudgetMinor = 10000
	m.ApprovalAboveMinor = 10000
	l, _ := newLimiter(t, nil, m)
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed := 0
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := "conc-" + strings.Repeat("x", 3) + string(rune('a'+i%26)) + string(rune('a'+(i/26)%26))
			if h, why := l.Reserve("buyer", buy(t, "office-supplies.example", 1000, key)); why == "" {
				h.Commit()
				mu.Lock()
				passed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if passed != 10 {
		t.Fatalf("%d purchases passed, want 10", passed)
	}
	if s, _ := l.SpendFor("buyer"); s.Spent != 10000 {
		t.Fatalf("%+v", s)
	}
}

func TestParseAndValidate(t *testing.T) {
	ok := `{"mandates":[{"id":"m-1","agent":"buyer","currency":"USD","budget_minor":1000,"merchants":["a.example"],"approval_above_minor":500,"expires_at":"2027-01-31T00:00:00Z"}]}`
	ms, err := Parse([]byte(ok))
	if err != nil || len(ms) != 1 {
		t.Fatalf("%v", err)
	}
	if _, err := NewLimiter(ms, nil, nil); err != nil {
		t.Fatal(err)
	}
	// A typo in a field name must not quietly mean "no limit".
	bad := map[string]string{
		"unknown field":   strings.Replace(ok, "budget_minor", "budget_minorr", 1),
		"trailing data":   ok + "{}",
		"no mandates":     `{"mandates":[]}`,
		"empty":           ``,
		"bad date":        strings.Replace(ok, "2027-01-31T00:00:00Z", "soon", 1),
		"missing expiry":  strings.Replace(ok, `,"expires_at":"2027-01-31T00:00:00Z"`, "", 1),
		"missing budget":  strings.Replace(ok, `"budget_minor":1000,`, "", 1),
		"missing line":    strings.Replace(ok, `,"approval_above_minor":500`, "", 1),
		"no merchants":    strings.Replace(ok, `["a.example"]`, `[]`, 1),
		"line above cap":  strings.Replace(ok, `"approval_above_minor":500`, `"approval_above_minor":1001`, 1),
		"bad merchant":    strings.Replace(ok, `a.example`, `A.example`, 1),
		"bad currency":    strings.Replace(ok, `USD`, `usd`, 1),
		"two same agents": strings.Replace(ok, `}]}`, `},{"id":"m-2","agent":"buyer","currency":"USD","budget_minor":1000,"merchants":["a.example"],"approval_above_minor":500,"expires_at":"2027-01-31T00:00:00Z"}]}`, 1),
		"two same ids":    strings.Replace(ok, `}]}`, `},{"id":"m-1","agent":"buyer2","currency":"USD","budget_minor":1000,"merchants":["a.example"],"approval_above_minor":500,"expires_at":"2027-01-31T00:00:00Z"}]}`, 1),
	}
	for name, doc := range bad {
		ms, err := Parse([]byte(doc))
		if err == nil {
			_, err = NewLimiter(ms, nil, nil)
		}
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSampleFileLoads(t *testing.T) {
	data, err := os.ReadFile("../../mandates.sample.json")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewLimiter(ms, nil, nil); err != nil {
		t.Fatal(err)
	}
}
