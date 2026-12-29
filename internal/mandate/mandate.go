// Package mandate limits what a purchase call may say, after the Cedar check
// has said who may make it (DECISIONS.md D21).
//
// A mandate belongs to one agent and holds a budget, a merchant list, an
// amount above which a person must approve, and an expiry. The proxy asks
// Reserve before it forwards a purchase; the reserve either returns a hold on
// the budget or a deny reason. The hold is committed when the tool server
// answers and released when it does not, so a failed call doesn't use budget.
//
// Money is whole minor units (cents) in one currency per mandate. Nothing
// here uses floating point except reading the JSON number the agent sent,
// which must be a whole number inside a fixed range.
package mandate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sync"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
)

// Tool is the one tool these limits guard.
const Tool = "purchase"

// Guarded reports whether a tool needs the mandate check. The proxy denies a
// guarded tool when no limiter is configured.
func Guarded(tool string) bool { return tool == Tool }

// Deny reasons. They go in the audit line as they are.
const (
	ReasonUnavailable      = "mandate_unavailable"    // guarded tool, no limiter configured
	ReasonNone             = "mandate_none"           // the agent has no mandate
	ReasonInvalidArgs      = "mandate_invalid_args"   // missing, mistyped or extra argument
	ReasonExpired          = "mandate_expired"        // mandate's expiry has passed
	ReasonWrongCurrency    = "mandate_wrong_currency" // currency differs from the mandate's
	ReasonMerchantNotAllow = "mandate_merchant_not_allowed"
	ReasonDuplicate        = "mandate_duplicate"      // idempotency key already used with the same purchase
	ReasonKeyReused        = "mandate_key_reused"     // idempotency key already used for a different purchase
	ReasonOverBudget       = "mandate_over_budget"    // would take total spend past the budget
	ReasonNeedsApproval    = "mandate_needs_approval" // above the approval line, no person has approved
)

// Bounds on what an agent may send.
const (
	// MaxAmountMinor is the largest single amount accepted at all, whatever
	// the mandate says: 1,000,000.00 in a two-decimal currency. It keeps the
	// float64 the JSON number arrives as exact.
	MaxAmountMinor = 100_000_000
	// MaxKeys caps remembered idempotency keys per mandate, so a loop that
	// makes a new key every time can't grow memory without end. When full,
	// new purchases are denied as over budget.
	MaxKeys = 4096
)

var (
	merchantPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}[a-z0-9]$`)
	keyPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	currencyPattern = regexp.MustCompile(`^[A-Z]{3}$`)
	idPattern       = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	agentPattern    = regexp.MustCompile(`^\w{1,64}$`)
)

// Mandate is one agent's limits, as read from the config file.
type Mandate struct {
	ID                 string    `json:"id"`
	Agent              string    `json:"agent"`
	Currency           string    `json:"currency"`
	BudgetMinor        int64     `json:"budget_minor"`
	Merchants          []string  `json:"merchants"`
	ApprovalAboveMinor int64     `json:"approval_above_minor"`
	ExpiresAt          time.Time `json:"expires_at"`
}

// Approvals says whether a person has approved one specific purchase.
// Anything the agent sends is never an approval.
type Approvals interface {
	Approved(mandateID, key, merchant string, amountMinor int64) bool
}

// Limiter holds every mandate and the running spend against each.
type Limiter struct {
	mu        sync.Mutex
	now       func() time.Time
	approvals Approvals
	byAgent   map[string]*state
}

type state struct {
	m     Mandate
	spent int64            // committed spend
	held  int64            // reserved, call in flight
	keys  map[string]entry // idempotency key -> what it was used for
}

type entry struct {
	merchant string
	amount   int64
	done     bool // false while the call is in flight
}

// NewLimiter returns a Limiter over mandates. now may be nil for the wall
// clock. approvals may be nil, which means nobody can approve anything.
func NewLimiter(mandates []Mandate, approvals Approvals, now func() time.Time) (*Limiter, error) {
	if len(mandates) == 0 {
		return nil, errors.New("mandate: no mandates")
	}
	if now == nil {
		now = time.Now
	}
	l := &Limiter{now: now, approvals: approvals, byAgent: map[string]*state{}}
	ids := map[string]bool{}
	for _, m := range mandates {
		if err := m.validate(); err != nil {
			return nil, fmt.Errorf("mandate %q: %w", m.ID, err)
		}
		if ids[m.ID] {
			return nil, fmt.Errorf("mandate id %q used twice", m.ID)
		}
		if _, dup := l.byAgent[m.Agent]; dup {
			return nil, fmt.Errorf("agent %q has two mandates", m.Agent)
		}
		ids[m.ID] = true
		l.byAgent[m.Agent] = &state{m: m, keys: map[string]entry{}}
	}
	return l, nil
}

func (m Mandate) validate() error {
	switch {
	case !idPattern.MatchString(m.ID):
		return errors.New("id must match [a-z0-9][a-z0-9_-]{0,63}")
	case !agentPattern.MatchString(m.Agent):
		return errors.New("agent must be 1 to 64 word characters")
	case !currencyPattern.MatchString(m.Currency):
		return errors.New("currency must be three capital letters")
	case m.BudgetMinor < 1 || m.BudgetMinor > MaxAmountMinor*100:
		return errors.New("budget_minor out of range")
	case m.ApprovalAboveMinor < 1 || m.ApprovalAboveMinor > m.BudgetMinor:
		return errors.New("approval_above_minor must be between 1 and the budget")
	case len(m.Merchants) == 0 || len(m.Merchants) > 256:
		return errors.New("merchants must list 1 to 256 names")
	case m.ExpiresAt.IsZero():
		return errors.New("expires_at is required")
	}
	seen := map[string]bool{}
	for _, name := range m.Merchants {
		if !merchantPattern.MatchString(name) {
			return fmt.Errorf("merchant %q must be lowercase letters, digits, dots and hyphens", name)
		}
		if seen[name] {
			return fmt.Errorf("merchant %q listed twice", name)
		}
		seen[name] = true
	}
	return nil
}

// Parse reads a mandates file. Unknown fields, trailing text and bad values
// are errors, so a typo in a limit can't quietly mean "no limit".
func Parse(data []byte) ([]Mandate, error) {
	var doc struct {
		Mandates []Mandate `json:"mandates"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("mandate file: %w", err)
	}
	if dec.More() {
		return nil, errors.New("mandate file: trailing data")
	}
	if len(doc.Mandates) == 0 {
		return nil, errors.New("mandate file: no mandates")
	}
	return doc.Mandates, nil
}

// request is a purchase after its arguments have been checked.
type request struct {
	merchant string
	currency string
	amount   int64
	key      string
}

var purchaseArgs = map[string]bool{"merchant": true, "currency": true, "amount_minor": true, "idempotency_key": true}

func parseArgs(args *structpb.Struct) (request, bool) {
	f := args.GetFields()
	if len(f) != len(purchaseArgs) {
		return request{}, false // missing or extra
	}
	for name := range f {
		if !purchaseArgs[name] {
			return request{}, false
		}
	}
	str := func(name string) (string, bool) {
		s, ok := f[name].GetKind().(*structpb.Value_StringValue)
		if !ok {
			return "", false
		}
		return s.StringValue, true
	}
	var r request
	var ok bool
	if r.merchant, ok = str("merchant"); !ok || !merchantPattern.MatchString(r.merchant) {
		return request{}, false
	}
	if r.currency, ok = str("currency"); !ok || !currencyPattern.MatchString(r.currency) {
		return request{}, false
	}
	if r.key, ok = str("idempotency_key"); !ok || !keyPattern.MatchString(r.key) {
		return request{}, false
	}
	n, isNum := f["amount_minor"].GetKind().(*structpb.Value_NumberValue)
	if !isNum || n.NumberValue != math.Trunc(n.NumberValue) || n.NumberValue < 1 || n.NumberValue > MaxAmountMinor {
		return request{}, false
	}
	r.amount = int64(n.NumberValue)
	return r, true
}

// Hold is a reservation against a budget. Exactly one of Commit and Release
// must be called. Both are safe to call more than once.
type Hold struct {
	l    *Limiter
	st   *state
	req  request
	done bool
}

// Reserve checks a purchase against the agent's mandate. It returns a Hold
// and "" if the purchase fits, or a nil Hold and the deny reason.
func (l *Limiter) Reserve(agent string, args *structpb.Struct) (*Hold, string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	st, ok := l.byAgent[agent]
	if !ok {
		return nil, ReasonNone
	}
	req, ok := parseArgs(args)
	if !ok {
		return nil, ReasonInvalidArgs
	}
	m := st.m
	// Expiry first: after it, nothing about the request matters.
	if !l.now().Before(m.ExpiresAt) {
		return nil, ReasonExpired
	}
	if req.currency != m.Currency {
		return nil, ReasonWrongCurrency
	}
	if !contains(m.Merchants, req.merchant) {
		return nil, ReasonMerchantNotAllow
	}
	if prev, used := st.keys[req.key]; used {
		if prev.merchant == req.merchant && prev.amount == req.amount {
			return nil, ReasonDuplicate
		}
		return nil, ReasonKeyReused
	}
	if len(st.keys) >= MaxKeys {
		return nil, ReasonOverBudget
	}
	// Over budget before approval: a person's yes can't add budget.
	if req.amount > m.BudgetMinor-st.spent-st.held {
		return nil, ReasonOverBudget
	}
	if req.amount > m.ApprovalAboveMinor &&
		(l.approvals == nil || !l.approvals.Approved(m.ID, req.key, req.merchant, req.amount)) {
		return nil, ReasonNeedsApproval
	}
	st.held += req.amount
	st.keys[req.key] = entry{merchant: req.merchant, amount: req.amount}
	return &Hold{l: l, st: st, req: req}, ""
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s { // exact: no case folding or trimming
			return true
		}
	}
	return false
}

// Commit turns the hold into spend. The idempotency key stays used.
func (h *Hold) Commit() {
	h.l.mu.Lock()
	defer h.l.mu.Unlock()
	if h.done {
		return
	}
	h.done = true
	h.st.held -= h.req.amount
	h.st.spent += h.req.amount
	e := h.st.keys[h.req.key]
	e.done = true
	h.st.keys[h.req.key] = e
}

// Release gives the budget back and frees the key, so a retry after a failed
// call can go through. Use it only when the tool server did not take the
// purchase.
func (h *Hold) Release() {
	h.l.mu.Lock()
	defer h.l.mu.Unlock()
	if h.done {
		return
	}
	h.done = true
	h.st.held -= h.req.amount
	delete(h.st.keys, h.req.key)
}

// Spend is a snapshot of one agent's budget, for tests and the demo.
type Spend struct {
	Budget, Spent, Held int64
}

// SpendFor returns the budget and spend for agent, and false if it has no mandate.
func (l *Limiter) SpendFor(agent string) (Spend, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st, ok := l.byAgent[agent]
	if !ok {
		return Spend{}, false
	}
	return Spend{Budget: st.m.BudgetMinor, Spent: st.spent, Held: st.held}, true
}
