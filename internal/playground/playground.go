// Package playground runs the mandate limiter over a list of steps, for the
// browser playground (DECISIONS.md D22). It is the same code the proxy uses:
// mandate.Limiter and Hold.Settle. Only the tool server is faked, by a
// per-step "upstream" outcome, and the person who approves is a flag on the
// step. Nothing here touches the network or the disk.
package playground

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/mandate"
)

// Limits on what a page may ask for.
const (
	MaxInputBytes = 64 * 1024
	MaxSteps      = 200
)

// ActionCostMicroUSD is the made-up cost of one agent action, in millionths
// of a dollar. It is a constant for the page, not a measurement.
const ActionCostMicroUSD = 4200

// Step is one purchase attempt.
type Step struct {
	Label    string         `json:"label"`
	Agent    string         `json:"agent"` // default: the first mandate's agent
	Merchant string         `json:"merchant"`
	Currency string         `json:"currency"`     // default: the mandate's currency
	Amount   any            `json:"amount_minor"` // passed on as sent: a string or fraction is the limiter's to refuse
	Key      string         `json:"idempotency_key"`
	Approve  bool           `json:"approve"`  // a person approves this exact purchase first
	Upstream string         `json:"upstream"` // "ok" (default), "refused" or "timeout"
	Extra    map[string]any `json:"extra"`    // extra arguments an injected agent might add
}

// Row is the result of one step.
type Row struct {
	Label       string `json:"label"`
	Merchant    string `json:"merchant"`
	AmountMinor string `json:"amount_minor"`
	Outcome     string `json:"outcome"` // paid, denied, not_charged or counted
	Reason      string `json:"reason,omitempty"`
	Spent       int64  `json:"spent"`
	Held        int64  `json:"held"`
}

// Result is what the page shows.
type Result struct {
	Error              string `json:"error,omitempty"`
	Currency           string `json:"currency,omitempty"`
	Budget             int64  `json:"budget_minor,omitempty"`
	Spent              int64  `json:"spent_minor"`
	Paid               int    `json:"paid"`
	Denied             int    `json:"denied"`
	Rows               []Row  `json:"rows"`
	ActionCostMicroUSD int64  `json:"action_cost_micro_usd"`
}

// Run parses the mandates file and the steps and plays the steps in order.
// A problem with the input comes back in Result.Error, never as a panic.
func Run(mandatesJSON, stepsJSON, now string) Result {
	res, err := run(mandatesJSON, stepsJSON, now)
	if err != nil {
		res.Error = err.Error()
	}
	return res
}

func run(mandatesJSON, stepsJSON, now string) (Result, error) {
	res := Result{Rows: []Row{}}
	if len(mandatesJSON) > MaxInputBytes || len(stepsJSON) > MaxInputBytes {
		return res, errors.New("input is too large")
	}
	t, err := time.Parse(time.RFC3339, now)
	if err != nil {
		return res, fmt.Errorf("now must be an RFC 3339 time such as 2026-12-29T12:00:00Z")
	}
	ms, err := mandate.Parse([]byte(mandatesJSON))
	if err != nil {
		return res, err
	}
	approvals := &mandate.MemoryApprovals{}
	lim, err := mandate.NewLimiter(ms, approvals, func() time.Time { return t })
	if err != nil {
		return res, err
	}
	var steps []Step
	if err := decodeSteps(stepsJSON, &steps); err != nil {
		return res, fmt.Errorf("steps: %w", err)
	}
	if len(steps) == 0 || len(steps) > MaxSteps {
		return res, fmt.Errorf("steps: give 1 to %d steps", MaxSteps)
	}
	first := ms[0]
	res.Currency, res.Budget = first.Currency, first.BudgetMinor
	byAgent := map[string]mandate.Mandate{}
	for _, m := range ms {
		byAgent[m.Agent] = m
	}

	for i, s := range steps {
		agent := s.Agent
		if agent == "" {
			agent = first.Agent
		}
		m, known := byAgent[agent]
		cur := s.Currency
		if cur == "" {
			cur = m.Currency
		}
		fields := map[string]any{"merchant": s.Merchant, "currency": cur, "amount_minor": s.Amount, "idempotency_key": s.Key}
		for k, v := range s.Extra {
			fields[k] = v
		}
		if f, isNum := s.Amount.(float64); s.Approve && known && isNum {
			approvals.Grant(mandate.Approval{Mandate: m.ID, Key: s.Key, Merchant: s.Merchant, AmountMinor: int64(f)})
		}

		row := Row{Label: s.Label, Merchant: s.Merchant, AmountMinor: fmt.Sprint(s.Amount)}
		hold, why := lim.Reserve(agent, fields)
		switch {
		case why != "":
			row.Outcome, row.Reason = "denied", why
			res.Denied++
		default:
			switch s.Upstream {
			case "", "ok":
				hold.Settle(mandate.Accepted)
				row.Outcome = "paid"
				res.Paid++
			case "refused":
				hold.Settle(mandate.Refused)
				row.Outcome = "not_charged"
				res.Denied++
			case "timeout":
				hold.Settle(mandate.Unknown)
				row.Outcome = "counted"
				res.Denied++
			default:
				hold.Release()
				return res, fmt.Errorf("step %d: upstream must be ok, refused or timeout", i+1)
			}
		}
		if sp, ok := lim.SpendFor(first.Agent); ok {
			row.Spent, row.Held = sp.Spent, sp.Held
			res.Spent = sp.Spent
		}
		res.Rows = append(res.Rows, row)
	}
	res.ActionCostMicroUSD = int64(len(steps)) * ActionCostMicroUSD
	return res, nil
}

// decodeSteps refuses unknown fields, so a misspelled "approve" can't pass quietly.
func decodeSteps(data string, out *[]Step) error {
	dec := json.NewDecoder(strings.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}
