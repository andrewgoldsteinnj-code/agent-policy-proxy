// Package policy decides which agent may call which tool, with which scope.
//
// The rules are the Identity Lab's Cedar policy, copied unchanged into
// lab.cedar (DECISIONS.md D12). This package keeps the tool registry
// (tool -> scope) and asks cedar-go for each decision. It mirrors the lab's
// toolserver/policy.py, reasons included.
package policy

import (
	_ "embed"
	"fmt"
	"regexp"
	"sort"

	cedar "github.com/cedar-policy/cedar-go"
)

//go:embed lab.cedar
var labPolicy []byte

//go:embed payments.cedar
var paymentsPolicy []byte

// Deny and allow reasons, as in the lab.
const (
	ReasonAllowed           = "allowed"
	ReasonUnknownAgent      = "unknown_agent"
	ReasonUnknownTool       = "unknown_tool"
	ReasonInsufficientScope = "insufficient_scope"
	ReasonToolNotAllowed    = "tool_not_allowed"
)

// Tools maps every tool the proxy knows to the token scope it needs.
var Tools = map[string]string{
	"search_docs": "tools:read",
	"read_doc":    "tools:read",
	"publish":     "tools:publish",
	"purchase":    "payments:spend",
}

// Decision is the outcome for one call.
type Decision struct {
	Allowed bool
	Reason  string
}

// Policy holds a parsed policy set and the allowlist derived from it.
type Policy struct {
	set        *cedar.PolicySet
	agentTools map[string]map[string]bool
}

var resource = cedar.NewEntityUID("ToolServer", "lab")

var agentRef = regexp.MustCompile(`Agent::"(\w+)"`)

// Lab returns the embedded Identity Lab policy.
func Lab() (*Policy, error) { return Load("lab.cedar", labPolicy) }

// WithPayments returns the Identity Lab policy plus payments.cedar, which adds
// the sample "buyer" agent. lab.cedar is not edited (D12).
func WithPayments() (*Policy, error) {
	doc := append(append([]byte{}, labPolicy...), '\n')
	return Load("lab.cedar+payments.cedar", append(doc, paymentsPolicy...))
}

// Load parses a Cedar policy document. Agents are the ones the policy names;
// an agent with no allowed tool is left out, so it is an unknown agent.
func Load(name string, doc []byte) (*Policy, error) {
	set, err := cedar.NewPolicySetFromBytes(name, doc)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", name, err)
	}
	p := &Policy{set: set, agentTools: map[string]map[string]bool{}}
	for _, m := range agentRef.FindAllSubmatch(doc, -1) {
		agent := string(m[1])
		for tool, scope := range Tools {
			if p.cedarAllows(agent, tool, []string{scope}) {
				if p.agentTools[agent] == nil {
					p.agentTools[agent] = map[string]bool{}
				}
				p.agentTools[agent][tool] = true
			}
		}
	}
	if len(p.agentTools) == 0 {
		return nil, fmt.Errorf("policy %s: allows no agent any tool", name)
	}
	return p, nil
}

func (p *Policy) cedarAllows(agent, tool string, scopes []string) bool {
	vals := make([]cedar.Value, len(scopes))
	for i, s := range scopes {
		vals[i] = cedar.String(s)
	}
	decision, diag := cedar.Authorize(p.set, nil, cedar.Request{
		Principal: cedar.NewEntityUID("Agent", cedar.String(agent)),
		Action:    cedar.NewEntityUID("Action", cedar.String(tool)),
		Resource:  resource,
		Context:   cedar.NewRecord(cedar.RecordMap{"scopes": cedar.NewSet(vals...)}),
	})
	// Any evaluation error counts as a deny (fail closed).
	return decision == cedar.Allow && len(diag.Errors) == 0
}

// AllowedTools returns the tools agent may call, sorted. Unknown agents get none.
func (p *Policy) AllowedTools(agent string) []string {
	var out []string
	for t := range p.agentTools[agent] {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Check decides one call. Unknown agents and tools are denied before Cedar
// is asked, so attacker-chosen names never reach it (lab D19). Names are
// matched exactly: no case folding or trimming.
func (p *Policy) Check(agent, tool string, scopes []string) Decision {
	if _, ok := p.agentTools[agent]; !ok {
		return Decision{false, ReasonUnknownAgent}
	}
	needed, ok := Tools[tool]
	if !ok {
		return Decision{false, ReasonUnknownTool}
	}
	if p.cedarAllows(agent, tool, scopes) {
		return Decision{true, ReasonAllowed}
	}
	if p.cedarAllows(agent, tool, []string{needed}) {
		return Decision{false, ReasonInsufficientScope}
	}
	return Decision{false, ReasonToolNotAllowed}
}
