// Package proxy is the policy proxy: it serves ToolService to agents and
// forwards each allowed call to an upstream ToolService.
//
// Every CallTool passes one gate, in this order: token, request shape, Cedar
// policy, scope, threat warning (D24), mandate limits (purchases only), audit line. Each outcome writes exactly one audit line, and
// a call whose line can't be written is denied (DECISIONS.md D14).
package proxy

import (
	"context"
	"errors"
	"log"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/audit"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/mandate"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/policy"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/warning"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// DefaultUpstreamTimeout bounds each forwarded call.
const DefaultUpstreamTimeout = 5 * time.Second

// MaxMsgBytes caps request and response size on both sides of the proxy.
const MaxMsgBytes = 16 * 1024

// Reasons the proxy adds to the auth and policy ones. They match the lab's.
const (
	ReasonInvalidRequest   = "invalid_request"
	ReasonAuditUnavailable = "audit_unavailable"
	ReasonInternalError    = "internal_error"
)

// Authenticator turns a bearer token into an identity or an *auth.Error.
type Authenticator interface {
	Verify(token string) (auth.Identity, error)
}

// Policy decides calls and lists an agent's tools.
type Policy interface {
	Check(agent, tool string, scopes []string) policy.Decision
	AllowedTools(agent string) []string
}

// Auditor writes one audit line; an error means the call must be denied.
type Auditor interface {
	Record(agent *string, tool, decision, reason string) error
}

// Limiter checks what a purchase says against the agent's mandate. It returns
// a hold on the budget, or a deny reason.
type Limiter interface {
	Reserve(agent string, args map[string]any) (*mandate.Hold, string)
}

// Warnings is the threat-warning feed (D24). Refresh reads anything new;
// Active says whether a signed, unexpired warning covers this agent or tool.
type Warnings interface {
	Refresh()
	Active(agent, tool string) (id string, ok bool)
}

// Config is what a Proxy needs. Every field but Timeout and Limits is required.
type Config struct {
	Upstream toolcallv1.ToolServiceClient
	Authn    Authenticator
	Policy   Policy
	Audit    Auditor
	// Limits checks purchases against mandates (D21). Nil means the mandate
	// tools are refused, not unchecked.
	Limits Limiter
	// Warnings, if set, blocks calls a signed warning covers (D24). With
	// WarningsAlertOnly the call goes through and its audit line says so.
	Warnings          Warnings
	WarningsAlertOnly bool
	// Timeout bounds each upstream call; <= 0 means DefaultUpstreamTimeout.
	Timeout time.Duration
}

// Proxy implements toolcallv1.ToolServiceServer.
type Proxy struct {
	toolcallv1.UnimplementedToolServiceServer
	cfg Config
}

// New returns a Proxy. A missing part is an error, so the proxy can't be
// started without token checks, policy or audit by mistake.
func New(cfg Config) (*Proxy, error) {
	if cfg.Upstream == nil || cfg.Authn == nil || cfg.Policy == nil || cfg.Audit == nil {
		return nil, errors.New("proxy needs an upstream, an authenticator, a policy and an audit log")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultUpstreamTimeout
	}
	return &Proxy{cfg: cfg}, nil
}

// authenticate checks the caller's token and returns the identity, or the
// deny reason.
func (p *Proxy) authenticate(ctx context.Context) (auth.Identity, string) {
	md, _ := metadata.FromIncomingContext(ctx)
	token, err := auth.TokenFromHeader(md.Get("authorization"))
	if err == nil {
		var id auth.Identity
		if id, err = p.cfg.Authn.Verify(token); err == nil {
			return id, ""
		}
	}
	var ae *auth.Error
	if errors.As(err, &ae) {
		return auth.Identity{}, ae.Reason
	}
	return auth.Identity{}, auth.ReasonInvalidToken // unexpected: still a deny
}

// deny writes the deny line and returns the status for the agent. If the
// line can't be written the agent gets audit_unavailable instead.
func (p *Proxy) deny(agent *string, tool, reason string, code codes.Code) error {
	if err := p.cfg.Audit.Record(agent, tool, audit.Deny, reason); err != nil {
		log.Printf("audit write failed: %v", err)
		return status.Error(codes.Unavailable, ReasonAuditUnavailable)
	}
	return status.Error(code, reason)
}

// upstreamContext starts a fresh outgoing context for the upstream call. It
// keeps the agent's deadline and cancellation but none of its metadata, so the
// agent's token never reaches the tool server (DECISIONS.md D5).
func (p *Proxy) upstreamContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), p.remaining(ctx))
}

func (p *Proxy) remaining(ctx context.Context) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < p.cfg.Timeout {
			return left
		}
	}
	return p.cfg.Timeout
}

// ListTools needs a valid token and shows only the tools the caller may
// call, as the lab's tools/list does. It writes no audit line (lab D18).
func (p *Proxy) ListTools(ctx context.Context, req *toolcallv1.ListToolsRequest) (*toolcallv1.ListToolsResponse, error) {
	id, reason := p.authenticate(ctx)
	if reason != "" {
		return nil, status.Error(codes.Unauthenticated, reason)
	}
	allowed := map[string]bool{}
	for _, t := range p.cfg.Policy.AllowedTools(id.Agent) {
		allowed[t] = true
	}
	if p.cfg.Warnings != nil && !p.cfg.WarningsAlertOnly {
		p.cfg.Warnings.Refresh()
	}
	uctx, cancel := p.forward(ctx)
	defer cancel()
	resp, err := p.cfg.Upstream.ListTools(uctx, req)
	if err != nil {
		return nil, upstreamError(err)
	}
	out := &toolcallv1.ListToolsResponse{}
	for _, t := range resp.GetTools() {
		if !allowed[t.GetName()] {
			continue
		}
		if _, hit := p.warned(id.Agent, t.GetName()); hit && !p.cfg.WarningsAlertOnly {
			continue
		}
		out.Tools = append(out.Tools, t)
	}
	return out, nil
}

// CallTool runs the gate and forwards only an allowed, logged call.
func (p *Proxy) CallTool(ctx context.Context, req *toolcallv1.CallToolRequest) (resp *toolcallv1.CallToolResponse, err error) {
	tool := req.GetName()
	defer func() {
		// Anything unexpected is a logged deny, never a crash or a pass.
		if r := recover(); r != nil {
			log.Printf("internal error: %v", r)
			resp, err = nil, p.deny(nil, tool, ReasonInternalError, codes.Internal)
		}
	}()

	id, reason := p.authenticate(ctx)
	if reason != "" {
		// No verified identity, so the agent is logged as null (lab D8).
		return nil, p.deny(nil, tool, reason, codes.Unauthenticated)
	}
	agent := &id.Agent
	if tool == "" {
		return nil, p.deny(agent, tool, ReasonInvalidRequest, codes.InvalidArgument)
	}
	d := p.cfg.Policy.Check(id.Agent, tool, id.Scopes)
	if !d.Allowed {
		return nil, p.deny(agent, tool, d.Reason, codes.PermissionDenied)
	}
	// Second check, outside Cedar (lab D19): the token holds the tool's scope.
	if needed, ok := policy.Tools[tool]; !ok || !id.HasScope(needed) {
		return nil, p.deny(agent, tool, policy.ReasonInsufficientScope, codes.PermissionDenied)
	}
	// Threat warning (D24): a signed, short-lived warning can only add a
	// block. Alert-only mode lets the call through and says so in the line.
	allowReason := d.Reason
	if p.cfg.Warnings != nil {
		p.cfg.Warnings.Refresh()
		if _, hit := p.warned(id.Agent, tool); hit {
			if !p.cfg.WarningsAlertOnly {
				return nil, p.deny(agent, tool, warning.ReasonBlocked, codes.PermissionDenied)
			}
			allowReason = warning.ReasonAllowedWarned
		}
	}
	// Mandate limits (D21): what the call says, after who may make it. A
	// guarded tool with no limiter is refused. The hold keeps the budget for
	// this call until the tool server has answered.
	var hold *mandate.Hold
	if mandate.Guarded(tool) {
		if p.cfg.Limits == nil {
			return nil, p.deny(agent, tool, mandate.ReasonUnavailable, codes.PermissionDenied)
		}
		var why string
		if hold, why = p.cfg.Limits.Reserve(id.Agent, req.GetArguments().AsMap()); why != "" {
			return nil, p.deny(agent, tool, why, codes.PermissionDenied)
		}
	}
	if err := p.cfg.Audit.Record(agent, tool, audit.Allow, allowReason); err != nil {
		log.Printf("audit write failed: %v", err)
		if hold != nil {
			hold.Release() // never forwarded
		}
		return nil, status.Error(codes.Unavailable, ReasonAuditUnavailable)
	}

	uctx, cancel := p.forward(ctx)
	defer cancel()
	resp, err = p.cfg.Upstream.CallTool(uctx, req)
	hold.Settle(outcome(err))
	if err != nil {
		return nil, upstreamError(err)
	}
	return resp, nil
}

func (p *Proxy) warned(agent, tool string) (string, bool) {
	if p.cfg.Warnings == nil {
		return "", false
	}
	return p.cfg.Warnings.Active(agent, tool)
}

// outcome sorts an upstream error into what it means for a held budget. Only
// codes where the tool server clearly refused the purchase give the budget
// back; a timeout or a dropped connection leaves it counted (D21).
func outcome(err error) mandate.Outcome {
	if err == nil {
		return mandate.Accepted
	}
	switch status.Code(err) {
	case codes.InvalidArgument, codes.NotFound, codes.PermissionDenied,
		codes.FailedPrecondition, codes.OutOfRange, codes.AlreadyExists, codes.Unauthenticated:
		return mandate.Refused
	}
	return mandate.Unknown
}

// forward derives the upstream context and also stops the upstream call if the
// agent goes away.
func (p *Proxy) forward(ctx context.Context) (context.Context, context.CancelFunc) {
	uctx, cancel := p.upstreamContext(ctx)
	stop := context.AfterFunc(ctx, cancel)
	return uctx, func() { stop(); cancel() }
}

// upstreamError passes on the tool server's own status codes (it is trusted
// in this design) and turns transport failures into one generic error.
func upstreamError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return status.Error(codes.DeadlineExceeded, "upstream_timeout")
	}
	st, ok := status.FromError(err)
	if !ok {
		return status.Error(codes.Unavailable, "upstream_unavailable")
	}
	switch st.Code() {
	case codes.Unavailable, codes.Unknown, codes.Internal:
		return status.Error(codes.Unavailable, "upstream_unavailable")
	case codes.DeadlineExceeded:
		return status.Error(codes.DeadlineExceeded, "upstream_timeout")
	}
	return status.Error(st.Code(), st.Message())
}

// NewGRPCServer returns a gRPC server with p registered and the size limit set.
func NewGRPCServer(p *Proxy, opts ...grpc.ServerOption) *grpc.Server {
	opts = append([]grpc.ServerOption{grpc.MaxRecvMsgSize(MaxMsgBytes), grpc.MaxSendMsgSize(MaxMsgBytes)}, opts...)
	g := grpc.NewServer(opts...)
	toolcallv1.RegisterToolServiceServer(g, p)
	return g
}
