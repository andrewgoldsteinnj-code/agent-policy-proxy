// Package proxy is the policy proxy: it serves ToolService to agents and
// forwards each call to an upstream ToolService.
//
// Every call must carry a valid agent token (session 2). The Cedar policy and
// the audit log (session 3) plug in at the marked point in CallTool.
package proxy

import (
	"context"
	"errors"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// DefaultUpstreamTimeout bounds each forwarded call.
const DefaultUpstreamTimeout = 5 * time.Second

// MaxMsgBytes caps request and response size on both sides of the proxy.
const MaxMsgBytes = 16 * 1024

// Authenticator turns a bearer token into an identity or an *auth.Error.
type Authenticator interface {
	Verify(token string) (auth.Identity, error)
}

// Proxy implements toolcallv1.ToolServiceServer by forwarding upstream.
type Proxy struct {
	toolcallv1.UnimplementedToolServiceServer

	upstream toolcallv1.ToolServiceClient
	authn    Authenticator
	timeout  time.Duration
}

// New returns a proxy that checks tokens with authn and forwards to upstream.
// timeout <= 0 means DefaultUpstreamTimeout. A nil authn is refused, so the
// proxy can't be started without token checks by mistake.
func New(upstream toolcallv1.ToolServiceClient, authn Authenticator, timeout time.Duration) (*Proxy, error) {
	if upstream == nil || authn == nil {
		return nil, errors.New("proxy needs an upstream and an authenticator")
	}
	if timeout <= 0 {
		timeout = DefaultUpstreamTimeout
	}
	return &Proxy{upstream: upstream, authn: authn, timeout: timeout}, nil
}

// authenticate checks the caller's token. Every failure is Unauthenticated
// with the deny reason as its only message (DECISIONS.md D9).
func (p *Proxy) authenticate(ctx context.Context) (auth.Identity, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	token, err := auth.TokenFromHeader(md.Get("authorization"))
	if err == nil {
		var id auth.Identity
		if id, err = p.authn.Verify(token); err == nil {
			return id, nil
		}
	}
	var ae *auth.Error
	if errors.As(err, &ae) {
		return auth.Identity{}, status.Error(codes.Unauthenticated, ae.Reason)
	}
	// Anything unexpected is still a deny, never a pass.
	return auth.Identity{}, status.Error(codes.Unauthenticated, auth.ReasonInvalidToken)
}

// upstreamContext starts a fresh outgoing context for the upstream call. It
// keeps the agent's deadline and cancellation but none of its metadata, so the
// agent's token never reaches the tool server (DECISIONS.md D5).
func (p *Proxy) upstreamContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), p.remaining(ctx))
}

func (p *Proxy) remaining(ctx context.Context) time.Duration {
	if dl, ok := ctx.Deadline(); ok {
		if left := time.Until(dl); left < p.timeout {
			return left
		}
	}
	return p.timeout
}

func (p *Proxy) ListTools(ctx context.Context, req *toolcallv1.ListToolsRequest) (*toolcallv1.ListToolsResponse, error) {
	if _, err := p.authenticate(ctx); err != nil {
		return nil, err
	}
	uctx, cancel := p.forward(ctx)
	defer cancel()
	resp, err := p.upstream.ListTools(uctx, req)
	if err != nil {
		return nil, upstreamError(err)
	}
	return resp, nil
}

func (p *Proxy) CallTool(ctx context.Context, req *toolcallv1.CallToolRequest) (*toolcallv1.CallToolResponse, error) {
	if _, err := p.authenticate(ctx); err != nil {
		return nil, err
	}
	if req.GetName() == "" {
		return nil, status.Error(codes.InvalidArgument, "invalid_request")
	}
	// Policy point: session 3 asks Cedar here and writes the audit line.
	// Until then every call with a valid token is forwarded.
	uctx, cancel := p.forward(ctx)
	defer cancel()
	resp, err := p.upstream.CallTool(uctx, req)
	if err != nil {
		return nil, upstreamError(err)
	}
	return resp, nil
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
