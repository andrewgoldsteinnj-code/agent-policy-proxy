// Command proxy serves ToolService to agents and forwards to a tool server.
// Every call needs an RS256 token from the configured issuer.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/mandate"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/policy"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/proxy"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/warning"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// maxJWKSBytes caps the JWKS document the proxy will read.
const maxJWKSBytes = 64 * 1024

func main() {
	addr := flag.String("listen", "127.0.0.1:9100", "address agents connect to")
	upstream := flag.String("upstream", "127.0.0.1:9101", "tool server address")
	jwksURL := flag.String("jwks-url", "http://127.0.0.1:8001/.well-known/jwks.json", "issuer JWKS, read once at startup (ignored if -jwks-file is set)")
	jwksFile := flag.String("jwks-file", "", "read the JWKS from this file instead of -jwks-url")
	issuer := flag.String("issuer", auth.SampleIssuer, "expected token issuer (iss)")
	audience := flag.String("audience", auth.SampleAudience, "expected token audience (aud)")
	auditPath := flag.String("audit-log", "audit.jsonl", "append one JSON line per tool call here")
	chainPath := flag.String("audit-chain", "", "also keep a hash chain of the audit log in this file; checked at start, and the proxy won't start if it doesn't match the log (D23)")
	mandatesPath := flag.String("mandates", "", "mandates JSON file; turns on the purchase tool and its limits (D21)")
	approvalsPath := flag.String("approvals", "", "approvals JSON file a person edits to approve one purchase; read on every call above the approval line")
	warnFeed := flag.String("warnings", "", "threat-warning feed file, one signed warning per line (D24); needs -warnings-keys")
	warnKeys := flag.String("warnings-keys", "", "pinned publisher keys for the feed; re-read when it changes, so removing a key revokes it")
	warnMode := flag.String("warnings-mode", "block", `"block" denies calls a warning covers for a short time; "alert" lets them through and marks the audit line`)
	flag.Parse()

	var pol *policy.Policy
	var limits proxy.Limiter
	var err error
	if *mandatesPath != "" {
		if pol, err = policy.WithPayments(); err != nil {
			log.Fatal(err)
		}
		if limits, err = loadLimits(*mandatesPath, *approvalsPath); err != nil {
			log.Fatal(err)
		}
	} else if pol, err = policy.Lab(); err != nil {
		log.Fatal(err)
	}
	auditLog, closeAudit, err := openAudit(*auditPath, *chainPath)
	if err != nil {
		log.Fatal(err)
	}
	defer closeAudit()

	var warns proxy.Warnings
	if *warnFeed != "" || *warnKeys != "" {
		if *warnFeed == "" || *warnKeys == "" || (*warnMode != "block" && *warnMode != "alert") {
			log.Fatal("-warnings and -warnings-keys go together, and -warnings-mode is block or alert")
		}
		guard, err := warning.NewGuard(warning.Config{
			Now:        time.Now,
			KnownTool:  func(t string) bool { _, ok := policy.Tools[t]; return ok },
			KnownAgent: func(a string) bool { return len(pol.AllowedTools(a)) > 0 },
		})
		if err != nil {
			log.Fatal(err)
		}
		if warns, err = warning.NewFeed(guard, auditLog, *warnFeed, *warnKeys); err != nil {
			log.Fatal(err)
		}
	}

	data, err := loadJWKSRetry(*jwksURL, *jwksFile)
	if err != nil {
		log.Fatal(err)
	}
	keys, err := auth.ParseJWKS(data)
	if err != nil {
		log.Fatal(err)
	}
	verifier, err := auth.NewVerifier(keys, *issuer, *audience, nil)
	if err != nil {
		log.Fatal(err)
	}

	// Plaintext gRPC on localhost only for now; mTLS is in NEXT.md.
	conn, err := grpc.NewClient(*upstream,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(proxy.MaxMsgBytes)),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()

	p, err := proxy.New(proxy.Config{
		Upstream: toolcallv1.NewToolServiceClient(conn),
		Authn:    verifier,
		Policy:   pol,
		Audit:    auditLog,
		Limits:   limits,

		Warnings:          warns,
		WarningsAlertOnly: *warnMode == "alert",
	})
	if err != nil {
		log.Fatal(err)
	}
	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("policy proxy on %s, upstream %s, %d signing key(s), audit log %s", lis.Addr(), *upstream, len(keys), *auditPath)
	log.Fatal(proxy.NewGRPCServer(p).Serve(lis))
}

// loadLimits reads the mandates file. The returned limiter is a nil
// interface only on error, never a typed nil.
func loadLimits(mandatesPath, approvalsPath string) (proxy.Limiter, error) {
	f, err := os.Open(mandatesPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := readCapped(f)
	if err != nil {
		return nil, err
	}
	ms, err := mandate.Parse(data)
	if err != nil {
		return nil, err
	}
	var approvals mandate.Approvals // nil: nobody can approve
	if approvalsPath != "" {
		approvals = mandate.FileApprovals{Path: approvalsPath}
	}
	l, err := mandate.NewLimiter(ms, approvals, nil)
	if err != nil {
		return nil, err
	}
	log.Printf("mandate limits on for %d agent(s); spend is kept in memory and resets on restart", len(ms))
	return l, nil
}

// loadJWKSRetry gives a starting issuer about ten seconds to come up.
func loadJWKSRetry(url, file string) ([]byte, error) {
	var err error
	for i := 0; i < 20; i++ {
		var data []byte
		if data, err = loadJWKS(url, file); err == nil || file != "" {
			return data, err
		}
		time.Sleep(500 * time.Millisecond)
	}
	return nil, err
}

func loadJWKS(url, file string) ([]byte, error) {
	if file != "" {
		f, err := os.Open(file)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readCapped(f)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("jwks: redirects are not followed")
	}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: %s returned %s", url, resp.Status)
	}
	return readCapped(resp.Body)
}

func readCapped(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxJWKSBytes {
		return nil, fmt.Errorf("jwks: larger than %d bytes", maxJWKSBytes)
	}
	return b, nil
}
