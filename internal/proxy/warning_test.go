package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/policy"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/warning"
	"google.golang.org/grpc/codes"
)

type warnRig struct {
	feed   string
	priv   ed25519.PrivateKey
	issued int
}

// withWarnings turns on the feed with one pinned test key.
func withWarnings(t *testing.T, alertOnly bool) (option, *warnRig) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	ring := filepath.Join(d, "keys.json")
	doc := fmt.Sprintf(`{"keys":[{"kid":"det-1","public_key":%q,"max_per_hour":20}]}`, base64.StdEncoding.EncodeToString(pub))
	if err := os.WriteFile(ring, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	rig := &warnRig{feed: filepath.Join(d, "feed.jsonl"), priv: priv}
	pol, err := policy.Lab()
	if err != nil {
		t.Fatal(err)
	}
	g, err := warning.NewGuard(warning.Config{
		Now:        time.Now,
		KnownTool:  func(s string) bool { _, ok := policy.Tools[s]; return ok },
		KnownAgent: func(a string) bool { return len(pol.AllowedTools(a)) > 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	return func(c *Config) {
		f, err := warning.NewFeed(g, c.Audit, rig.feed, ring)
		if err != nil {
			t.Fatal(err)
		}
		c.Warnings, c.WarningsAlertOnly = f, alertOnly
	}, rig
}

func (w *warnRig) publish(t *testing.T, kind, subject string, ttl time.Duration) {
	t.Helper()
	w.issued++
	now := time.Now()
	line, err := warning.Sign(w.priv, "det-1", warning.Warning{
		ID: fmt.Sprintf("w-test-%04d", w.issued), IssuedAt: now.Unix(), ExpiresAt: now.Add(ttl).Unix(),
		Kind: kind, Subject: subject, Reason: "sample_attack",
	})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(w.feed, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

func (h *harness) read(t *testing.T, ctx context.Context) error {
	t.Helper()
	_, err := h.agent.CallTool(ctx, &toolcallv1.CallToolRequest{Name: "read_doc", Arguments: args(t, map[string]any{"id": "release_notes"})})
	return err
}

func (h *harness) publishAs(t *testing.T, ctx context.Context) error {
	t.Helper()
	_, err := h.agent.CallTool(ctx, &toolcallv1.CallToolRequest{Name: "publish", Arguments: args(t, map[string]any{"text": "sample post"})})
	return err
}

func TestWarningBlocksTheToolAndIsAudited(t *testing.T) {
	opt, w := withWarnings(t, false)
	h := newHarness(t, 0, 0, opt)
	if err := h.read(t, h.researcher(t)); err != nil {
		t.Fatal(err)
	}
	w.publish(t, "tool", "read_doc", time.Minute)
	wantStatus(t, h.read(t, h.researcher(t)), codes.PermissionDenied, warning.ReasonBlocked)
	got := h.audit.lines(t)
	// allow, the warning line, then the warning_blocked deny
	if len(got) != 3 || got[1].Tool == "read_doc" || got[1].Agent != nil || got[1].Reason != warning.ReasonAccepted ||
		got[2].Decision != "deny" || got[2].Reason != warning.ReasonBlocked || *got[2].Agent != "researcher" {
		t.Fatalf("audit %+v", got)
	}
	if n := len(h.upstream.called()); n != 1 {
		t.Fatalf("upstream saw %d calls, want only the first", n)
	}
}

func TestBlockedToolIsHiddenFromTheList(t *testing.T) {
	opt, w := withWarnings(t, false)
	h := newHarness(t, 0, 0, opt)
	w.publish(t, "tool", "read_doc", time.Minute)
	if err := h.read(t, h.researcher(t)); err == nil { // reads the feed
		t.Fatal("not blocked")
	}
	resp, err := h.agent.ListTools(h.researcher(t), &toolcallv1.ListToolsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range resp.GetTools() {
		if tool.GetName() == "read_doc" {
			t.Fatal("blocked tool still listed")
		}
	}
	if len(resp.GetTools()) == 0 {
		t.Fatal("every tool was hidden")
	}
}

func TestAlertOnlyLetsTheCallThroughAndSaysSo(t *testing.T) {
	opt, w := withWarnings(t, true)
	h := newHarness(t, 0, 0, opt)
	w.publish(t, "tool", "read_doc", time.Minute)
	if err := h.read(t, h.researcher(t)); err != nil {
		t.Fatal(err)
	}
	got := h.audit.lines(t)
	if len(got) != 2 || got[1].Tool != "read_doc" || got[1].Decision != "allow" || got[1].Reason != warning.ReasonAllowedWarned {
		t.Fatalf("audit %+v", got)
	}
}

func TestWarningCannotLoosenWhatPolicyDenies(t *testing.T) {
	opt, w := withWarnings(t, false)
	h := newHarness(t, 0, 0, opt)
	// A warning about publish says nothing that lets the researcher publish.
	w.publish(t, "tool", "publish", time.Minute)
	wantStatus(t, h.publishAs(t, h.researcher(t)), codes.PermissionDenied, "tool_not_allowed")
}

func TestBlockEndsOnItsOwn(t *testing.T) {
	opt, w := withWarnings(t, false)
	h := newHarness(t, 0, 0, opt)
	w.publish(t, "tool", "read_doc", 2*time.Second)
	wantStatus(t, h.read(t, h.researcher(t)), codes.PermissionDenied, warning.ReasonBlocked)
	time.Sleep(2100 * time.Millisecond)
	if err := h.read(t, h.researcher(t)); err != nil {
		t.Fatalf("still blocked after the warning expired: %v", err)
	}
}

func TestForgedWarningDoesNothing(t *testing.T) {
	opt, w := withWarnings(t, false)
	h := newHarness(t, 0, 0, opt)
	_, evil, _ := ed25519.GenerateKey(rand.Reader)
	w.priv = evil
	w.publish(t, "tool", "read_doc", time.Minute)
	if err := h.read(t, h.researcher(t)); err != nil {
		t.Fatalf("a warning signed by an unpinned key blocked a call: %v", err)
	}
	got := h.audit.lines(t)
	if len(got) != 2 || got[0].Reason != warning.ReasonBadSignature || got[0].Decision != "deny" {
		t.Fatalf("audit %+v", got)
	}
}

func TestAgentWarningBlocksThatAgentOnly(t *testing.T) {
	opt, w := withWarnings(t, false)
	h := newHarness(t, 0, 0, opt)
	w.publish(t, "agent", "writer", time.Minute)
	wantStatus(t, h.publishAs(t, h.writer(t)), codes.PermissionDenied, warning.ReasonBlocked)
	if err := h.read(t, h.researcher(t)); err != nil {
		t.Fatalf("researcher was blocked by a warning about writer: %v", err)
	}
}
