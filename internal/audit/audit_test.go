package audit

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 6, 8, 0, 55, 211911000, time.UTC)

func str(s string) *string { return &s }

func record(t *testing.T, agent *string, tool, decision, reason string) string {
	t.Helper()
	var b strings.Builder
	if err := New(&b, func() time.Time { return t0 }).Record(agent, tool, decision, reason); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// These lines were written by the Identity Lab's Python audit log
// (detections/samples/benign.jsonl and the same encoder on the other inputs).
func TestLineMatchesLabFormat(t *testing.T) {
	cases := []struct {
		agent             *string
		tool, dec, reason string
		want              string
	}{
		{str("researcher"), "search_docs", Allow, "allowed",
			`{"time": "2026-12-06T08:00:55.211911+00:00", "agent": "researcher", "tool": "search_docs", "decision": "allow", "reason": "allowed"}`},
		{nil, "publish", Deny, "invalid_signature",
			`{"time": "2026-12-06T08:00:55.211911+00:00", "agent": null, "tool": "publish", "decision": "deny", "reason": "invalid_signature"}`},
		{str("writer"), "publish\u200b", Deny, "unknown_tool",
			`{"time": "2026-12-06T08:00:55.211911+00:00", "agent": "writer", "tool": "publish\u200b", "decision": "deny", "reason": "unknown_tool"}`},
		{str("writer"), "publ\u0456sh", Deny, "unknown_tool",
			`{"time": "2026-12-06T08:00:55.211911+00:00", "agent": "writer", "tool": "publ\u0456sh", "decision": "deny", "reason": "unknown_tool"}`},
		{str("writer"), "a\"b\\c\nd\x01\x7f\U0001F600", Deny, "unknown_tool",
			`{"time": "2026-12-06T08:00:55.211911+00:00", "agent": "writer", "tool": "a\"b\\c\nd\u0001\u007f\ud83d\ude00", "decision": "deny", "reason": "unknown_tool"}`},
	}
	for _, c := range cases {
		got := record(t, c.agent, c.tool, c.dec, c.reason)
		if got != c.want+"\n" {
			t.Errorf("got  %s\nwant %s", got, c.want)
		}
		var v map[string]any
		if err := json.Unmarshal([]byte(got), &v); err != nil {
			t.Errorf("not JSON: %v", err)
		}
	}
}

func TestWholeSecondsHaveNoFraction(t *testing.T) {
	var b strings.Builder
	l := New(&b, func() time.Time { return time.Date(2026, 12, 6, 8, 0, 0, 999, time.UTC) })
	if err := l.Record(nil, "x", Deny, "invalid_token"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), `{"time": "2026-12-06T08:00:00+00:00"`) {
		t.Fatalf("got %s", b.String())
	}
}

func TestNewlineCannotForgeALine(t *testing.T) {
	got := record(t, str("writer"), "x\n{\"agent\": \"writer\", \"decision\": \"allow\"}", Deny, "unknown_tool")
	if strings.Count(got, "\n") != 1 {
		t.Fatalf("line split: %q", got)
	}
}

func TestClip(t *testing.T) {
	long := strings.Repeat("\u00e9", MaxLoggedText+5)
	if got, want := Clip(long), strings.Repeat("\u00e9", MaxLoggedText)+"...(+5 chars)"; got != want {
		t.Fatalf("got %q", got)
	}
	if Clip("short") != "short" {
		t.Fatal("short text changed")
	}
}

func TestBadDecisionOrReasonRefused(t *testing.T) {
	l := New(&strings.Builder{}, nil)
	if err := l.Record(nil, "x", "maybe", "r"); err == nil {
		t.Error("decision accepted")
	}
	if err := l.Record(nil, "x", Deny, ""); err == nil {
		t.Error("empty reason accepted")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

type failSync struct{ strings.Builder }

func (*failSync) Sync() error { return errors.New("sync failed") }

func TestWriteAndSyncErrorsReported(t *testing.T) {
	if err := New(failWriter{}, nil).Record(nil, "x", Deny, "r"); err == nil {
		t.Error("write error hidden")
	}
	if err := New(&failSync{}, nil).Record(nil, "x", Deny, "r"); err == nil {
		t.Error("sync error hidden")
	}
}
