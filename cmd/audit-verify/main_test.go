package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/audit"
)

func TestVerifyCommand(t *testing.T) {
	dir := t.TempDir()
	logPath, chainPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.chain.jsonl")
	lf, _ := os.Create(logPath)
	cf, _ := os.Create(chainPath)
	l := audit.NewChained(lf, cf, audit.EmptyHead(), func() time.Time { return time.Unix(1_700_000_000, 0) })
	agent := "buyer"
	for i := 0; i < 3; i++ {
		if err := l.Record(&agent, "purchase", audit.Allow, "allowed"); err != nil {
			t.Fatal(err)
		}
	}
	lf.Close()
	cf.Close()
	head := l.Head().String()

	out, _ := os.CreateTemp(dir, "out")
	errf, _ := os.CreateTemp(dir, "err")
	read := func() string { b, _ := os.ReadFile(out.Name()); out.Truncate(0); out.Seek(0, 0); return string(b) }
	args := func(extra ...string) []string {
		return append([]string{"-log", logPath, "-chain", chainPath}, extra...)
	}

	if code := run(args(), out, errf); code != 0 || !strings.Contains(read(), "OK: 3 lines") {
		t.Fatalf("intact: exit %d", code)
	}
	if code := run(args("-anchor", head), out, errf); code != 0 || !strings.Contains(read(), "matches the anchor") {
		t.Fatalf("anchor: exit %d", code)
	}
	if code := run(args("-anchor", "2:"+audit.Genesis), out, errf); code != 1 {
		t.Fatalf("wrong anchor: exit %d", code)
	}
	if code := run(args("-anchor", "nonsense"), out, errf); code != 2 {
		t.Fatalf("bad anchor: exit %d", code)
	}
	read()
	b, _ := os.ReadFile(logPath)
	if err := os.WriteFile(logPath, []byte(strings.Replace(string(b), "allowed", "ALLOWED", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(args(), out, errf); code != 1 || !strings.Contains(read(), "line 1 of the log was changed") {
		t.Fatalf("tampered: exit %d", code)
	}
	if code := run([]string{"-log", filepath.Join(dir, "missing"), "-chain", chainPath}, out, errf); code != 2 {
		t.Fatalf("missing file: exit %d", code)
	}
}
