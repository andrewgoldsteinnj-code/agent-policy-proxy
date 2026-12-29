package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/audit"
)

func TestOpenAuditChainResumesAndRefusesTamperedFiles(t *testing.T) {
	dir := t.TempDir()
	logPath, chainPath := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "a.chain.jsonl")
	agent := "buyer"

	first, closeFirst, err := openAudit(logPath, chainPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if err := first.Record(&agent, "purchase", audit.Allow, "allowed"); err != nil {
			t.Fatal(err)
		}
	}
	closeFirst()

	// A restart continues the same chain.
	second, closeSecond, err := openAudit(logPath, chainPath)
	if err != nil {
		t.Fatal(err)
	}
	if second.Head().Seq != 2 {
		t.Fatalf("resumed at %v", second.Head())
	}
	if err := second.Record(&agent, "purchase", audit.Deny, "mandate_over_budget"); err != nil {
		t.Fatal(err)
	}
	closeSecond()

	// An edited line stops the proxy from starting.
	b, _ := os.ReadFile(logPath)
	if err := os.WriteFile(logPath, []byte(strings.Replace(string(b), "mandate_over_budget", "allowed", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openAudit(logPath, chainPath); err == nil || !strings.Contains(err.Error(), "not starting") {
		t.Fatalf("tampered files accepted: %v", err)
	}
}

func TestOpenAuditRefusesAnUnchainedLogAndSameFile(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "a.jsonl")
	if err := os.WriteFile(logPath, []byte("{\"old\": \"line from before the chain\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := openAudit(logPath, filepath.Join(dir, "a.chain.jsonl")); err == nil {
		t.Fatal("a log with lines and no chain was accepted")
	}
	if _, _, err := openAudit(logPath, logPath); err == nil {
		t.Fatal("same file for both accepted")
	}
}

func TestOpenAuditWithoutChainIsUnchanged(t *testing.T) {
	dir := t.TempDir()
	l, closeLog, err := openAudit(filepath.Join(dir, "a.jsonl"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer closeLog()
	agent := "writer"
	if err := l.Record(&agent, "publish", audit.Allow, "allowed"); err != nil {
		t.Fatal(err)
	}
}
