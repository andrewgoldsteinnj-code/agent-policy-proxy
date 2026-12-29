package main

import (
	"fmt"
	"io"
	"log"
	"os"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/audit"
)

// openAudit opens the audit log, and with a chain path also the hash chain
// beside it (DECISIONS.md D23). With a chain it first checks the existing
// files and refuses to start if they don't agree, so the proxy never appends
// to a log that has already been altered. The returned function closes both
// files.
func openAudit(logPath, chainPath string) (*audit.Log, func(), error) {
	// 0600: the log holds agent names and tool names chosen by callers.
	const flags = os.O_APPEND | os.O_CREATE | os.O_WRONLY
	if chainPath == "" {
		f, err := os.OpenFile(logPath, flags, 0o600)
		if err != nil {
			return nil, nil, err
		}
		return audit.New(f, nil), func() { f.Close() }, nil
	}
	if logPath == chainPath {
		return nil, nil, fmt.Errorf("-audit-log and -audit-chain must be different files")
	}
	head, err := checkExisting(logPath, chainPath)
	if err != nil {
		return nil, nil, fmt.Errorf("audit chain check failed, not starting: %w (move both files aside after keeping a copy, or fix them)", err)
	}
	lf, err := os.OpenFile(logPath, flags, 0o600)
	if err != nil {
		return nil, nil, err
	}
	cf, err := os.OpenFile(chainPath, flags, 0o600)
	if err != nil {
		lf.Close()
		return nil, nil, err
	}
	log.Printf("audit chain ok at start, head %s (keep a copy of the head somewhere else; it is what shows lines cut off the end)", head)
	return audit.NewChained(lf, cf, head, nil), func() { lf.Close(); cf.Close() }, nil
}

// checkExisting verifies the files as they are, creating empty ones if neither exists.
func checkExisting(logPath, chainPath string) (audit.Head, error) {
	open := func(path string) (io.ReadCloser, error) {
		f, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		return f, nil
	}
	lr, err := open(logPath)
	if err != nil {
		return audit.Head{}, err
	}
	defer lr.Close()
	cr, err := open(chainPath)
	if err != nil {
		return audit.Head{}, err
	}
	defer cr.Close()
	return audit.Verify(lr, cr, nil)
}
