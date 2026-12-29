// Command audit-verify checks an audit log against its hash chain
// (DECISIONS.md D23).
//
//	audit-verify -log audit.jsonl -chain audit.chain.jsonl [-anchor 42:<hash>]
//
// Exit 0: every line has a record, in order, nothing changed (and, with
// -anchor, the head matches the copy you kept). Exit 1: a problem was found,
// and the message says the first line or record that doesn't hold. Exit 2: the
// files could not be read or the flags are wrong.
//
// The chain can't see lines cut off the end unless you pass -anchor with a head
// you saved earlier somewhere the proxy's host can't write. It also doesn't
// stop someone who can rewrite both files and recompute every hash.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/audit"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "audit.jsonl", "the audit log")
	chainPath := fs.String("chain", "audit.chain.jsonl", "its hash chain")
	anchorText := fs.String("anchor", "", `a saved head, "seq:hash", that the chain must end at`)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var anchor *audit.Head
	if *anchorText != "" {
		h, err := audit.ParseHead(*anchorText)
		if err != nil {
			fmt.Fprintln(stderr, "audit-verify:", err)
			return 2
		}
		anchor = &h
	}
	lf, err := os.Open(*logPath)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}
	defer lf.Close()
	cf, err := os.Open(*chainPath)
	if err != nil {
		fmt.Fprintln(stderr, "audit-verify:", err)
		return 2
	}
	defer cf.Close()
	head, err := audit.Verify(lf, cf, anchor)
	if err != nil {
		fmt.Fprintln(stdout, "FAIL:", err)
		return 1
	}
	note := "no anchor given, so lines cut off the end would not show"
	if anchor != nil {
		note = "matches the anchor"
	}
	fmt.Fprintf(stdout, "OK: %d lines, head %s (%s)\n", head.Seq, head, note)
	return 0
}
