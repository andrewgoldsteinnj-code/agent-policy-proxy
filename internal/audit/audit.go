// Package audit writes one JSON line per tool call, allowed or denied.
//
// The line format matches the Identity Lab's toolserver/audit.py byte for
// byte (keys, order, separators, ASCII-only escaping, time format), so the
// lab's Sigma rules read this log unchanged (DECISIONS.md D13).
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// Decisions.
const (
	Allow = "allow"
	Deny  = "deny"
)

// MaxLoggedText caps a caller-chosen value, as in the lab (its scan finding F1).
const MaxLoggedText = 128

// Syncer is implemented by sinks that can be flushed to stable storage, such
// as *os.File.
type Syncer interface {
	Sync() error
}

// Log writes audit lines to a sink. It is safe for concurrent use.
type Log struct {
	mu   sync.Mutex
	sink io.Writer
	now  func() time.Time

	// Set by NewChained: a record is written to chain for every line (D23).
	chain  io.Writer
	head   Head
	broken bool // a chain write failed; every later call fails closed
}

// New returns a Log on sink. now may be nil for the wall clock.
func New(sink io.Writer, now func() time.Time) *Log {
	if now == nil {
		now = time.Now
	}
	return &Log{sink: sink, now: now}
}

// NewChained is New plus a hash chain: after each line a record goes to chain,
// continuing from head (EmptyHead for a new chain, or what Verify returned for
// an existing one). If a chain write fails the log stops accepting calls, so
// the proxy denies everything until someone looks.
func NewChained(sink, chain io.Writer, head Head, now func() time.Time) *Log {
	l := New(sink, now)
	l.chain, l.head = chain, head
	return l
}

// Head returns where the chain ends now. It is only meaningful for a chained log.
func (l *Log) Head() Head {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.head
}

// Record writes one line. agent is nil when there is no verified identity
// (the claimed sub of an unverified token is never logged, lab D8). An error
// means the line may not be on disk; callers must deny the call.
func (l *Log) Record(agent *string, tool, decision, reason string) error {
	if decision != Allow && decision != Deny {
		return fmt.Errorf("audit: decision %q", decision)
	}
	if reason == "" {
		return errors.New("audit: empty reason")
	}
	var b strings.Builder
	b.WriteString(`{"time": `)
	writeString(&b, isoTime(l.now()))
	b.WriteString(`, "agent": `)
	if agent == nil {
		b.WriteString("null")
	} else {
		writeString(&b, Clip(*agent))
	}
	b.WriteString(`, "tool": `)
	writeString(&b, Clip(tool))
	b.WriteString(`, "decision": `)
	writeString(&b, decision)
	b.WriteString(`, "reason": `)
	writeString(&b, reason)
	b.WriteString("}\n")

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.broken {
		return errors.New("audit: the chain stopped after a failed write")
	}
	if err := writeSynced(l.sink, b.String()); err != nil {
		return err
	}
	if l.chain != nil {
		link := next(l.head, strings.TrimSuffix(b.String(), "\n"))
		rec, err := json.Marshal(link)
		if err != nil {
			l.broken = true
			return fmt.Errorf("audit: chain: %w", err)
		}
		if err := writeSynced(l.chain, string(rec)+"\n"); err != nil {
			l.broken = true // the line is on disk with no record; verification will say so
			return fmt.Errorf("audit: chain: %w", err)
		}
		l.head = Head{Seq: link.Seq, Hash: link.Hash}
	}
	return nil
}

func writeSynced(w io.Writer, s string) error {
	if _, err := io.WriteString(w, s); err != nil {
		return fmt.Errorf("audit: write: %w", err)
	}
	if sy, ok := w.(Syncer); ok {
		if err := sy.Sync(); err != nil {
			return fmt.Errorf("audit: sync: %w", err)
		}
	}
	return nil
}

// Clip cuts text to MaxLoggedText characters, saying how many were dropped.
func Clip(text string) string {
	n := utf8.RuneCountInString(text)
	if n <= MaxLoggedText {
		return text
	}
	runes := []rune(text)
	return fmt.Sprintf("%s...(+%d chars)", string(runes[:MaxLoggedText]), n-MaxLoggedText)
}

// isoTime formats t like Python's datetime.isoformat() in UTC: microseconds
// only when non-zero, and a "+00:00" offset.
func isoTime(t time.Time) string {
	t = t.UTC()
	if t.Nanosecond()/1000 == 0 {
		return t.Format("2006-01-02T15:04:05") + "+00:00"
	}
	return t.Format("2006-01-02T15:04:05.000000") + "+00:00"
}

// writeString writes s as a JSON string with only printable ASCII, like
// Python's json.dumps(..., ensure_ascii=True). A caller-chosen name can't
// break the line, and invisible characters show as \uXXXX.
func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s { // invalid UTF-8 comes out as U+FFFD
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r >= 0x20 && r <= 0x7e:
				b.WriteRune(r)
			case r > 0xffff:
				r -= 0x10000
				fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
			default:
				fmt.Fprintf(b, `\u%04x`, r)
			}
		}
	}
	b.WriteByte('"')
}
