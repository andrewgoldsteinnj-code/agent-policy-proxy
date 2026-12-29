package warning

import (
	"bytes"
	"crypto/sha256"
	"log"
	"os"
	"sync"
	"time"
)

const (
	// MaxFeedBytes and MaxFeedLines bound what one refresh reads.
	MaxFeedBytes = 64 * 1024
	MaxFeedLines = 1000
)

// Auditor is the part of the audit log the feed needs.
type Auditor interface {
	Record(agent *string, tool, decision, reason string) error
}

// Feed reads a file of envelopes, one per line, and hands each new line to the
// Guard. It also re-reads the keyring file when that changes, so removing a
// key revokes it. Delivery by file is a stand-in for a real transport.
type Feed struct {
	guard       *Guard
	audit       Auditor
	feedPath    string
	keyringPath string

	mu       sync.Mutex
	feedSig  fileSig
	keySig   fileSig
	done     map[[32]byte]bool
	oversize bool
}

type fileSig struct {
	size int64
	mod  time.Time
	ok   bool
}

// NewFeed returns a Feed. The keyring is read at once, and a bad one is an
// error, so the proxy won't start trusting nothing by accident.
func NewFeed(g *Guard, a Auditor, feedPath, keyringPath string) (*Feed, error) {
	f := &Feed{guard: g, audit: a, feedPath: feedPath, keyringPath: keyringPath, done: map[[32]byte]bool{}}
	keys, err := f.readKeyring()
	if err != nil {
		return nil, err
	}
	g.SetKeys(keys)
	return f, nil
}

func (f *Feed) readKeyring() ([]Key, error) {
	data, err := os.ReadFile(f.keyringPath)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(f.keyringPath)
	if err == nil {
		f.keySig = fileSig{st.Size(), st.ModTime(), true}
	}
	return ParseKeyring(data)
}

func sigOf(path string) fileSig {
	st, err := os.Stat(path)
	if err != nil {
		return fileSig{}
	}
	return fileSig{st.Size(), st.ModTime(), true}
}

// Refresh picks up a changed keyring and any new feed lines. It never returns
// an error: a feed that can't be read adds no blocks and removes none. Each
// line, accepted or refused, gets one audit line.
func (f *Feed) Refresh() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s := sigOf(f.keyringPath); s != f.keySig {
		if keys, err := f.readKeyring(); err != nil {
			log.Printf("warning keyring not reloaded, old keys kept: %v", err)
			f.keySig = s
		} else {
			f.guard.SetKeys(keys)
		}
	}
	s := sigOf(f.feedPath)
	if s == f.feedSig {
		// Same file, but blocks may have expired and ids may be reusable: nothing to read.
		return
	}
	f.feedSig = s
	if !s.ok {
		return
	}
	if s.size > MaxFeedBytes {
		if !f.oversize {
			log.Printf("warning feed over %d bytes, not read", MaxFeedBytes)
		}
		f.oversize = true
		return
	}
	f.oversize = false
	data, err := os.ReadFile(f.feedPath)
	if err != nil || len(data) > MaxFeedBytes {
		return
	}
	for i, line := range bytes.Split(data, []byte("\n")) {
		if i >= MaxFeedLines {
			break
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		h := sha256.Sum256(line)
		if f.done[h] {
			continue
		}
		if len(f.done) >= 4*MaxFeedLines {
			f.done = map[[32]byte]bool{} // bounded; the Guard's replay check still holds
		}
		f.done[h] = true
		out := f.guard.Apply(line)
		decision := "deny"
		if out.Accepted {
			decision = "allow"
		}
		id := out.ID
		if id == "" {
			id = "unreadable"
		}
		if err := f.audit.Record(nil, "warning:"+id, decision, out.Reason); err != nil {
			// The block (if any) is already applied: failing to write the
			// line must not loosen anything. The proxy's own call path
			// refuses calls when the log is broken.
			log.Printf("audit write failed for a warning line: %v", err)
		}
	}
}

// Active passes through to the Guard.
func (f *Feed) Active(agent, tool string) (string, bool) { return f.guard.Active(agent, tool) }
