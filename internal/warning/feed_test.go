package warning

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type rec struct {
	agent                  *string
	tool, decision, reason string
}

type memAudit struct {
	lines []rec
	fail  bool
}

func (m *memAudit) Record(agent *string, tool, decision, reason string) error {
	if m.fail {
		return errors.New("disk full")
	}
	m.lines = append(m.lines, rec{agent, tool, decision, reason})
	return nil
}

type feedRig struct {
	*rig
	dir, feed, ring string
	feedr           *Feed
	audit           *memAudit
}

func ringJSON(pub ed25519.PublicKey) string {
	return fmt.Sprintf(`{"keys":[{"kid":"det-1","public_key":%q,"max_ttl_seconds":600,"max_per_hour":10}]}`, base64.StdEncoding.EncodeToString(pub))
}

func newFeedRig(t *testing.T) *feedRig {
	t.Helper()
	r := newRig(t)
	d := t.TempDir()
	f := &feedRig{rig: r, dir: d, feed: filepath.Join(d, "feed.jsonl"), ring: filepath.Join(d, "keys.json"), audit: &memAudit{}}
	if err := os.WriteFile(f.ring, []byte(ringJSON(r.pub)), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	if f.feedr, err = NewFeed(r.g, f.audit, f.feed, f.ring); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *feedRig) append(t *testing.T, line []byte) {
	t.Helper()
	fh, err := os.OpenFile(f.feed, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	fh.Write(append(line, '\n'))
	// Make the signature change even on a coarse clock.
	fh.Sync()
}

func TestFeedAppliesAndAuditsEachLineOnce(t *testing.T) {
	f := newFeedRig(t)
	f.feedr.Refresh() // no file yet
	if len(f.audit.lines) != 0 {
		t.Fatal("audit lines with no feed")
	}
	good := f.line(t, f.w())
	f.append(t, good)
	f.append(t, []byte("garbage"))
	f.feedr.Refresh()
	f.feedr.Refresh()
	if len(f.audit.lines) != 2 {
		t.Fatalf("audit %+v", f.audit.lines)
	}
	a, b := f.audit.lines[0], f.audit.lines[1]
	if a.agent != nil || !strings.HasPrefix(a.tool, "warning:warn-") || a.decision != "allow" || a.reason != ReasonAccepted {
		t.Errorf("accepted line %+v", a)
	}
	if b.agent != nil || b.tool != "warning:unreadable" || b.decision != "deny" || b.reason != ReasonBadEnvelope {
		t.Errorf("refused line %+v", b)
	}
	if _, hit := f.feedr.Active("researcher", "read_doc"); !hit {
		t.Fatal("feed did not block")
	}
	// The same line appended again is not audited twice.
	f.append(t, good)
	f.feedr.Refresh()
	if len(f.audit.lines) != 2 {
		t.Fatalf("a repeated line was audited again: %+v", f.audit.lines)
	}
}

func TestFeedStillBlocksWhenTheAuditWriteFails(t *testing.T) {
	f := newFeedRig(t)
	f.audit.fail = true
	f.append(t, f.line(t, f.w()))
	f.feedr.Refresh()
	if _, hit := f.feedr.Active("researcher", "read_doc"); !hit {
		t.Fatal("a failed audit write loosened the block")
	}
}

func TestOversizeFeedIsNotRead(t *testing.T) {
	f := newFeedRig(t)
	f.append(t, []byte(strings.Repeat("x", MaxFeedBytes+1)))
	f.feedr.Refresh()
	if len(f.audit.lines) != 0 {
		t.Fatalf("oversize feed was read: %+v", f.audit.lines)
	}
}

func TestRemovingTheKeyFromTheFileRevokes(t *testing.T) {
	f := newFeedRig(t)
	f.append(t, f.line(t, f.w()))
	f.feedr.Refresh()
	if _, hit := f.feedr.Active("researcher", "read_doc"); !hit {
		t.Fatal("no block")
	}
	time.Sleep(10 * time.Millisecond)
	os.WriteFile(f.ring, []byte(`{"keys":[]}`), 0o600)
	f.feedr.Refresh()
	if _, hit := f.feedr.Active("researcher", "read_doc"); hit {
		t.Fatal("block survived the key being removed")
	}
}

func TestBrokenKeyringEditKeepsTheOldKeys(t *testing.T) {
	f := newFeedRig(t)
	os.WriteFile(f.ring, []byte(`{"keys": [oops`), 0o600)
	f.append(t, f.line(t, f.w()))
	f.feedr.Refresh()
	if _, hit := f.feedr.Active("researcher", "read_doc"); !hit {
		t.Fatal("a broken keyring edit stopped the pinned key from working")
	}
}

func TestNewFeedRefusesABadKeyring(t *testing.T) {
	f := newFeedRig(t)
	os.WriteFile(f.ring, []byte(`{"keys":[{"kid":"a","public_key":"AAAA"}]}`), 0o600)
	if _, err := NewFeed(f.g, f.audit, f.feed, f.ring); err == nil {
		t.Fatal("started with a bad keyring")
	}
	if _, err := NewFeed(f.g, f.audit, f.feed, filepath.Join(f.dir, "missing.json")); err == nil {
		t.Fatal("started with no keyring")
	}
}
