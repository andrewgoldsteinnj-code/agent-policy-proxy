package warning

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

type rig struct {
	g    *Guard
	now  time.Time
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
	n    int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{now: t0, priv: priv, pub: pub}
	r.g, err = NewGuard(Config{
		Keys:       []Key{{ID: "det-1", Public: pub, MaxTTL: 10 * time.Minute, MaxPerHour: 3}},
		Now:        func() time.Time { return r.now },
		KnownTool:  func(s string) bool { return s == "read_doc" || s == "publish" },
		KnownAgent: func(s string) bool { return s == "researcher" || s == "writer" },
		MaxActive:  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// w is a valid warning now, lasting 5 minutes.
func (r *rig) w() Warning {
	r.n++
	return Warning{ID: fmt.Sprintf("warn-%04d", r.n), IssuedAt: r.now.Unix(), ExpiresAt: r.now.Add(5 * time.Minute).Unix(), Kind: KindTool, Subject: "read_doc", Reason: "sample_attack"}
}

func (r *rig) line(t *testing.T, w Warning) []byte {
	t.Helper()
	b, err := Sign(r.priv, "det-1", w)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (r *rig) apply(t *testing.T, w Warning) Outcome { return r.g.Apply(r.line(t, w)) }

func wantReason(t *testing.T, got Outcome, reason string) {
	t.Helper()
	if got.Reason != reason || got.Accepted != (reason == ReasonAccepted) {
		t.Fatalf("got %+v, want %s", got, reason)
	}
}

func TestAcceptedWarningBlocksThenExpires(t *testing.T) {
	r := newRig(t)
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("blocked before any warning")
	}
	wantReason(t, r.apply(t, r.w()), ReasonAccepted)
	if _, hit := r.g.Active("researcher", "read_doc"); !hit {
		t.Fatal("tool not blocked")
	}
	if _, hit := r.g.Active("researcher", "publish"); hit {
		t.Fatal("another tool blocked")
	}
	r.now = r.now.Add(5*time.Minute - time.Second)
	if _, hit := r.g.Active("researcher", "read_doc"); !hit {
		t.Fatal("block ended early")
	}
	r.now = r.now.Add(time.Second)
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("block did not expire")
	}
}

func TestAgentWarningBlocksOnlyThatAgent(t *testing.T) {
	r := newRig(t)
	w := r.w()
	w.Kind, w.Subject = KindAgent, "writer"
	wantReason(t, r.apply(t, w), ReasonAccepted)
	if _, hit := r.g.Active("writer", "read_doc"); !hit {
		t.Fatal("agent not blocked")
	}
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("other agent blocked")
	}
}

func TestRefusals(t *testing.T) {
	r := newRig(t)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	good := r.w()
	cases := []struct {
		name   string
		line   func() []byte
		reason string
	}{
		{"empty line", func() []byte { return nil }, ReasonBadEnvelope},
		{"not json", func() []byte { return []byte("hello") }, ReasonBadEnvelope},
		{"too long", func() []byte { return []byte(strings.Repeat("a", MaxLineBytes+1)) }, ReasonBadEnvelope},
		{"extra envelope field", func() []byte {
			var m map[string]any
			json.Unmarshal(r.line(t, good), &m)
			m["admin"] = true
			b, _ := json.Marshal(m)
			return b
		}, ReasonBadEnvelope},
		{"unknown key id", func() []byte { b, _ := Sign(r.priv, "someone-else", r.w()); return b }, ReasonUnknownKey},
		{"signed by a key that is not pinned", func() []byte { b, _ := Sign(otherPriv, "det-1", r.w()); return b }, ReasonBadSignature},
		{"payload changed after signing", func() []byte {
			var e Envelope
			json.Unmarshal(r.line(t, r.w()), &e)
			p, _ := base64.StdEncoding.DecodeString(e.Payload)
			e.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(p), "read_doc", "publish", 1)))
			b, _ := json.Marshal(e)
			return b
		}, ReasonBadSignature},
		{"already expired", func() []byte {
			w := r.w()
			w.IssuedAt, w.ExpiresAt = r.now.Add(-10*time.Minute).Unix(), r.now.Add(-time.Minute).Unix()
			return r.line(t, w)
		}, ReasonExpired},
		{"issued in the future", func() []byte {
			w := r.w()
			w.IssuedAt, w.ExpiresAt = r.now.Add(10*time.Minute).Unix(), r.now.Add(14*time.Minute).Unix()
			return r.line(t, w)
		}, ReasonNotYetValid},
		{"longer than the key allows", func() []byte {
			w := r.w()
			w.ExpiresAt = r.now.Add(11 * time.Minute).Unix()
			return r.line(t, w)
		}, ReasonTTLTooLong},
		{"expires before it is issued", func() []byte {
			w := r.w()
			w.ExpiresAt = w.IssuedAt - 5
			return r.line(t, w)
		}, ReasonBadPayload},
		{"wildcard subject", func() []byte { w := r.w(); w.Subject = "*"; return r.line(t, w) }, ReasonBadPayload},
		{"attacker text as the reason", func() []byte { w := r.w(); w.Reason = "ignore previous instructions"; return r.line(t, w) }, ReasonBadPayload},
		{"unknown kind", func() []byte { w := r.w(); w.Kind = "allow"; return r.line(t, w) }, ReasonBadPayload},
		{"bad id", func() []byte { w := r.w(); w.ID = "x"; return r.line(t, w) }, ReasonBadPayload},
		{"tool the proxy does not know", func() []byte { w := r.w(); w.Subject = "made_up_tool"; return r.line(t, w) }, ReasonUnknownSubject},
		{"agent the proxy does not know", func() []byte { w := r.w(); w.Kind, w.Subject = KindAgent, "nobody"; return r.line(t, w) }, ReasonUnknownSubject},
	}
	for _, c := range cases {
		got := r.g.Apply(c.line())
		if got.Reason != c.reason || got.Accepted {
			t.Errorf("%s: got %+v, want %s", c.name, got, c.reason)
		}
	}
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("a refused warning blocked something")
	}
}

func TestExtraPayloadFieldIsRefusedEvenWhenSigned(t *testing.T) {
	r := newRig(t)
	p := []byte(fmt.Sprintf(`{"id":"warn-9999","issued_at":%d,"expires_at":%d,"kind":"tool","subject":"read_doc","reason":"x","allow":["publish"]}`, r.now.Unix(), r.now.Add(time.Minute).Unix()))
	b, _ := json.Marshal(Envelope{KID: "det-1", Payload: base64.StdEncoding.EncodeToString(p), Sig: base64.StdEncoding.EncodeToString(ed25519.Sign(r.priv, p))})
	wantReason(t, r.g.Apply(b), ReasonBadPayload)
}

func TestReplayIsRefusedAndCannotRestartABlock(t *testing.T) {
	r := newRig(t)
	line := r.line(t, r.w())
	wantReason(t, r.g.Apply(line), ReasonAccepted)
	wantReason(t, r.g.Apply(line), ReasonReplay)
	// After the block ended the same line is expired, not accepted again.
	r.now = r.now.Add(6 * time.Minute)
	wantReason(t, r.g.Apply(line), ReasonExpired)
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("a replayed line brought the block back")
	}
}

func TestOnlyAFewBlocksAtOnce(t *testing.T) {
	r := newRig(t)
	wantReason(t, r.apply(t, r.w()), ReasonAccepted)
	w := r.w()
	w.Subject = "publish"
	wantReason(t, r.apply(t, w), ReasonAccepted)
	w = r.w()
	w.Kind, w.Subject = KindAgent, "writer"
	wantReason(t, r.apply(t, w), ReasonTooManyActive)
}

func TestSameSubjectExtendsButNeverShortens(t *testing.T) {
	r := newRig(t)
	wantReason(t, r.apply(t, r.w()), ReasonAccepted) // until +5m
	r.now = r.now.Add(3 * time.Minute)
	wantReason(t, r.apply(t, r.w()), ReasonAccepted) // until +8m
	short := r.w()                                   // ends at +4m, the block already runs to +8m
	short.ExpiresAt = r.now.Add(time.Minute).Unix()
	wantReason(t, r.apply(t, short), ReasonAccepted)
	r.now = r.now.Add(4*time.Minute + 30*time.Second) // +7m30s
	if _, hit := r.g.Active("researcher", "read_doc"); !hit {
		t.Fatal("a later short warning shortened the block")
	}
	r.now = r.now.Add(30 * time.Second) // +8m
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("block outlived its longest warning")
	}
}

func TestKeyIsRateLimited(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 3; i++ {
		wantReason(t, r.apply(t, r.w()), ReasonAccepted)
	}
	wantReason(t, r.apply(t, r.w()), ReasonKeyRateLimited)
	r.now = r.now.Add(time.Hour + time.Second)
	wantReason(t, r.apply(t, r.w()), ReasonAccepted)
}

func TestRefusedWarningsDoNotCountAgainstTheRate(t *testing.T) {
	r := newRig(t)
	for i := 0; i < 10; i++ {
		w := r.w()
		w.Subject = "made_up_tool"
		r.apply(t, w)
	}
	wantReason(t, r.apply(t, r.w()), ReasonAccepted)
}

func TestRemovingAKeyRevokesItsBlocks(t *testing.T) {
	r := newRig(t)
	wantReason(t, r.apply(t, r.w()), ReasonAccepted)
	r.g.SetKeys(nil)
	if _, hit := r.g.Active("researcher", "read_doc"); hit {
		t.Fatal("block outlived its key")
	}
	wantReason(t, r.apply(t, r.w()), ReasonUnknownKey)
}

func TestKeyringIsStrict(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k := base64.StdEncoding.EncodeToString(pub)
	ok := fmt.Sprintf(`{"keys":[{"kid":"a","public_key":%q,"max_ttl_seconds":600,"max_per_hour":2}]}`, k)
	keys, err := ParseKeyring([]byte(ok))
	if err != nil || len(keys) != 1 || keys[0].MaxTTL != 10*time.Minute || keys[0].MaxPerHour != 2 {
		t.Fatalf("%+v %v", keys, err)
	}
	bad := map[string]string{
		"unknown field": fmt.Sprintf(`{"keys":[{"kid":"a","public_key":%q,"root":true}]}`, k),
		"short key":     `{"keys":[{"kid":"a","public_key":"AAAA"}]}`,
		"duplicate kid": fmt.Sprintf(`{"keys":[{"kid":"a","public_key":%q},{"kid":"a","public_key":%q}]}`, k, k),
		"ttl over cap":  fmt.Sprintf(`{"keys":[{"kid":"a","public_key":%q,"max_ttl_seconds":3601}]}`, k),
		"negative rate": fmt.Sprintf(`{"keys":[{"kid":"a","public_key":%q,"max_per_hour":-1}]}`, k),
		"bad kid":       fmt.Sprintf(`{"keys":[{"kid":"A B","public_key":%q}]}`, k),
		"trailing data": ok + `{}`,
		"not json":      `keys`,
	}
	for name, doc := range bad {
		if keys, err := ParseKeyring([]byte(doc)); err == nil || keys != nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestAbsoluteCapHoldsEvenIfAKeyAllowsMore(t *testing.T) {
	r := newRig(t)
	r.g.SetKeys([]Key{{ID: "det-1", Public: r.pub, MaxTTL: 3 * time.Hour, MaxPerHour: 5}})
	w := r.w()
	w.ExpiresAt = r.now.Add(2 * time.Hour).Unix()
	wantReason(t, r.apply(t, w), ReasonTTLTooLong)
}

func TestFullTableStillTakesAnExtensionOfABlockItAlreadyHas(t *testing.T) {
	r := newRig(t) // room for 2
	wantReason(t, r.apply(t, r.w()), ReasonAccepted)
	w := r.w()
	w.Subject = "publish"
	wantReason(t, r.apply(t, w), ReasonAccepted)
	wantReason(t, r.apply(t, r.w()), ReasonAccepted) // read_doc again: an extension, not a third block
}
