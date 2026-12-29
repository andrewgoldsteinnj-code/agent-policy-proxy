// Package warning lets a trusted publisher tell the proxy to stop one tool or
// one agent for a short time (D24). A warning can only restrict. It is signed
// with Ed25519, checked against a pinned list of publisher keys, bounded in
// time, rate limited per key, and every one that is applied or refused is
// written to the audit log by the caller.
//
// A signature shows who said it, not that the warning is right. The limits
// here keep a wrong or stolen-key warning small and short, they do not make it
// harmless.
package warning

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"sync"
	"time"
)

// Outcomes. Every refusal has its own reason so the audit log says why.
const (
	ReasonAccepted       = "warning_accepted"
	ReasonBadEnvelope    = "warning_bad_envelope"
	ReasonUnknownKey     = "warning_unknown_key"
	ReasonBadSignature   = "warning_bad_signature"
	ReasonBadPayload     = "warning_bad_payload"
	ReasonExpired        = "warning_expired"
	ReasonNotYetValid    = "warning_not_yet_valid"
	ReasonTTLTooLong     = "warning_ttl_too_long"
	ReasonReplay         = "warning_replay"
	ReasonUnknownSubject = "warning_unknown_subject"
	ReasonTooManyActive  = "warning_too_many_active"
	ReasonKeyRateLimited = "warning_key_rate_limited"
	ReasonBlocked        = "warning_blocked"
	ReasonAllowedWarned  = "allowed_under_warning"
	KindTool             = "tool"
	KindAgent            = "agent"
	DefaultMaxTTL        = 15 * time.Minute
	AbsoluteMaxTTL       = time.Hour
	Skew                 = 60 * time.Second
	DefaultMaxActive     = 8
	DefaultMaxPerHour    = 6
	MaxLineBytes         = 4096
	maxSeen              = 4096
	maxKeys              = 32
	maxKeyringBytes      = 16 * 1024
)

var (
	idRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{7,63}$`)
	reasonRe  = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	subjectRe = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)
	kidRe     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// Warning is what a publisher signs. Times are Unix seconds. It names an exact
// tool or agent, never a pattern, and carries a short code for the reason, not
// attacker text.
type Warning struct {
	ID        string `json:"id"`
	IssuedAt  int64  `json:"issued_at"`
	ExpiresAt int64  `json:"expires_at"`
	Kind      string `json:"kind"`
	Subject   string `json:"subject"`
	Reason    string `json:"reason"`
}

// Envelope is one line of the feed. Payload is base64 of the exact bytes that
// were signed, so nothing is re-encoded before the check.
type Envelope struct {
	KID     string `json:"kid"`
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// Sign builds an envelope. The publisher tool and the tests use it.
func Sign(priv ed25519.PrivateKey, kid string, w Warning) ([]byte, error) {
	p, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{
		KID:     kid,
		Payload: base64.StdEncoding.EncodeToString(p),
		Sig:     base64.StdEncoding.EncodeToString(ed25519.Sign(priv, p)),
	})
}

// Key is one pinned publisher.
type Key struct {
	ID         string
	Public     ed25519.PublicKey
	MaxTTL     time.Duration
	MaxPerHour int
}

type keyringFile struct {
	Keys []struct {
		KID           string `json:"kid"`
		PublicKey     string `json:"public_key"`
		MaxTTLSeconds int    `json:"max_ttl_seconds"`
		MaxPerHour    int    `json:"max_per_hour"`
	} `json:"keys"`
}

// ParseKeyring reads the pinned keys. It is strict: unknown fields, a bad key
// length, a duplicate id, or a TTL above the absolute cap is an error, and an
// error means no keys are trusted, never some.
func ParseKeyring(data []byte) ([]Key, error) {
	if len(data) > maxKeyringBytes {
		return nil, errors.New("keyring too large")
	}
	var f keyringFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data in keyring")
	}
	if len(f.Keys) > maxKeys {
		return nil, errors.New("too many keys")
	}
	seen := map[string]bool{}
	var out []Key
	for _, k := range f.Keys {
		if !kidRe.MatchString(k.KID) || seen[k.KID] {
			return nil, errors.New("bad or duplicate kid")
		}
		seen[k.KID] = true
		pub, err := base64.StdEncoding.DecodeString(k.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, errors.New("bad public key for " + k.KID)
		}
		ttl := time.Duration(k.MaxTTLSeconds) * time.Second
		if ttl == 0 {
			ttl = DefaultMaxTTL
		}
		if ttl < 0 || ttl > AbsoluteMaxTTL {
			return nil, errors.New("max_ttl_seconds out of range for " + k.KID)
		}
		per := k.MaxPerHour
		if per == 0 {
			per = DefaultMaxPerHour
		}
		if per < 0 || per > 60 {
			return nil, errors.New("max_per_hour out of range for " + k.KID)
		}
		out = append(out, Key{ID: k.KID, Public: ed25519.PublicKey(pub), MaxTTL: ttl, MaxPerHour: per})
	}
	return out, nil
}

// Config is what a Guard needs. KnownTool and KnownAgent are required, so a
// warning can only name something the proxy already knows.
type Config struct {
	Keys       []Key
	Now        func() time.Time
	KnownTool  func(string) bool
	KnownAgent func(string) bool
	MaxActive  int // 0 means DefaultMaxActive
}

// Outcome is the result of one line.
type Outcome struct {
	ID       string // only set once the payload was readable
	Reason   string
	Accepted bool
}

type subject struct{ kind, name string }

type block struct {
	until time.Time
	kid   string
	id    string
}

// Guard checks warnings and remembers the active blocks.
type Guard struct {
	mu     sync.Mutex
	cfg    Config
	keys   map[string]Key
	seen   map[string]time.Time
	active map[subject]block
	issued map[string][]time.Time
}

// NewGuard returns a Guard. With no keys it accepts nothing.
func NewGuard(cfg Config) (*Guard, error) {
	if cfg.Now == nil || cfg.KnownTool == nil || cfg.KnownAgent == nil {
		return nil, errors.New("guard needs a clock and the known tools and agents")
	}
	if cfg.MaxActive <= 0 {
		cfg.MaxActive = DefaultMaxActive
	}
	g := &Guard{cfg: cfg, seen: map[string]time.Time{}, active: map[subject]block{}, issued: map[string][]time.Time{}}
	g.setKeys(cfg.Keys)
	return g, nil
}

func (g *Guard) setKeys(keys []Key) {
	g.keys = map[string]Key{}
	for _, k := range keys {
		g.keys[k.ID] = k
	}
}

// SetKeys replaces the pinned keys. Blocks that came from a key that is gone
// are dropped: removing a key from the file revokes what it did.
func (g *Guard) SetKeys(keys []Key) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.setKeys(keys)
	for s, b := range g.active {
		if _, ok := g.keys[b.kid]; !ok {
			delete(g.active, s)
		}
	}
}

// Apply checks one feed line and, if it passes, starts or extends a block.
func (g *Guard) Apply(line []byte) Outcome {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.cfg.Now()
	g.prune(now)
	if len(line) == 0 || len(line) > MaxLineBytes {
		return Outcome{Reason: ReasonBadEnvelope}
	}
	var env Envelope
	if strictJSON(line, &env) != nil || env.KID == "" || env.Payload == "" || env.Sig == "" {
		return Outcome{Reason: ReasonBadEnvelope}
	}
	key, ok := g.keys[env.KID]
	if !ok {
		return Outcome{Reason: ReasonUnknownKey}
	}
	payload, err1 := base64.StdEncoding.DecodeString(env.Payload)
	sig, err2 := base64.StdEncoding.DecodeString(env.Sig)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key.Public, payload, sig) {
		return Outcome{Reason: ReasonBadSignature}
	}
	// From here the key holder said it, so the payload is checked as data.
	var w Warning
	if strictJSON(payload, &w) != nil || !idRe.MatchString(w.ID) || !reasonRe.MatchString(w.Reason) ||
		!subjectRe.MatchString(w.Subject) || (w.Kind != KindTool && w.Kind != KindAgent) {
		return Outcome{Reason: ReasonBadPayload}
	}
	out := Outcome{ID: w.ID}
	issued, expires := time.Unix(w.IssuedAt, 0), time.Unix(w.ExpiresAt, 0)
	switch {
	case !expires.After(issued) || w.IssuedAt <= 0:
		out.Reason = ReasonBadPayload
	case !expires.After(now):
		out.Reason = ReasonExpired
	case issued.After(now.Add(Skew)):
		out.Reason = ReasonNotYetValid
	case expires.Sub(issued) > key.MaxTTL || expires.Sub(issued) > AbsoluteMaxTTL:
		out.Reason = ReasonTTLTooLong
	case g.seen[w.ID] != (time.Time{}):
		out.Reason = ReasonReplay
	case !g.known(w.Kind, w.Subject):
		out.Reason = ReasonUnknownSubject
	}
	if out.Reason != "" {
		return out
	}
	s := subject{w.Kind, w.Subject}
	cur, extending := g.active[s]
	if !extending && len(g.active) >= g.cfg.MaxActive {
		out.Reason = ReasonTooManyActive
		return out
	}
	recent := g.issued[key.ID][:0:0]
	for _, t := range g.issued[key.ID] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= key.MaxPerHour {
		g.issued[key.ID] = recent
		out.Reason = ReasonKeyRateLimited
		return out
	}
	if len(g.seen) >= maxSeen {
		out.Reason = ReasonTooManyActive
		return out
	}
	g.issued[key.ID] = append(recent, now)
	g.seen[w.ID] = expires.Add(Skew)
	until := expires
	if extending && cur.until.After(until) {
		until = cur.until
	}
	g.active[s] = block{until: until, kid: key.ID, id: w.ID}
	out.Reason, out.Accepted = ReasonAccepted, true
	return out
}

func (g *Guard) known(kind, name string) bool {
	if kind == KindTool {
		return g.cfg.KnownTool(name)
	}
	return g.cfg.KnownAgent(name)
}

func (g *Guard) prune(now time.Time) {
	for id, t := range g.seen {
		if !t.After(now) {
			delete(g.seen, id)
		}
	}
	for s, b := range g.active {
		if !b.until.After(now) {
			delete(g.active, s)
		}
	}
}

// Active reports whether a block covers this call, and the warning id.
func (g *Guard) Active(agent, tool string) (string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.prune(g.cfg.Now())
	if b, ok := g.active[subject{KindTool, tool}]; ok {
		return b.id, true
	}
	if b, ok := g.active[subject{KindAgent, agent}]; ok {
		return b.id, true
	}
	return "", false
}

func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}
