// Package auth checks agent tokens: RS256 JWTs signed by a key in a JWKS,
// from the expected issuer, for the expected audience, and not expired.
//
// It mirrors the Identity Lab's toolserver/auth.py, deny reasons included,
// so both gates log the same words for the same failure.
package auth

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Algorithm is the only signing algorithm accepted (Identity Lab D1).
const Algorithm = "RS256"

// Deny reasons. They match the Identity Lab's AuthError reasons.
const (
	ReasonMissingToken     = "missing_token"
	ReasonInvalidSignature = "invalid_signature"
	ReasonWrongIssuer      = "wrong_issuer"
	ReasonWrongAudience    = "wrong_audience"
	ReasonTokenExpired     = "token_expired"
	ReasonInvalidToken     = "invalid_token"
)

// Error is an auth failure with a short, stable reason for the audit log.
// Detail is for logs on the proxy side only and is never sent to the agent.
type Error struct {
	Reason string
	Detail string
}

func (e *Error) Error() string { return e.Reason + ": " + e.Detail }

func fail(reason, format string, a ...any) *Error {
	return &Error{Reason: reason, Detail: fmt.Sprintf(format, a...)}
}

// Identity is what a verified token says about the caller.
type Identity struct {
	Agent  string
	Scopes []string
}

// HasScope reports whether scope is one of the token's scopes.
func (id Identity) HasScope(scope string) bool {
	for _, s := range id.Scopes {
		if s == scope {
			return true
		}
	}
	return false
}

// MinRSABits is the smallest RSA key the JWKS may hold.
const MinRSABits = 2048

// ParseJWKS reads a JWKS document and returns its RSA public keys by kid.
// It refuses the whole document if any key is not a usable RSA public key,
// carries private parts, is for another algorithm, or repeats a kid.
func ParseJWKS(data []byte) (map[string]*rsa.PublicKey, error) {
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	if len(doc.Keys) == 0 {
		return nil, errors.New("jwks: no keys")
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for i, k := range doc.Keys {
		kid, _ := k["kid"].(string)
		if kid == "" {
			return nil, fmt.Errorf("jwks: key %d has no kid", i)
		}
		if _, dup := keys[kid]; dup {
			return nil, fmt.Errorf("jwks: kid %q repeated", kid)
		}
		if kty, _ := k["kty"].(string); kty != "RSA" {
			return nil, fmt.Errorf("jwks: key %q is not RSA", kid)
		}
		for _, private := range []string{"d", "p", "q", "dp", "dq", "qi"} {
			if _, ok := k[private]; ok {
				return nil, fmt.Errorf("jwks: key %q has private parts", kid)
			}
		}
		if alg, ok := k["alg"]; ok && alg != Algorithm {
			return nil, fmt.Errorf("jwks: key %q is for alg %v", kid, alg)
		}
		if use, ok := k["use"]; ok && use != "sig" {
			return nil, fmt.Errorf("jwks: key %q has use %v", kid, use)
		}
		n, err := b64Int(k["n"])
		if err != nil {
			return nil, fmt.Errorf("jwks: key %q n: %w", kid, err)
		}
		e, err := b64Int(k["e"])
		if err != nil {
			return nil, fmt.Errorf("jwks: key %q e: %w", kid, err)
		}
		if n.BitLen() < MinRSABits {
			return nil, fmt.Errorf("jwks: key %q is %d bits, under %d", kid, n.BitLen(), MinRSABits)
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
			return nil, fmt.Errorf("jwks: key %q has a bad exponent", kid)
		}
		keys[kid] = &rsa.PublicKey{N: n, E: int(e.Int64())}
	}
	return keys, nil
}

func b64Int(v any) (*big.Int, error) {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil, errors.New("missing")
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(b), nil
}

// Verifier checks tokens against a fixed key set, issuer and audience.
type Verifier struct {
	keys     map[string]*rsa.PublicKey
	issuer   string
	audience string
	now      func() time.Time
}

// NewVerifier returns a Verifier. now may be nil for the wall clock; tests
// pass their own so expiry can be checked without sleeping (Identity Lab D5).
func NewVerifier(keys map[string]*rsa.PublicKey, issuer, audience string, now func() time.Time) (*Verifier, error) {
	if len(keys) == 0 || issuer == "" || audience == "" {
		return nil, errors.New("verifier needs keys, an issuer and an audience")
	}
	if now == nil {
		now = time.Now
	}
	return &Verifier{keys: keys, issuer: issuer, audience: audience, now: now}, nil
}

// claims are the fields the lab's issuer sets. Validate adds the checks the
// library leaves optional.
type claims struct {
	jwt.RegisteredClaims
	Scope *string `json:"scope,omitempty"`
}

func (c claims) Validate() error {
	if c.IssuedAt == nil {
		return fmt.Errorf("%w: iat", jwt.ErrTokenRequiredClaimMissing)
	}
	if c.Subject == "" {
		return fmt.Errorf("%w: sub", jwt.ErrTokenRequiredClaimMissing)
	}
	return nil
}

// TokenFromHeader returns the token from `authorization` metadata values.
// Exactly one value of the form "Bearer <token>" is accepted.
func TokenFromHeader(values []string) (string, error) {
	if len(values) == 0 {
		return "", fail(ReasonMissingToken, "no authorization header")
	}
	if len(values) > 1 {
		return "", fail(ReasonInvalidToken, "more than one authorization header")
	}
	scheme, value, _ := strings.Cut(strings.TrimSpace(values[0]), " ")
	value = strings.TrimSpace(value)
	if !strings.EqualFold(scheme, "bearer") || value == "" {
		return "", fail(ReasonMissingToken, "authorization header is not a Bearer token")
	}
	return value, nil
}

// Verify checks token and returns who it is for, or an *Error.
func (v *Verifier) Verify(token string) (Identity, error) {
	if token == "" {
		return Identity{}, fail(ReasonMissingToken, "no token")
	}
	var c claims
	parsed, err := jwt.ParseWithClaims(token, &c, v.keyFor,
		jwt.WithValidMethods([]string{Algorithm}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(0),
		jwt.WithTimeFunc(v.now),
		jwt.WithStrictDecoding(),
	)
	if err != nil {
		// The library reports a disallowed algorithm as a bad signature. The
		// lab logs it as invalid_token, so check the header's alg first.
		if parsed != nil && parsed.Method != nil && parsed.Method.Alg() != Algorithm {
			return Identity{}, fail(ReasonInvalidToken, "unsupported alg %q", parsed.Method.Alg())
		}
		return Identity{}, classify(err)
	}
	if c.Scope == nil {
		return Identity{Agent: c.Subject}, nil
	}
	return Identity{Agent: c.Subject, Scopes: strings.Fields(*c.Scope)}, nil
}

func (v *Verifier) keyFor(t *jwt.Token) (any, error) {
	// WithValidMethods already refuses other algorithms; this is a second check
	// so a change to the parser options can't quietly open HS256 or none.
	if t.Method.Alg() != Algorithm {
		return nil, fail(ReasonInvalidToken, "unsupported alg %q", t.Method.Alg())
	}
	kid, _ := t.Header["kid"].(string)
	key, ok := v.keys[kid]
	if kid == "" || !ok {
		return nil, fail(ReasonInvalidSignature, "token not signed by a known key")
	}
	return key, nil
}

// classify maps a library error to one deny reason. Order matters when the
// library joins several claim errors: the most basic failure wins.
func classify(err error) *Error {
	var ae *Error
	if errors.As(err, &ae) {
		return ae
	}
	switch {
	case errors.Is(err, jwt.ErrTokenMalformed),
		errors.Is(err, jwt.ErrTokenSignatureInvalid) && errors.Is(err, jwt.ErrTokenUnverifiable):
		return fail(ReasonInvalidToken, "malformed token")
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		return fail(ReasonInvalidToken, "unverifiable token: %v", err)
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return fail(ReasonInvalidSignature, "signature check failed")
	case errors.Is(err, jwt.ErrTokenRequiredClaimMissing), errors.Is(err, jwt.ErrInvalidType):
		return fail(ReasonInvalidToken, "%v", err)
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return fail(ReasonWrongIssuer, "token is from an unexpected issuer")
	case errors.Is(err, jwt.ErrTokenInvalidAudience):
		return fail(ReasonWrongAudience, "token is not for this audience")
	case errors.Is(err, jwt.ErrTokenExpired):
		return fail(ReasonTokenExpired, "token has expired")
	case errors.Is(err, jwt.ErrTokenUsedBeforeIssued):
		return fail(ReasonInvalidToken, "token issued in the future")
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return fail(ReasonInvalidToken, "token not valid yet (nbf)")
	}
	return fail(ReasonInvalidToken, "%v", err)
}

// Sample issuer and audience: the Identity Lab's defaults, used as the
// proxy's flag defaults so it works with the lab's issuer out of the box.
const (
	SampleIssuer   = "http://localhost:8001"
	SampleAudience = "agent-identity-lab-toolserver"
)
