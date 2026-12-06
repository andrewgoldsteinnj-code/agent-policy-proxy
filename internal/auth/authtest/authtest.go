// Package authtest mints sample tokens for tests and the local demo.
package authtest

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"time"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth"
	"github.com/golang-jwt/jwt/v5"
)

// TestIssuer mints sample tokens with a key generated in memory. It exists
// for tests and the local demo only; nothing it makes is a real credential.
type TestIssuer struct {
	Key      *rsa.PrivateKey
	Kid      string
	Issuer   string
	Audience string
	Now      func() time.Time
}

// NewTestIssuer generates a fresh 2048-bit key.
func NewTestIssuer(now func() time.Time) (*TestIssuer, error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	kid := make([]byte, 6)
	if _, err := rand.Read(kid); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	return &TestIssuer{Key: k, Kid: base64.RawURLEncoding.EncodeToString(kid),
		Issuer: auth.SampleIssuer, Audience: auth.SampleAudience, Now: now}, nil
}

// Claims returns the claims the lab's issuer would set for agent and scopes.
func (ti *TestIssuer) Claims(agent string, scopes ...string) jwt.MapClaims {
	now := ti.Now()
	return jwt.MapClaims{
		"iss":   ti.Issuer,
		"sub":   agent,
		"aud":   ti.Audience,
		"iat":   now.Unix(),
		"exp":   now.Add(5 * time.Minute).Unix(),
		"scope": strings.Join(scopes, " "),
	}
}

// Sign signs claims with RS256 and the issuer's kid.
func (ti *TestIssuer) Sign(c jwt.MapClaims) (string, error) {
	t := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	t.Header["kid"] = ti.Kid
	return t.SignedString(ti.Key)
}

// Mint returns a valid sample token for agent with scopes.
func (ti *TestIssuer) Mint(agent string, scopes ...string) (string, error) {
	return ti.Sign(ti.Claims(agent, scopes...))
}

// JWKS returns the public key as a JWKS document.
func (ti *TestIssuer) JWKS() []byte {
	b, _ := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": ti.Kid, "use": "sig", "alg": auth.Algorithm,
		"n": base64.RawURLEncoding.EncodeToString(ti.Key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(ti.Key.E)).Bytes()),
	}}})
	return b
}

// Verifier returns a Verifier that trusts this issuer.
func (ti *TestIssuer) Verifier() (*auth.Verifier, error) {
	keys, err := auth.ParseJWKS(ti.JWKS())
	if err != nil {
		return nil, err
	}
	return auth.NewVerifier(keys, ti.Issuer, ti.Audience, ti.Now)
}
