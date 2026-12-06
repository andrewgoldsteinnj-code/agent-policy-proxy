package auth_test

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth/authtest"
	"github.com/golang-jwt/jwt/v5"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

type fixture struct {
	iss *authtest.TestIssuer
	v   *auth.Verifier
	now time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{now: t0}
	iss, err := authtest.NewTestIssuer(func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	f.iss = iss
	if f.v, err = iss.Verifier(); err != nil {
		t.Fatal(err)
	}
	return f
}

func reason(err error) string {
	if err == nil {
		return "no error"
	}
	var ae *auth.Error
	if errors.As(err, &ae) {
		return ae.Reason
	}
	return "not an *auth.Error: " + err.Error()
}

func mustSign(t *testing.T, iss *authtest.TestIssuer, c jwt.MapClaims) string {
	t.Helper()
	s, err := iss.Sign(c)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestValidToken(t *testing.T) {
	f := newFixture(t)
	tok, err := f.iss.Mint("researcher", "tools:read")
	if err != nil {
		t.Fatal(err)
	}
	id, err := f.v.Verify(tok)
	if err != nil {
		t.Fatal(err)
	}
	if id.Agent != "researcher" || !id.HasScope("tools:read") || id.HasScope("tools:publish") {
		t.Fatalf("identity %+v", id)
	}
}

func TestExpiryUsesInjectedClockWithNoLeeway(t *testing.T) {
	f := newFixture(t)
	tok, _ := f.iss.Mint("researcher", "tools:read")
	f.now = t0.Add(5*time.Minute - time.Second)
	if _, err := f.v.Verify(tok); err != nil {
		t.Fatalf("one second before exp: %v", err)
	}
	f.now = t0.Add(5 * time.Minute)
	if got := reason(mustFail(t, f.v, tok)); got != auth.ReasonTokenExpired {
		t.Fatalf("at exp: %s", got)
	}
}

func mustFail(t *testing.T, v *auth.Verifier, tok string) error {
	t.Helper()
	_, err := v.Verify(tok)
	if err == nil {
		t.Fatal("token accepted")
	}
	return err
}

// The attack table: each token must be refused with the lab's reason.
func TestRefusedTokens(t *testing.T) {
	f := newFixture(t)
	other, err := authtest.NewTestIssuer(func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	pubDER, _ := x509.MarshalPKIXPublicKey(&f.iss.Key.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	with := func(edit func(jwt.MapClaims)) string {
		c := f.iss.Claims("researcher", "tools:read")
		edit(c)
		return mustSign(t, f.iss, c)
	}

	hsConfusion := func() string {
		tk := jwt.NewWithClaims(jwt.SigningMethodHS256, f.iss.Claims("writer", "tools:publish"))
		tk.Header["kid"] = f.iss.Kid
		s, err := tk.SignedString(pubPEM)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}()
	none := func() string {
		tk := jwt.NewWithClaims(jwt.SigningMethodNone, f.iss.Claims("writer", "tools:publish"))
		tk.Header["kid"] = f.iss.Kid
		s, err := tk.SignedString(jwt.UnsafeAllowNoneSignatureType)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}()
	foreign := func() string {
		c := f.iss.Claims("writer", "tools:publish")
		tk := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
		tk.Header["kid"] = f.iss.Kid // claims our kid, signed by another key
		s, _ := tk.SignedString(other.Key)
		return s
	}()
	unknownKid := func() string {
		s, _ := other.Mint("writer", "tools:publish")
		return s
	}()
	good, _ := f.iss.Mint("researcher", "tools:read")
	parts := strings.Split(good, ".")
	tamperedPayload := func() string {
		c := f.iss.Claims("writer", "tools:publish")
		b, _ := json.Marshal(c)
		return parts[0] + "." + base64.RawURLEncoding.EncodeToString(b) + "." + parts[2]
	}()

	cases := []struct {
		name, token, want string
	}{
		{"empty", "", auth.ReasonMissingToken},
		{"garbage", "not-a-jwt", auth.ReasonInvalidToken},
		{"alg none", none, auth.ReasonInvalidToken},
		{"HS256 with the public key as secret", hsConfusion, auth.ReasonInvalidToken},
		{"signed by another key under our kid", foreign, auth.ReasonInvalidSignature},
		{"unknown kid", unknownKid, auth.ReasonInvalidSignature},
		{"payload swapped, signature kept", tamperedPayload, auth.ReasonInvalidSignature},
		{"signature stripped", parts[0] + "." + parts[1] + ".", auth.ReasonInvalidSignature},
		{"wrong issuer", with(func(c jwt.MapClaims) { c["iss"] = "http://evil.example" }), auth.ReasonWrongIssuer},
		{"wrong audience", with(func(c jwt.MapClaims) { c["aud"] = "some-other-service" }), auth.ReasonWrongAudience},
		{"expired", with(func(c jwt.MapClaims) { c["exp"] = t0.Add(-time.Second).Unix() }), auth.ReasonTokenExpired},
		{"no exp", with(func(c jwt.MapClaims) { delete(c, "exp") }), auth.ReasonInvalidToken},
		{"no iat", with(func(c jwt.MapClaims) { delete(c, "iat") }), auth.ReasonInvalidToken},
		{"iat in the future", with(func(c jwt.MapClaims) { c["iat"] = t0.Add(time.Minute).Unix() }), auth.ReasonInvalidToken},
		{"nbf in the future", with(func(c jwt.MapClaims) { c["nbf"] = t0.Add(time.Minute).Unix() }), auth.ReasonInvalidToken},
		{"no sub", with(func(c jwt.MapClaims) { delete(c, "sub") }), auth.ReasonInvalidToken},
		{"sub not a string", with(func(c jwt.MapClaims) { c["sub"] = 7 }), auth.ReasonInvalidToken},
		{"scope not a string", with(func(c jwt.MapClaims) { c["scope"] = []string{"tools:publish"} }), auth.ReasonInvalidToken},
		{"exp not a number", with(func(c jwt.MapClaims) { c["exp"] = "tomorrow" }), auth.ReasonInvalidToken},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := reason(mustFail(t, f.v, tc.token)); got != tc.want {
				t.Fatalf("reason %s, want %s", got, tc.want)
			}
		})
	}
}

func TestTokenFromHeader(t *testing.T) {
	ok := map[string]string{"Bearer abc": "abc", "bearer  abc ": "abc", "BEARER abc": "abc"}
	for in, want := range ok {
		got, err := auth.TokenFromHeader([]string{in})
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", in, got, err)
		}
	}
	bad := map[string][]string{
		auth.ReasonMissingToken: {"", "Basic abc", "Bearer", "Bearer   ", "abc"},
	}
	for want, ins := range bad {
		for _, in := range ins {
			if _, err := auth.TokenFromHeader([]string{in}); reason(err) != want {
				t.Errorf("%q: %v", in, err)
			}
		}
	}
	if _, err := auth.TokenFromHeader(nil); reason(err) != auth.ReasonMissingToken {
		t.Errorf("none: %v", err)
	}
	if _, err := auth.TokenFromHeader([]string{"Bearer a", "Bearer b"}); reason(err) != auth.ReasonInvalidToken {
		t.Errorf("two headers: %v", err)
	}
}

func TestParseJWKSRefusesBadKeys(t *testing.T) {
	f := newFixture(t)
	var doc struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(f.iss.JWKS(), &doc); err != nil {
		t.Fatal(err)
	}
	base := doc.Keys[0]
	edit := func(e func(map[string]any)) []byte {
		k := map[string]any{}
		for key, v := range base {
			k[key] = v
		}
		e(k)
		b, _ := json.Marshal(map[string]any{"keys": []any{k}})
		return b
	}
	small, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "kid": "small", "n": base64.RawURLEncoding.EncodeToString(make([]byte, 64)), "e": "AQAB"}}})
	twice, _ := json.Marshal(map[string]any{"keys": []any{base, base}})
	cases := map[string][]byte{
		"not json":       []byte("{"),
		"no keys":        []byte(`{"keys":[]}`),
		"private part d": edit(func(k map[string]any) { k["d"] = "AQAB" }),
		"EC key":         edit(func(k map[string]any) { k["kty"] = "EC" }),
		"alg HS256":      edit(func(k map[string]any) { k["alg"] = "HS256" }),
		"use enc":        edit(func(k map[string]any) { k["use"] = "enc" }),
		"no kid":         edit(func(k map[string]any) { delete(k, "kid") }),
		"no n":           edit(func(k map[string]any) { delete(k, "n") }),
		"even exponent":  edit(func(k map[string]any) { k["e"] = "Ag" }),
		"512-bit key":    small,
		"kid repeated":   twice,
	}
	for name, data := range cases {
		if _, err := auth.ParseJWKS(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := auth.ParseJWKS(f.iss.JWKS()); err != nil {
		t.Fatalf("good JWKS refused: %v", err)
	}
}

func TestNewVerifierNeedsSettings(t *testing.T) {
	f := newFixture(t)
	keys, _ := auth.ParseJWKS(f.iss.JWKS())
	for _, c := range [][2]string{{"", "a"}, {"i", ""}} {
		if _, err := auth.NewVerifier(keys, c[0], c[1], nil); err == nil {
			t.Errorf("accepted %q %q", c[0], c[1])
		}
	}
	if _, err := auth.NewVerifier(nil, "i", "a", nil); err == nil {
		t.Error("accepted no keys")
	}
}
