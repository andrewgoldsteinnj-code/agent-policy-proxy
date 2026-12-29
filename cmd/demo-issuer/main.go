// Command demo-issuer is a DEV-ONLY token issuer ("simulated OIDC") for the
// local demo. It makes a fresh key in memory at startup and serves the same
// two routes as the Identity Lab's issuer:
//
//	GET  /.well-known/jwks.json   public signing key
//	POST /token {"agent": "..."}  sample token for a known sample agent
//
// Anyone who can reach it can get a token for any sample agent, so it binds
// to 127.0.0.1 by default. It is not an identity provider.
package main

import (
	"encoding/json"
	"flag"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth/authtest"
)

// agentScopes matches the Identity Lab's issuer/agents.py.
var agentScopes = map[string][]string{
	"researcher": {"tools:read"},
	"writer":     {"tools:publish"},
	"buyer":      {"tools:read", "payments:spend"}, // used only when the proxy runs with -mandates
}

func main() {
	addr := flag.String("listen", "127.0.0.1:8001", "address to serve on")
	issuerURL := flag.String("issuer-url", "http://localhost:8001", "iss claim in minted tokens")
	flag.Parse()

	iss, err := authtest.NewTestIssuer(nil)
	if err != nil {
		log.Fatal(err)
	}
	iss.Issuer = *issuerURL
	jwks := iss.JWKS()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Agent string `json:"agent"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil {
			http.Error(w, `{"error": "invalid_request"}`, http.StatusBadRequest)
			return
		}
		scopes, ok := agentScopes[body.Agent]
		if !ok {
			http.Error(w, `{"error": "invalid_request", "detail": "unknown agent"}`, http.StatusBadRequest)
			return
		}
		tok, err := iss.Mint(body.Agent, scopes...)
		if err != nil {
			http.Error(w, `{"error": "server_error"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": 300})
	})

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("DEV-ONLY simulated issuer on %s (iss=%s, kid=%s). Not a real identity provider.", *addr, iss.Issuer, iss.Kid)
	log.Fatal(srv.ListenAndServe())
}
