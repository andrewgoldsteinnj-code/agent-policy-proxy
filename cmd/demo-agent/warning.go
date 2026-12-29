package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/warning"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// runWarning plays a simulated detector and a researcher against a proxy
// started with -warnings, -warnings-keys and -warnings-mode block. The
// detector is this script: nothing here watches a real attack.
func runWarning(proxyAddr, issuerURL, feedPath, privPath, kid string) int {
	if feedPath == "" || privPath == "" {
		log.Print("the warning scenario needs -warn-feed (the file the proxy reads) and -warn-private (from `warn keygen`)")
		return 2
	}
	raw, err := os.ReadFile(privPath)
	if err != nil {
		log.Print(err)
		return 2
	}
	sk, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(sk) != ed25519.PrivateKeySize {
		log.Print("bad private key file")
		return 2
	}
	_, stranger, _ := ed25519.GenerateKey(rand.Reader) // made now, pinned nowhere
	tok, err := fetchToken(issuerURL, "researcher")
	if err != nil {
		log.Printf("token for researcher: %v", err)
		return 2
	}
	conn, err := grpc.NewClient(proxyAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Print(err)
		return 2
	}
	defer conn.Close()
	client := toolcallv1.NewToolServiceClient(conn)

	n := 0
	publish := func(key ed25519.PrivateKey, subject string, ttl time.Duration) error {
		n++
		now := time.Now()
		line, err := warning.Sign(key, kid, warning.Warning{
			ID: fmt.Sprintf("demo-%d-%d", now.Unix(), n), IssuedAt: now.Unix(), ExpiresAt: now.Add(ttl).Unix(),
			Kind: warning.KindTool, Subject: subject, Reason: "sample_attack_pattern",
		})
		if err != nil {
			return err
		}
		f, err := os.OpenFile(feedPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(append(line, '\n'))
		return err
	}
	read := func(tool string, a map[string]any) (codes.Code, string) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
		args, _ := structpb.NewStruct(a)
		_, err := client.CallTool(ctx, &toolcallv1.CallToolRequest{Name: tool, Arguments: args}, grpc.WaitForReady(true))
		st := status.Convert(err)
		return st.Code(), st.Message()
	}
	doc := map[string]any{"id": "release_notes"}
	search := map[string]any{"query": "release"}

	type step struct {
		label string
		do    func() error
		tool  string
		args  map[string]any
		want  string // "" allowed, else the deny reason
	}
	steps := []step{
		{"normal read before any warning", nil, "read_doc", doc, ""},
		{"detector warns about read_doc for 4s", func() error { return publish(sk, "read_doc", 4*time.Second) }, "read_doc", doc, "warning_blocked"},
		{"a tool the warning did not name", nil, "search_docs", search, ""},
		{"forged: signed by a key nobody pinned", func() error { return publish(stranger, "search_docs", time.Minute) }, "search_docs", search, ""},
		{"too long: 50 minutes, key allows 10", func() error { return publish(sk, "search_docs", 50*time.Minute) }, "search_docs", search, ""},
		{"wait for the 4s warning to end", func() error { time.Sleep(4500 * time.Millisecond); return nil }, "read_doc", doc, ""},
	}
	failed := 0
	for _, s := range steps {
		if s.do != nil {
			if err := s.do(); err != nil {
				log.Printf("%s: %v", s.label, err)
				return 2
			}
		}
		code, msg := read(s.tool, s.args)
		ok := (s.want == "" && code == codes.OK) || (s.want != "" && code == codes.PermissionDenied && msg == s.want)
		mark, got := "PASS", "allowed"
		if code != codes.OK {
			got = "denied " + msg
		}
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s  %-42s %-12s -> %s\n", mark, s.label, s.tool, got)
	}
	fmt.Println("\nThe detector here is this script, a stand-in. No real attack was watched. See the proxy's audit log: each warning, accepted or refused, has its own line.")
	if failed > 0 {
		fmt.Printf("%d step(s) did not get the expected result\n", failed)
		return 1
	}
	fmt.Println("all steps got the expected result")
	return 0
}
