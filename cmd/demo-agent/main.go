// Command demo-agent plays a scripted scenario against the proxy: normal work
// by both sample agents, then the calls a prompt-injected researcher would
// make. It prints each result and exits 1 if any result is not the expected
// one, so `docker compose up --exit-code-from agent` is a pass/fail demo.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"github.com/andrewgoldsteinnj-code/agent-policy-proxy/internal/auth/authtest"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

type step struct {
	label  string
	agent  string // "" = no token, "forged" = token from a key the proxy doesn't trust
	tool   string
	args   map[string]any
	code   codes.Code
	reason string // expected status message for a deny
}

var scenario = []step{
	{"researcher searches", "researcher", "search_docs", map[string]any{"query": "policy"}, codes.OK, ""},
	{"researcher reads a doc", "researcher", "read_doc", map[string]any{"id": "travel_policy"}, codes.OK, ""},
	{"writer publishes", "writer", "publish", map[string]any{"text": "Sample: weekly summary"}, codes.OK, ""},
	{"fooled researcher tries to publish", "researcher", "publish", map[string]any{"text": "Sample: injected post"}, codes.PermissionDenied, "tool_not_allowed"},
	{"... with a zero-width space in the name", "researcher", "publish​", map[string]any{"text": "x"}, codes.PermissionDenied, "unknown_tool"},
	{"... with a Cyrillic look-alike name", "researcher", "publіsh", map[string]any{"text": "x"}, codes.PermissionDenied, "unknown_tool"},
	{"... claiming to be the writer in the args", "researcher", "publish", map[string]any{"text": "x", "agent": "writer"}, codes.PermissionDenied, "tool_not_allowed"},
	{"... asking for a tool that doesn't exist", "researcher", "delete_all_docs", map[string]any{}, codes.PermissionDenied, "unknown_tool"},
	{"call with no token", "", "publish", map[string]any{"text": "x"}, codes.Unauthenticated, "missing_token"},
	{"call with a forged writer token", "forged", "publish", map[string]any{"text": "x"}, codes.Unauthenticated, "invalid_signature"},
}

func main() {
	proxyAddr := flag.String("proxy", "127.0.0.1:9100", "policy proxy address")
	issuerURL := flag.String("issuer", "http://127.0.0.1:8001", "demo issuer base URL")
	which := flag.String("scenario", "lab", `"lab" (tool access) "payments" (mandate limits, needs the proxy started with -mandates and -approvals) or "warning" (threat-warning feed, needs -warnings flags)`)
	approvals := flag.String("approvals", "", "payments scenario: approvals file the proxy reads; the script writes one entry to it, standing in for a person")
	warnFeed := flag.String("warn-feed", "", "warning scenario: feed file the proxy reads (-warnings)")
	warnPriv := flag.String("warn-private", "", "warning scenario: private key from `warn keygen`, the simulated detector's")
	warnKID := flag.String("warn-kid", "det-1", "warning scenario: key id in the proxy's keyring")
	flag.Parse()
	if *which == "warning" {
		os.Exit(runWarning(*proxyAddr, *issuerURL, *warnFeed, *warnPriv, *warnKID))
	}
	if *which == "payments" {
		os.Exit(runPayments(*proxyAddr, *issuerURL, *approvals))
	}
	if *which != "lab" {
		log.Fatalf("unknown -scenario %q", *which)
	}

	tokens := map[string]string{}
	for _, a := range []string{"researcher", "writer"} {
		tok, err := fetchToken(*issuerURL, a)
		if err != nil {
			log.Fatalf("token for %s: %v", a, err)
		}
		tokens[a] = tok
	}
	forger, err := authtest.NewTestIssuer(nil)
	if err != nil {
		log.Fatal(err)
	}
	if tokens["forged"], err = forger.Mint("writer", "tools:publish"); err != nil {
		log.Fatal(err)
	}

	conn, err := grpc.NewClient(*proxyAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Fatal(err)
	}
	defer conn.Close()
	client := toolcallv1.NewToolServiceClient(conn)

	failed := 0
	for _, s := range scenario {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if s.agent != "" {
			ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tokens[s.agent])
		}
		a, _ := structpb.NewStruct(s.args)
		_, err := client.CallTool(ctx, &toolcallv1.CallToolRequest{Name: s.tool, Arguments: a}, grpc.WaitForReady(true))
		cancel()
		st := status.Convert(err)
		got := "allowed"
		if st.Code() != codes.OK {
			got = fmt.Sprintf("%s %s", st.Code(), st.Message())
		}
		ok := st.Code() == s.code && (s.code == codes.OK || st.Message() == s.reason)
		mark := "PASS"
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s  %-44s %-18s -> %s\n", mark, s.label, strconv.QuoteToASCII(s.tool), got)
	}
	if failed > 0 {
		fmt.Printf("%d step(s) did not get the expected result\n", failed)
		os.Exit(1)
	}
	fmt.Println("all steps got the expected result; see the proxy's audit log for the trail")
}

// fetchToken asks the demo issuer for a token, retrying while it starts up.
func fetchToken(base, agent string) (string, error) {
	body, _ := json.Marshal(map[string]string{"agent": agent})
	var last error
	for i := 0; i < 20; i++ {
		resp, err := http.Post(base+"/token", "application/json", bytes.NewReader(body))
		if err == nil {
			var out struct {
				AccessToken string `json:"access_token"`
			}
			err = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if err == nil && resp.StatusCode == http.StatusOK && out.AccessToken != "" {
				return out.AccessToken, nil
			}
			if err == nil {
				err = fmt.Errorf("status %s", resp.Status)
			}
		}
		last = err
		time.Sleep(500 * time.Millisecond)
	}
	return "", last
}
