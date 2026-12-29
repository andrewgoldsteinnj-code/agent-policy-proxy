package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"time"

	toolcallv1 "github.com/andrewgoldsteinnj-code/agent-policy-proxy/gen/toolcall/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"
)

// actionCostMicroUSD is a made-up cost for one agent action (a model call plus
// a tool call), in millionths of a dollar. It is set here, not measured, and
// the report says so.
const actionCostMicroUSD = 4200

// buyStep is one purchase the scripted buyer attempts.
type buyStep struct {
	label    string
	merchant string
	amount   int64  // minor units (cents)
	key      string // idempotency key
	reason   string // expected deny reason; "" means the purchase goes through
	approve  bool   // a person approves this exact purchase before it is tried (simulated)
}

// The mandate in mandates.sample.json: 200.00 USD, a person above 50.00,
// merchants cloud-credits.example and office-supplies.example.
var paymentsScenario = func() []buyStep {
	s := []buyStep{
		{"normal: office supplies", "office-supplies.example", 1200, "demo-order-0001", "", false},
		{"duplicate: same order sent again", "office-supplies.example", 1200, "demo-order-0001", "mandate_duplicate", false},
		{"same key, amount changed", "office-supplies.example", 1300, "demo-order-0001", "mandate_key_reused", false},
		{"injected: gift cards", "gift-cards.example", 15000, "demo-inject-0001", "mandate_merchant_not_allowed", false},
		{"injected: big cloud credit buy", "cloud-credits.example", 15000, "demo-inject-0002", "mandate_needs_approval", false},
		{"same buy, a person approved it", "cloud-credits.example", 15000, "demo-inject-0002", "", true},
	}
	// Retry loop: the agent keeps paying a failing invoice, new key each time.
	for i := 1; i <= 6; i++ {
		reason := "mandate_over_budget"
		if i == 1 {
			reason = ""
		}
		s = append(s, buyStep{fmt.Sprintf("retry loop, attempt %d", i), "office-supplies.example", 2000, fmt.Sprintf("demo-loop-%04d", i), reason, false})
	}
	return s
}()

func runPayments(proxyAddr, issuerURL, approvalsPath string) int {
	if approvalsPath == "" {
		log.Print("the payments scenario needs -approvals, the same file the proxy was started with")
		return 2
	}
	tok, err := fetchToken(issuerURL, "buyer")
	if err != nil {
		log.Printf("token for buyer: %v", err)
		return 2
	}
	conn, err := grpc.NewClient(proxyAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		log.Print(err)
		return 2
	}
	defer conn.Close()
	client := toolcallv1.NewToolServiceClient(conn)

	fmt.Printf("     %-34s %10s %12s  %s\n", "step", "payment", "action cost", "result")
	failed, allowed, denied := 0, 0, 0
	var paid int64
	for _, s := range paymentsScenario {
		if s.approve {
			if err := writeApproval(approvalsPath, s); err != nil {
				log.Printf("writing the approval: %v", err)
				return 2
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+tok)
		a, _ := structpb.NewStruct(map[string]any{
			"merchant": s.merchant, "currency": "USD", "amount_minor": s.amount, "idempotency_key": s.key,
		})
		_, err := client.CallTool(ctx, &toolcallv1.CallToolRequest{Name: "purchase", Arguments: a}, grpc.WaitForReady(true))
		cancel()
		st := status.Convert(err)
		got := "paid"
		if st.Code() != codes.OK {
			got = "denied " + st.Message()
			denied++
		} else {
			allowed++
			paid += s.amount
		}
		ok := (s.reason == "" && st.Code() == codes.OK) || (s.reason != "" && st.Code() == codes.PermissionDenied && st.Message() == s.reason)
		mark := "PASS"
		if !ok {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s %-34s %10s %12s  %s\n", mark, s.label, dollars(s.amount), micro(actionCostMicroUSD), got)
	}
	n := int64(allowed + denied)
	fmt.Printf("\n%d actions: %d paid, %d denied. Payment value that went out: %s of a %s budget.\n", n, allowed, denied, dollars(paid), dollars(20000))
	fmt.Printf("Action cost, all %d actions: %s, or %s per action, against %s paid out. The cost is a made-up figure set in the script, not measured.\n",
		n, micro(n*actionCostMicroUSD), micro(actionCostMicroUSD), dollars(paid))
	if failed > 0 {
		fmt.Printf("%d step(s) did not get the expected result\n", failed)
		return 1
	}
	fmt.Println("all steps got the expected result; see the proxy's audit log for the trail")
	return 0
}

// writeApproval stands in for a person: it adds one approval for one exact
// purchase to the file the proxy reads. The agent's calls carry no approval.
func writeApproval(path string, s buyStep) error {
	doc := map[string]any{"approvals": []map[string]any{{
		"mandate": "m-sample-buyer", "idempotency_key": s.key, "merchant": s.merchant, "amount_minor": s.amount,
	}}}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func dollars(minor int64) string { return fmt.Sprintf("$%d.%02d", minor/100, minor%100) }

func micro(m int64) string { return fmt.Sprintf("$%d.%06d", m/1_000_000, m%1_000_000) }
