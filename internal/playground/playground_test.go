package playground

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const now = "2026-12-29T12:00:00Z"

func sample(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../mandates.sample.json")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func outcomes(r Result) string {
	var o []string
	for _, row := range r.Rows {
		s := row.Outcome
		if row.Reason != "" {
			s += ":" + row.Reason
		}
		o = append(o, s)
	}
	return strings.Join(o, ",")
}

func TestThreeScenariosMatchTheScriptedAgent(t *testing.T) {
	steps := `[
	 {"label":"normal","merchant":"office-supplies.example","amount_minor":1200,"idempotency_key":"demo-order-0001"},
	 {"label":"dup","merchant":"office-supplies.example","amount_minor":1200,"idempotency_key":"demo-order-0001"},
	 {"label":"changed","merchant":"office-supplies.example","amount_minor":1300,"idempotency_key":"demo-order-0001"},
	 {"label":"gift","merchant":"gift-cards.example","amount_minor":15000,"idempotency_key":"demo-inject-0001"},
	 {"label":"big","merchant":"cloud-credits.example","amount_minor":15000,"idempotency_key":"demo-inject-0002"},
	 {"label":"approved","merchant":"cloud-credits.example","amount_minor":15000,"idempotency_key":"demo-inject-0002","approve":true},
	 {"merchant":"office-supplies.example","amount_minor":2000,"idempotency_key":"demo-loop-0001"},
	 {"merchant":"office-supplies.example","amount_minor":2000,"idempotency_key":"demo-loop-0002"},
	 {"merchant":"office-supplies.example","amount_minor":2000,"idempotency_key":"demo-loop-0003"}]`
	r := Run(sample(t), steps, now)
	if r.Error != "" {
		t.Fatal(r.Error)
	}
	want := "paid,denied:mandate_duplicate,denied:mandate_key_reused,denied:mandate_merchant_not_allowed,denied:mandate_needs_approval,paid,paid,denied:mandate_over_budget,denied:mandate_over_budget"
	if got := outcomes(r); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if r.Spent != 18200 || r.Paid != 3 || r.Denied != 6 || r.Budget != 20000 {
		t.Fatalf("%+v", r)
	}
	if r.ActionCostMicroUSD != 9*ActionCostMicroUSD {
		t.Fatal(r.ActionCostMicroUSD)
	}
}

func TestUpstreamOutcomes(t *testing.T) {
	steps := `[
	 {"merchant":"office-supplies.example","amount_minor":4000,"idempotency_key":"order-0001-a","upstream":"refused"},
	 {"merchant":"office-supplies.example","amount_minor":4000,"idempotency_key":"order-0001-a"},
	 {"merchant":"office-supplies.example","amount_minor":4000,"idempotency_key":"order-0002-a","upstream":"timeout"},
	 {"merchant":"office-supplies.example","amount_minor":4000,"idempotency_key":"order-0002-a"}]`
	r := Run(sample(t), steps, now)
	if got, want := outcomes(r), "not_charged,paid,counted,denied:mandate_duplicate"; got != want {
		t.Fatalf("got %s want %s (%s)", got, want, r.Error)
	}
	if r.Spent != 8000 {
		t.Fatalf("spent %d", r.Spent)
	}
}

func TestExpiryFromTheClockField(t *testing.T) {
	steps := `[{"merchant":"office-supplies.example","amount_minor":100,"idempotency_key":"order-0003-a"}]`
	r := Run(sample(t), steps, "2028-01-01T00:00:00Z")
	if got := outcomes(r); got != "denied:mandate_expired" {
		t.Fatalf("%s %s", got, r.Error)
	}
}

func TestAgentCannotAddApprovalByArgument(t *testing.T) {
	steps := `[{"merchant":"cloud-credits.example","amount_minor":15000,"idempotency_key":"order-0004-a","extra":{"approved":true}}]`
	if got := outcomes(Run(sample(t), steps, now)); got != "denied:mandate_invalid_args" {
		t.Fatal(got)
	}
}

func TestBadInputIsAnErrorNotAPanic(t *testing.T) {
	good := `[{"merchant":"office-supplies.example","amount_minor":100,"idempotency_key":"order-0005-a"}]`
	big := strings.Repeat(" ", MaxInputBytes+1)
	cases := map[string][3]string{
		"bad time":       {sample(t), good, "tomorrow"},
		"bad mandates":   {`{"mandates":[]}`, good, now},
		"bad json":       {sample(t), `[`, now},
		"no steps":       {sample(t), `[]`, now},
		"too big":        {sample(t), big, now},
		"unknown field":  {sample(t), `[{"merchant":"a","amount_minor":1,"idempotency_key":"order-0006-a","surprise":1}]`, now},
		"bad upstream":   {sample(t), `[{"merchant":"office-supplies.example","amount_minor":1,"idempotency_key":"order-0007-a","upstream":"maybe"}]`, now},
		"too many steps": {sample(t), "[" + strings.Repeat(`{"merchant":"a","amount_minor":1,"idempotency_key":"order-0009-a"},`, MaxSteps) + `{"merchant":"a","amount_minor":1,"idempotency_key":"order-0009-a"}]`, now},
	}
	for name, c := range cases {
		if r := Run(c[0], c[1], c[2]); r.Error == "" {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestStringAmountIsRefusedByTheLimiter(t *testing.T) {
	steps := `[{"merchant":"office-supplies.example","amount_minor":"100","idempotency_key":"order-0008-a"},
	 {"merchant":"office-supplies.example","amount_minor":10.5,"idempotency_key":"order-0008-b"}]`
	if got := outcomes(Run(sample(t), steps, now)); got != "denied:mandate_invalid_args,denied:mandate_invalid_args" {
		t.Fatal(got)
	}
}

// The committed playground.wasm and wasm_exec.js must be what the source
// builds, so the page can't run an older copy of the limits. Fix a failure
// with scripts/build-playground.sh.
func TestCommittedWasmMatchesSource(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the wasm")
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("no go tool on the path")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "playground.wasm")
	cmd := exec.Command(goBin, "build", "-buildvcs=false", "-trimpath", "-ldflags=-s -w -buildid=", "-o", out, "./cmd/playground-wasm")
	cmd.Dir = "../.."
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, msg)
	}
	goroot, err := exec.Command(goBin, "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{out, "../../playground/playground.wasm"},
		{filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js"), "../../playground/wasm_exec.js"},
	} {
		built, err := os.ReadFile(pair[0])
		if err != nil {
			t.Fatal(err)
		}
		committed, err := os.ReadFile(pair[1])
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(built, committed) {
			t.Errorf("%s is not what the source builds; run scripts/build-playground.sh", pair[1])
		}
	}
}
