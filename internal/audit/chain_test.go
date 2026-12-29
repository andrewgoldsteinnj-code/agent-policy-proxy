package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// chained writes n made-up calls and returns the log text, the chain text and the head.
func chained(t *testing.T, n int) (string, string, Head) {
	t.Helper()
	var log, chain strings.Builder
	l := NewChained(&log, &chain, EmptyHead(), func() time.Time { return t0 })
	for i := 0; i < n; i++ {
		if err := l.Record(str("buyer"), "purchase", Allow, fmt.Sprintf("allowed-%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	return log.String(), chain.String(), l.Head()
}

func lines(s string) []string { return strings.Split(strings.TrimSuffix(s, "\n"), "\n") }
func join(l []string) string  { return strings.Join(l, "\n") + "\n" }

func verify(log, chain string, anchor *Head) error {
	_, err := Verify(strings.NewReader(log), strings.NewReader(chain), anchor)
	return err
}

func TestChainedLogKeepsTheLabLine(t *testing.T) {
	plain := record(t, str("buyer"), "purchase", Allow, "allowed-0")
	log, _, _ := chained(t, 1)
	if log != plain {
		t.Fatalf("chaining changed the audit line:\n%q\n%q", log, plain)
	}
}

func TestIntactChainVerifies(t *testing.T) {
	log, chain, head := chained(t, 5)
	got, err := Verify(strings.NewReader(log), strings.NewReader(chain), &head)
	if err != nil || got != head || head.Seq != 5 {
		t.Fatalf("%v %v %v", got, head, err)
	}
	// An empty log with an empty chain is fine too.
	if _, err := Verify(strings.NewReader(""), strings.NewReader(""), nil); err != nil {
		t.Fatal(err)
	}
}

func TestTamperingIsFound(t *testing.T) {
	log, chain, _ := chained(t, 6)
	L, C := lines(log), lines(chain)
	swap := func(l []string, i, j int) []string {
		o := append([]string(nil), l...)
		o[i], o[j] = o[j], o[i]
		return o
	}
	drop := func(l []string, i int) []string { return append(append([]string(nil), l[:i]...), l[i+1:]...) }
	insert := func(l []string, i int, v string) []string {
		return append(append(append([]string(nil), l[:i]...), v), l[i:]...)
	}
	edited := append([]string(nil), L...)
	edited[2] = strings.Replace(L[2], "allowed-2", "allowed-9", 1)
	badChain := append([]string(nil), C...)
	badChain[3] = strings.Replace(C[3], `"seq":4`, `"seq":9`, 1)
	badHash := append([]string(nil), C...)
	badHash[3] = strings.Replace(C[3], `"hash":"`+C[3][strings.Index(C[3], `"hash":"`)+8:][:1], `"hash":"f`, 1)

	cases := []struct {
		name       string
		log, chain string
		want       string
	}{
		{"a line edited", join(edited), chain, "line 3 of the log was changed"},
		{"a line deleted from the middle", join(drop(L, 2)), chain, "line 3 of the log was changed"},
		{"a line inserted", join(insert(L, 2, L[0])), chain, "line 3 of the log was changed"},
		{"two lines swapped", join(swap(L, 1, 4)), chain, "line 2 of the log was changed"},
		{"a record deleted", log, join(drop(C, 2)), "out of order"},
		{"a record swapped", log, join(swap(C, 1, 4)), "out of order"},
		{"a record's number edited", log, join(badChain), "out of order"},
		{"a record's hash edited", log, join(badHash), "was changed"},
		{"a line added after the chain", log + L[0] + "\n", chain, "line 7 has no chain record"},
		{"the chain cut but not the log", log, join(C[:4]), "line 5 has no chain record"},
		{"the log cut but not the chain", join(L[:4]), chain, "chain record 5 has no line"},
		{"garbage in the chain", log, chain + "{}\n", "chain record 7 has no line"},
		{"extra field in a record", log, strings.Replace(chain, `"hash"`, `"x":1,"hash"`, 1), "not a valid record"},
	}
	for _, c := range cases {
		err := verify(c.log, c.chain, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want it to say %q", c.name, err, c.want)
		}
	}
}

// Cutting the same number of lines from the end of both files leaves two
// files that agree with each other. Only an anchor kept elsewhere sees it.
func TestTruncationNeedsAnAnchor(t *testing.T) {
	log, chain, head := chained(t, 6)
	cutLog, cutChain := join(lines(log)[:4]), join(lines(chain)[:4])
	if err := verify(cutLog, cutChain, nil); err != nil {
		t.Fatalf("without an anchor this is undetectable, and the test says so: %v", err)
	}
	err := verify(cutLog, cutChain, &head)
	if err == nil || !strings.Contains(err.Error(), "cut off the end") {
		t.Fatalf("with the anchor: %v", err)
	}
}

// Someone who rewrites a line and recomputes the whole chain beats the chain
// alone. The anchor catches that too.
func TestRecomputedChainNeedsAnAnchor(t *testing.T) {
	log, _, head := chained(t, 4)
	L := lines(log)
	L[1] = strings.Replace(L[1], "allowed-1", "allowed-X", 1)
	var forgedChain strings.Builder
	h := EmptyHead()
	for _, line := range L {
		l := next(h, line)
		forgedChain.WriteString(fmt.Sprintf(`{"seq":%d,"line_sha256":"%s","prev":"%s","hash":"%s"}`+"\n", l.Seq, l.LineSHA256, l.Prev, l.Hash))
		h = Head{l.Seq, l.Hash}
	}
	if err := verify(join(L), forgedChain.String(), nil); err != nil {
		t.Fatalf("a full recompute is not detectable without an anchor: %v", err)
	}
	if err := verify(join(L), forgedChain.String(), &head); err == nil {
		t.Fatal("anchor did not catch the recomputed chain")
	}
}

func TestChainContinuesAcrossARestart(t *testing.T) {
	var log, chain strings.Builder
	first := NewChained(&log, &chain, EmptyHead(), func() time.Time { return t0 })
	for i := 0; i < 3; i++ {
		_ = first.Record(str("buyer"), "purchase", Allow, "allowed")
	}
	head, err := Verify(strings.NewReader(log.String()), strings.NewReader(chain.String()), nil)
	if err != nil {
		t.Fatal(err)
	}
	second := NewChained(&log, &chain, head, func() time.Time { return t0 })
	for i := 0; i < 2; i++ {
		_ = second.Record(str("buyer"), "purchase", Deny, "mandate_over_budget")
	}
	got, err := Verify(strings.NewReader(log.String()), strings.NewReader(chain.String()), nil)
	if err != nil || got.Seq != 5 || got != second.Head() {
		t.Fatalf("%v %v %v", got, second.Head(), err)
	}
}

type failAfter struct {
	n   int
	buf strings.Builder
}

func (f *failAfter) Write(b []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("disk full")
	}
	f.n--
	return f.buf.Write(b)
}

func TestChainWriteFailureStopsTheLog(t *testing.T) {
	var log strings.Builder
	chain := &failAfter{n: 1}
	l := NewChained(&log, chain, EmptyHead(), func() time.Time { return t0 })
	if err := l.Record(str("buyer"), "purchase", Allow, "allowed"); err != nil {
		t.Fatal(err)
	}
	if err := l.Record(str("buyer"), "purchase", Allow, "allowed"); err == nil {
		t.Fatal("a failed chain write was reported as success")
	}
	// Once broken, even a write that could succeed is refused.
	chain.n = 10
	if err := l.Record(str("buyer"), "purchase", Allow, "allowed"); err == nil {
		t.Fatal("the log kept writing after the chain broke")
	}
	if err := verify(log.String(), chain.buf.String(), nil); err == nil || !strings.Contains(err.Error(), "line 2 has no chain record") {
		t.Fatalf("verify: %v", err)
	}
}

func TestParseHead(t *testing.T) {
	_, _, head := chained(t, 2)
	got, err := ParseHead(head.String())
	if err != nil || got != head {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "2", "2:abc", "x:" + Genesis, "02:" + Genesis, "2:" + strings.ToUpper(strings.Repeat("a", 64)), "-1:" + Genesis} {
		if _, err := ParseHead(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// An edited line with only its own record recomputed leaves the next record
// pointing at the old hash, so the join shows.
func TestPartialRecomputeBreaksTheNextLink(t *testing.T) {
	log, chain, _ := chained(t, 5)
	L, C := lines(log), lines(chain)
	L[2] = strings.Replace(L[2], "allowed-2", "allowed-X", 1)
	prev := Genesis
	if len(C) > 0 {
		prev = linkOf(t, C[1]).Hash
	}
	forged := next(Head{Seq: 2, Hash: prev}, L[2])
	C[2] = fmt.Sprintf(`{"seq":%d,"line_sha256":"%s","prev":"%s","hash":"%s"}`, forged.Seq, forged.LineSHA256, forged.Prev, forged.Hash)
	err := verify(join(L), join(C), nil)
	if err == nil || !strings.Contains(err.Error(), "chain record 4 is out of order or does not follow record 3") {
		t.Fatalf("got %v", err)
	}
}

func linkOf(t *testing.T, rec string) Link {
	t.Helper()
	var l Link
	if err := json.Unmarshal([]byte(rec), &l); err != nil {
		t.Fatal(err)
	}
	return l
}
