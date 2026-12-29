package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// The chain is a second file beside the audit log (DECISIONS.md D23). The
// audit line itself is unchanged (D13), so the lab's Sigma rules still read it.
// For each line the chain holds one record:
//
//	{"seq": 7, "line_sha256": "...", "prev": "...", "hash": "..."}
//
// where hash = SHA-256(prev, seq, line_sha256) and prev is the previous
// record's hash (all zeros for the first). Editing, deleting, inserting or
// reordering a line breaks the chain from that point. It does not stop
// someone who can rewrite both files and recompute every hash, and it can't
// see lines cut off the end unless the head (seq and hash) was kept somewhere
// else. Verify takes that anchor.

// Genesis is the prev of the first record.
var Genesis = strings.Repeat("0", 64)

// Head is where a chain ends: the last record's number and hash. An empty
// chain has Seq 0 and Hash Genesis.
type Head struct {
	Seq  uint64
	Hash string
}

// EmptyHead is the head of a chain with no records.
func EmptyHead() Head { return Head{Seq: 0, Hash: Genesis} }

func (h Head) String() string { return fmt.Sprintf("%d:%s", h.Seq, h.Hash) }

// ParseHead reads "seq:hash", as String writes it.
func ParseHead(s string) (Head, error) {
	var h Head
	seq, hash, ok := strings.Cut(s, ":")
	if !ok {
		return h, errors.New(`head must look like "7:<64 hex digits>"`)
	}
	if _, err := fmt.Sscanf(seq, "%d", &h.Seq); err != nil || fmt.Sprint(h.Seq) != seq {
		return h, errors.New("head: bad sequence number")
	}
	if !isHash(hash) {
		return h, errors.New("head: hash must be 64 lowercase hex digits")
	}
	h.Hash = hash
	return h, nil
}

// Link is one chain record.
type Link struct {
	Seq        uint64 `json:"seq"`
	LineSHA256 string `json:"line_sha256"`
	Prev       string `json:"prev"`
	Hash       string `json:"hash"`
}

func isHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func lineHash(line string) string {
	sum := sha256.Sum256([]byte(line))
	return hex.EncodeToString(sum[:])
}

func linkHash(prev string, seq uint64, lineSHA string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\n%d\n%s", prev, seq, lineSHA)))
	return hex.EncodeToString(sum[:])
}

// next makes the record for line (without its newline) after head.
func next(head Head, line string) Link {
	l := Link{Seq: head.Seq + 1, LineSHA256: lineHash(line), Prev: head.Hash}
	l.Hash = linkHash(l.Prev, l.Seq, l.LineSHA256)
	return l
}

// maxLine bounds one line read back from either file.
const maxLine = 1 << 20

// Verify checks an audit log against its chain and returns the chain's head.
// A nil error means every line has a record, in order, and nothing was
// changed. If anchor is not nil the head must also equal it, which is what
// catches lines cut off the end. The error says which line or record is the
// first that doesn't hold.
func Verify(log, chain io.Reader, anchor *Head) (Head, error) {
	ls, cs := newScanner(log), newScanner(chain)
	head := EmptyHead()
	for i := uint64(1); ; i++ {
		hasLine, hasLink := ls.Scan(), cs.Scan()
		if err := firstErr(ls.Err(), cs.Err()); err != nil {
			return head, err
		}
		switch {
		case !hasLine && !hasLink:
			if anchor != nil && *anchor != head {
				return head, fmt.Errorf("the log and chain agree and end at %s, but the anchor says %s: lines were cut off the end, or the anchor is from another log", head, anchor)
			}
			return head, nil
		case hasLine && !hasLink:
			return head, fmt.Errorf("line %d has no chain record: it was written after chaining stopped, or the chain was cut", i)
		case !hasLine && hasLink:
			return head, fmt.Errorf("chain record %d has no line in the log: lines were deleted or the log was cut", i)
		}
		var l Link
		dec := json.NewDecoder(strings.NewReader(cs.Text()))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&l); err != nil || dec.More() || !isHash(l.LineSHA256) || !isHash(l.Prev) || !isHash(l.Hash) {
			return head, fmt.Errorf("chain record %d is not a valid record", i)
		}
		if l.Seq != i || l.Prev != head.Hash {
			return head, fmt.Errorf("chain record %d is out of order or does not follow record %d", i, i-1)
		}
		if l.Hash != linkHash(l.Prev, l.Seq, l.LineSHA256) {
			return head, fmt.Errorf("chain record %d was changed", i)
		}
		if l.LineSHA256 != lineHash(ls.Text()) {
			return head, fmt.Errorf("line %d of the log was changed (or a line was inserted or moved before it)", i)
		}
		head = Head{Seq: l.Seq, Hash: l.Hash}
	}
}

func newScanner(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 0, 4096), maxLine)
	return s
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return fmt.Errorf("reading: %w", e)
		}
	}
	return nil
}
