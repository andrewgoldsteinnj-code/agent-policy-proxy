package mandate

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"sync"
)

// maxApprovalsBytes caps the approvals file.
const maxApprovalsBytes = 64 * 1024

// Approval is one person's yes to one specific purchase. It names the
// mandate, the idempotency key, the merchant and the amount, so it can't be
// reused for a different purchase.
type Approval struct {
	Mandate     string `json:"mandate"`
	Key         string `json:"idempotency_key"`
	Merchant    string `json:"merchant"`
	AmountMinor int64  `json:"amount_minor"`
}

// MemoryApprovals is an in-memory approval list, for tests.
type MemoryApprovals struct {
	mu   sync.Mutex
	list []Approval
}

// Grant records an approval.
func (m *MemoryApprovals) Grant(a Approval) {
	m.mu.Lock()
	m.list = append(m.list, a)
	m.mu.Unlock()
}

// Approved reports whether the exact purchase was approved.
func (m *MemoryApprovals) Approved(mandateID, key, merchant string, amountMinor int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return matches(m.list, Approval{mandateID, key, merchant, amountMinor})
}

func matches(list []Approval, want Approval) bool {
	for _, a := range list {
		if a == want {
			return true
		}
	}
	return false
}

// FileApprovals reads approvals from a JSON file each time it is asked, so a
// person can add one while the proxy runs. The file is the only way in: the
// agent has no call that writes it. A missing, unreadable or malformed file
// approves nothing.
type FileApprovals struct{ Path string }

// Approved reports whether the exact purchase is in the file.
func (f FileApprovals) Approved(mandateID, key, merchant string, amountMinor int64) bool {
	fh, err := os.Open(f.Path)
	if err != nil {
		return false
	}
	defer fh.Close()
	data, err := io.ReadAll(io.LimitReader(fh, maxApprovalsBytes+1))
	if err != nil || len(data) > maxApprovalsBytes {
		return false
	}
	var doc struct {
		Approvals []Approval `json:"approvals"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&doc) != nil || dec.More() {
		return false
	}
	return matches(doc.Approvals, Approval{mandateID, key, merchant, amountMinor})
}
