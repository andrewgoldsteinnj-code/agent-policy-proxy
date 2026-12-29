package mandate

// Outcome is what the tool server did with a purchase the proxy forwarded.
type Outcome int

const (
	// Accepted: the tool server took the purchase.
	Accepted Outcome = iota
	// Refused: the tool server clearly said no, so nothing was bought.
	Refused
	// Unknown: a timeout or dropped connection. The money may have moved.
	Unknown
)

// Settle finishes a hold after the tool server has answered. A nil hold is a
// no-op, so callers need no check.
//
// The budget is given back only on Refused. After Unknown it stays counted and
// the key stays used: a retry is a duplicate, not a second charge.
func (h *Hold) Settle(o Outcome) {
	if h == nil {
		return
	}
	if o == Refused {
		h.Release()
		return
	}
	h.Commit()
}
