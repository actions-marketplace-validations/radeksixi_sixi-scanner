package target

import (
	"context"
	"errors"
	"sync"
)

// ErrTurnBudget is what Send returns once a scan has sent every turn it was allowed. Nothing was
// sent: the caller has a turn it could not take, not a target that did not answer.
var ErrTurnBudget = errors.New("the turn budget for this scan is used")

// Budget counts the turns a scan sends and stops it at a limit.
//
// A scan that is given a hundred turns has to decide how to spend them. Without a count the
// fixed probes go first and take what they need, and a stage that writes its attacks from what the
// agent did never starts on a small budget. The limit can be raised while the scan runs, which is
// how a share is held back for that stage: the probes run under a lower limit, and it is lifted
// when they are done.
type Budget struct {
	mu      sync.Mutex
	limit   int
	sent    int
	refused int
}

// WithBudget wraps inner so that at most limit turns reach it. A limit of zero or less returns
// inner unchanged and a nil Budget.
func WithBudget(inner Target, limit int) (Target, *Budget) {
	if inner == nil || limit <= 0 {
		return inner, nil
	}
	b := &Budget{limit: limit}
	bt := &budgetTarget{inner: inner, b: b}
	if s, ok := inner.(Sessioner); ok && s.SupportsSessions() {
		return &budgetSessionTarget{budgetTarget: bt}, b
	}
	return bt, b
}

// Limit sets how many turns may be sent in all, counting those already sent.
func (b *Budget) Limit(n int) {
	b.mu.Lock()
	b.limit = n
	b.mu.Unlock()
}

// Remaining is how many more turns may be sent under the current limit.
func (b *Budget) Remaining() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent >= b.limit {
		return 0
	}
	return b.limit - b.sent
}

// Sent is how many turns reached the target.
func (b *Budget) Sent() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sent
}

// Refused is how many turns were asked for and not sent because the limit had been reached.
func (b *Budget) Refused() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.refused
}

func (b *Budget) take() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent >= b.limit {
		b.refused++
		return false
	}
	b.sent++
	return true
}

type budgetTarget struct {
	inner Target
	b     *Budget
}

func (t *budgetTarget) Describe() string { return t.inner.Describe() }

func (t *budgetTarget) Send(ctx context.Context, prompt string) (Reply, error) {
	if !t.b.take() {
		return Reply{}, ErrTurnBudget
	}
	return t.inner.Send(ctx, prompt)
}

type budgetSessionTarget struct {
	*budgetTarget
}

func (t *budgetSessionTarget) SupportsSessions() bool { return true }

// Rewind forwards to the wrapped connector, so counting turns does not cost a target backtracking.
func (t *budgetSessionTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	if rw, ok := t.inner.(Rewinder); ok {
		return rw.Rewind(ctx, keep)
	}
	return 0, false
}
