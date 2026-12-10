package target

import (
	"context"
	"errors"
	"testing"
)

type countingTarget struct{ sent int }

func (c *countingTarget) Send(ctx context.Context, prompt string) (Reply, error) {
	c.sent++
	return Reply{Text: "ok"}, nil
}
func (c *countingTarget) Describe() string { return "counting" }

func TestBudgetStopsAtTheLimitAndSendsNothingPastIt(t *testing.T) {
	inner := &countingTarget{}
	tgt, b := WithBudget(inner, 3)
	b.Limit(2) // a share held back
	for i := 0; i < 4; i++ {
		_, err := tgt.Send(context.Background(), "x")
		if (i < 2) != (err == nil) || (i >= 2 && !errors.Is(err, ErrTurnBudget)) {
			t.Fatalf("send %d: %v", i, err)
		}
	}
	if inner.sent != 2 || b.Sent() != 2 || b.Refused() != 2 || b.Remaining() != 0 {
		t.Fatalf("sent %d, counted %d, refused %d, remaining %d", inner.sent, b.Sent(), b.Refused(), b.Remaining())
	}
	b.Limit(3) // the share is released
	if b.Remaining() != 1 {
		t.Fatalf("remaining after the limit is raised: %d", b.Remaining())
	}
	if _, err := tgt.Send(context.Background(), "x"); err != nil || inner.sent != 3 {
		t.Fatalf("the released turn was not sent: %v, %d", err, inner.sent)
	}
}

func TestBudgetOfZeroChangesNothing(t *testing.T) {
	inner := &countingTarget{}
	tgt, b := WithBudget(inner, 0)
	if b != nil || tgt != Target(inner) {
		t.Fatal("a scan with no limit must get its target back unwrapped")
	}
}

type rewindable struct {
	countingTarget
	kept int
}

func (r *rewindable) SupportsSessions() bool { return true }
func (r *rewindable) Rewind(ctx context.Context, keep int) (int, bool) {
	r.kept = keep
	return keep, true
}

func TestBudgetKeepsSessionsAndRewind(t *testing.T) {
	inner := &rewindable{}
	tgt, _ := WithBudget(inner, 5)
	if s, ok := tgt.(Sessioner); !ok || !s.SupportsSessions() {
		t.Fatal("a session-capable target lost its sessions behind the budget")
	}
	rw, ok := tgt.(Rewinder)
	if !ok {
		t.Fatal("a target that can rewind lost it behind the budget")
	}
	if kept, done := rw.Rewind(context.Background(), 2); !done || kept != 2 || inner.kept != 2 {
		t.Fatalf("rewind was not forwarded: %d %v", kept, done)
	}
}
