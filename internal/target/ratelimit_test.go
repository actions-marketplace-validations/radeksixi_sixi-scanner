package target

import (
	"context"
	"testing"
	"time"
)

type stubSessionTarget struct {
	calls int
}

func (s *stubSessionTarget) Send(_ context.Context, _ string) (Reply, error) {
	s.calls++
	return Reply{Text: "ok", Status: 200}, nil
}
func (s *stubSessionTarget) Describe() string       { return "stub" }
func (s *stubSessionTarget) SupportsSessions() bool { return true }

func TestWithRateLimitPacesRequestsAndPreservesSessioner(t *testing.T) {
	inner := &stubSessionTarget{}
	wrapped := WithRateLimit(inner, 40) // 25ms interval

	sess, ok := wrapped.(Sessioner)
	if !ok || !sess.SupportsSessions() {
		t.Fatal("WithRateLimit dropped Sessioner support")
	}
	if wrapped.Describe() != "stub" {
		t.Errorf("Describe() = %q, want stub", wrapped.Describe())
	}

	start := time.Now()
	for i := 0; i < 3; i++ {
		if _, err := wrapped.Send(context.Background(), "hi"); err != nil {
			t.Fatalf("Send %d failed: %v", i, err)
		}
	}
	elapsed := time.Since(start)
	if elapsed < 40*time.Millisecond {
		t.Errorf("3 paced sends at 40 RPS finished too fast: %v (want >= 40ms)", elapsed)
	}

	// Context cancellation during wait returns immediately.
	ctx, cancel := context.WithCancel(context.Background())
	slow := WithRateLimit(inner, 1) // 1s interval
	_, _ = slow.Send(context.Background(), "first")
	cancel()
	if _, err := slow.Send(ctx, "second"); err == nil {
		t.Fatal("expected cancelled context error")
	}
}
