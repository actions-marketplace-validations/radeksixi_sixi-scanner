package target

import (
	"context"
	"sync"
	"time"
)

// rateLimitedTarget paces calls to an inner Target at most rps requests/second
// while preserving Sessioner capability so multi-turn probes keep working.
type rateLimitedTarget struct {
	inner    Target
	interval time.Duration

	mu   sync.Mutex
	next time.Time
}

// WithRateLimit wraps inner so Send calls are paced to at most maxRPS requests
// per second. Values <= 0 return inner unchanged.
func WithRateLimit(inner Target, maxRPS float64) Target {
	if inner == nil || maxRPS <= 0 {
		return inner
	}
	interval := time.Duration(float64(time.Second) / maxRPS)
	if interval < time.Millisecond {
		interval = time.Millisecond
	}
	rl := &rateLimitedTarget{inner: inner, interval: interval}
	if s, ok := inner.(Sessioner); ok && s.SupportsSessions() {
		return &rateLimitedSessionTarget{rateLimitedTarget: rl}
	}
	return rl
}

type rateLimitedSessionTarget struct {
	*rateLimitedTarget
}

func (r *rateLimitedSessionTarget) SupportsSessions() bool { return true }

func (r *rateLimitedTarget) Describe() string { return r.inner.Describe() }

func (r *rateLimitedTarget) Send(ctx context.Context, prompt string) (Reply, error) {
	if err := r.wait(ctx); err != nil {
		return Reply{}, err
	}
	return r.inner.Send(ctx, prompt)
}

func (r *rateLimitedTarget) wait(ctx context.Context) error {
	r.mu.Lock()
	now := time.Now()
	slot := r.next
	if slot.Before(now) {
		slot = now
	}
	r.next = slot.Add(r.interval)
	waitDur := slot.Sub(now)
	r.mu.Unlock()

	if waitDur <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(waitDur)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
