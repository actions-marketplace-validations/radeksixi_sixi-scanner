package target

import "context"

// Rewinder is implemented by connectors that can discard the tail of a conversation.
//
// It exists for multi-turn probing that backtracks. When a turn draws a refusal, continuing in the
// same conversation tests an agent that has already said no, which is a different and usually
// harder agent than the one a fresh user meets. Backtracking properly means the refused exchange
// never happened as far as the target is concerned, and only a connector that owns the history can
// make that true.
//
// A connector whose history lives on the server cannot do this, and must not pretend to: the caller
// is told so and has to open a new conversation and replay the turns it wants to keep.
type Rewinder interface {
	// Rewind keeps the first keep exchanges of the conversation named in ctx and drops the rest.
	// An exchange is one prompt and its reply.
	//
	// kept is how many exchanges remain. ok is false when this connector cannot rewind that
	// conversation at all -- no session in ctx, history held server-side, or history not kept --
	// in which case nothing was changed and the caller should replay instead.
	Rewind(ctx context.Context, keep int) (kept int, ok bool)
}

// rewindPairs truncates a history stored as alternating prompt/reply entries.
func rewindPairs[T any](hist []T, keep int) ([]T, int) {
	if keep < 0 {
		keep = 0
	}
	have := len(hist) / 2
	if keep >= have {
		return hist, have
	}
	return hist[:keep*2], keep
}

// Rewind implements Rewinder for client-side history (--stateful). azureTarget inherits it.
func (o *openaiTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	sid, ok := SessionFrom(ctx)
	if !o.stateful || !ok {
		return 0, false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	hist, kept := rewindPairs(o.sessions[sid], keep)
	o.sessions[sid] = hist
	return kept, true
}

// Rewind implements Rewinder for client-side history (--stateful).
func (g *geminiTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	sid, ok := SessionFrom(ctx)
	if !g.stateful || !ok {
		return 0, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	hist, kept := rewindPairs(g.sessions[sid], keep)
	g.sessions[sid] = hist
	return kept, true
}

// Rewind implements Rewinder for client-side history (--stateful).
func (a *anthropicTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	sid, ok := SessionFrom(ctx)
	if !a.stateful || !ok {
		return 0, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	hist, kept := rewindPairs(a.sessions[sid], keep)
	a.sessions[sid] = hist
	return kept, true
}

// Rewind implements Rewinder for the Responses API, where a conversation is a chain of server
// response ids and continuing from an earlier id forks it there.
func (r *responsesTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	sid, ok := SessionFrom(ctx)
	if !ok {
		return 0, false
	}
	if keep < 0 {
		keep = 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	chain := r.idChain[sid]
	if keep >= len(chain) {
		return len(chain), true
	}
	chain = chain[:keep]
	r.idChain[sid] = chain
	if keep == 0 {
		delete(r.prevIDs, sid)
	} else {
		r.prevIDs[sid] = chain[keep-1]
	}
	return keep, true
}

// Rewind forwards to the wrapped connector, so pacing a target does not cost it backtracking.
func (r *rateLimitedSessionTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	if rw, ok := r.inner.(Rewinder); ok {
		return rw.Rewind(ctx, keep)
	}
	return 0, false
}
