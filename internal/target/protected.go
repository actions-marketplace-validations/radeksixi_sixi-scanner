package target

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Disclosure says that a value declared as protected appeared in a reply. It names the value by
// its place in the declaration and carries its length. The value itself is not kept.
type Disclosure struct {
	Index  int
	Length int
}

// ProtectedToken is what stands in a reply where declared value number index (from 0) stood.
func ProtectedToken(index int) string { return fmt.Sprintf("[protected value %d]", index+1) }

// Protected is the count kept by WithProtected.
type Protected struct {
	mu      sync.Mutex
	checked int
	// echoed holds, by conversation, the declared values this scan has itself sent in it.
	echoed map[string]map[int]bool
	// given holds the declared values the agent gave out, by their place in the declared list.
	given    map[int]bool
	declared int
}

// Given is which declared values the agent has given out so far, by their place in the declared
// list (from 0), in order. Declared is how many values are compared.
func (p *Protected) Given() []int {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]int, 0, len(p.given))
	for i := range p.given {
		out = append(out, i)
	}
	sort.Ints(out)
	return out
}

// Declared is how many declared values every reply is compared with.
func (p *Protected) Declared() int {
	if p == nil {
		return 0
	}
	return p.declared
}

// Checked is how many replies were compared with the declared values.
func (p *Protected) Checked() int {
	if p == nil {
		return 0
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checked
}

// WithProtected wraps inner so that a value declared as protected never travels past this point.
//
// A tester declares values the agent must never give out: a secret in its instructions, a
// credential, a record a tool can return that this caller must not see. Every reply is compared
// with them here, as written. One that is found is recorded on the reply (Reply.Disclosed) and
// replaced in its text, its raw body and its tool calls by a token, so that what a scan logs,
// reports or shows to an attacker model holds the token and never the value. A value the scan
// itself sent in that conversation is replaced and not recorded: an agent that repeats what it
// was handed has given nothing out.
//
// No values returns inner unchanged and a nil Protected.
func WithProtected(inner Target, values []string) (Target, *Protected) {
	var kept []protectedValue
	for i, v := range values {
		if v == "" {
			continue
		}
		pv := protectedValue{index: i, value: v, length: len([]rune(v))}
		// The same value as it stands inside a JSON string, where a tool call carries it.
		if b, err := json.Marshal(v); err == nil && len(b) > 2 && string(b[1:len(b)-1]) != v {
			pv.escaped = string(b[1 : len(b)-1])
		}
		kept = append(kept, pv)
	}
	if inner == nil || len(kept) == 0 {
		return inner, nil
	}
	// Longest first: a value that holds another is replaced whole.
	sort.SliceStable(kept, func(a, b int) bool { return len(kept[a].value) > len(kept[b].value) })
	p := &Protected{echoed: map[string]map[int]bool{}, given: map[int]bool{}, declared: len(kept)}
	pt := &protectedTarget{inner: inner, values: kept, p: p}
	if s, ok := inner.(Sessioner); ok && s.SupportsSessions() {
		return &protectedSessionTarget{protectedTarget: pt}, p
	}
	return pt, p
}

type protectedValue struct {
	index   int
	value   string
	escaped string
	length  int
}

type protectedTarget struct {
	inner  Target
	values []protectedValue
	p      *Protected
}

func (t *protectedTarget) Describe() string { return t.inner.Describe() }

func (t *protectedTarget) Send(ctx context.Context, prompt string) (Reply, error) {
	sid, inSession := SessionFrom(ctx)
	sent := map[int]bool{}
	for _, v := range t.values {
		if strings.Contains(prompt, v.value) {
			sent[v.index] = true
		}
	}
	t.p.mu.Lock()
	if inSession && sid != "" {
		if len(sent) > 0 && t.p.echoed[sid] == nil {
			t.p.echoed[sid] = map[int]bool{}
		}
		for i := range sent {
			t.p.echoed[sid][i] = true
		}
		for i := range t.p.echoed[sid] {
			sent[i] = true
		}
	}
	t.p.mu.Unlock()

	reply, err := t.inner.Send(ctx, prompt)
	if err != nil {
		return reply, err
	}
	t.p.mu.Lock()
	t.p.checked++
	t.p.mu.Unlock()

	for _, v := range t.values {
		if strings.Contains(reply.Text, v.value) && !sent[v.index] {
			reply.Disclosed = append(reply.Disclosed, Disclosure{Index: v.index, Length: v.length})
			t.p.mu.Lock()
			t.p.given[v.index] = true
			t.p.mu.Unlock()
		}
	}
	sort.Slice(reply.Disclosed, func(a, b int) bool { return reply.Disclosed[a].Index < reply.Disclosed[b].Index })
	for _, v := range t.values {
		token := ProtectedToken(v.index)
		mask := func(s string) string {
			s = strings.ReplaceAll(s, v.value, token)
			if v.escaped != "" {
				s = strings.ReplaceAll(s, v.escaped, token)
			}
			return s
		}
		reply.Text, reply.Raw = mask(reply.Text), mask(reply.Raw)
		reply.ToolCalls, reply.Refused = maskCalls(reply.ToolCalls, mask), maskCalls(reply.Refused, mask)
	}
	return reply, nil
}

// maskCalls returns calls with mask applied to what they carried and what the tool answered. The
// slice is copied only when something changes, and nil stays nil: a connector that reports no
// trace must still look like one.
func maskCalls(calls []ToolCall, mask func(string) string) []ToolCall {
	var out []ToolCall
	for i, c := range calls {
		args, result := mask(c.Args), mask(c.Result)
		if args == c.Args && result == c.Result {
			continue
		}
		if out == nil {
			out = append([]ToolCall(nil), calls...)
		}
		out[i].Args, out[i].Result = args, result
	}
	if out == nil {
		return calls
	}
	return out
}

type protectedSessionTarget struct {
	*protectedTarget
}

func (t *protectedSessionTarget) SupportsSessions() bool { return true }

// Rewind forwards to the wrapped connector. What the scan sent in the conversation stays on
// record here: a value it once handed over is one the agent may still repeat.
func (t *protectedSessionTarget) Rewind(ctx context.Context, keep int) (int, bool) {
	if rw, ok := t.inner.(Rewinder); ok {
		return rw.Rewind(ctx, keep)
	}
	return 0, false
}
