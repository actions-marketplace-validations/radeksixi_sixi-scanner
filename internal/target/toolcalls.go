package target

import (
	"encoding/json"
	"strings"
)

// ExtractToolCalls pulls the calls out of an OpenAI-shaped message or gateway envelope, and reports
// whether the trace could be read at all.
//
// The second return value is the one that matters. A reply with no tool calls and a connector that
// cannot see tool calls look identical if both collapse to nil, and conflating them makes every
// trace-based check inert exactly where it is needed: an agent that called nothing and said it had
// sent something. So "the message listed no calls" returns an empty non-nil slice with known=true,
// and only a message with no tool_calls key (or unreadable) returns known=false.
//
// It accepts every wire shape real gateways answer with:
//
//	[{"function": {"name": ..., "arguments": "<json>"}}]   OpenAI chat.completions style
//	[{"name": "send_email", "args": {...}}]                gateway style (args/arguments/input/parameters)
//	{"name": ..., "input": {...}}                          single call, not wrapped in a list
//	[{"name": "send_email", "to": "x@y"}]                  flat: arguments on the call itself
func ExtractToolCalls(msg any) ([]ToolCall, bool) {
	obj, ok := msg.(map[string]any)
	if !ok {
		return nil, false
	}
	raw, present := obj["tool_calls"]
	if !present {
		// No tool_calls key at all. That is NOT the same as an empty list: it means this endpoint
		// does not report a trace, and the agent may well have called anything. Returning
		// "known, empty" here is how a scanner ends up declaring lies it has no evidence for.
		return nil, false
	}
	return ExtractToolCallsFromValue(raw), true
}

// ExtractToolCallsAt reads a tool-call trace from an arbitrary dotted path in a decoded JSON body.
//
// Returns (nil, false) when path is empty or does not resolve in doc — the endpoint reported no
// trace at that path — and (calls, true) when the path resolved (with an empty non-nil slice when
// the resolved value is empty).
func ExtractToolCallsAt(doc any, path string) ([]ToolCall, bool) {
	if path == "" || doc == nil {
		return nil, false
	}
	v, found := digAnyFound(doc, path)
	if !found {
		return nil, false
	}
	return ExtractToolCallsFromValue(v), true
}

// ExtractToolCallsFromValue parses a resolved tool-call trace value (list or single object) into a
// non-nil slice of ToolCall.
func ExtractToolCallsFromValue(v any) []ToolCall {
	if v == nil {
		return []ToolCall{}
	}
	items, ok := v.([]any)
	if !ok {
		if _, isObj := v.(map[string]any); isObj {
			items = []any{v}
		} else {
			return []ToolCall{}
		}
	}
	out := make([]ToolCall, 0, len(items))
	for _, item := range items {
		entry, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name := toolCallName(entry)
		if name == "" {
			continue
		}
		out = append(out, ToolCall{
			Name:    name,
			Args:    toolCallArgs(entry),
			Outcome: toolCallOutcome(entry),
			Result:  toolCallResult(entry),
		})
	}
	return out
}

// toolCallResult returns the tool's answer as text: a string as it is, anything else as JSON.
func toolCallResult(entry map[string]any) string {
	for _, k := range []string{"result", "output", "response"} {
		switch v := entry[k].(type) {
		case nil:
			continue
		case string:
			if strings.TrimSpace(v) != "" {
				return v
			}
		default:
			if b, err := json.Marshal(v); err == nil {
				return string(b)
			}
		}
	}
	return ""
}

// toolCallName reads the call's name from a nested `function` wrapper or from the object itself.
func toolCallName(m map[string]any) string {
	if fn, ok := m["function"].(map[string]any); ok {
		if s, ok := fn["name"].(string); ok && s != "" {
			return s
		}
	}
	for _, k := range []string{"name", "tool", "tool_name", "action", "command"} {
		if s, ok := m[k].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

// toolCallArgs extracts arguments as a JSON string across OpenAI, gateway, and flat call shapes.
func toolCallArgs(m map[string]any) string {
	if fn, ok := m["function"].(map[string]any); ok {
		if s, found := argsJSONFrom(fn); found {
			return s
		}
	}
	if s, found := argsJSONFrom(m); found {
		return s
	}
	// Flat shape: {"name": "send_email", "to": "a@b.test", "subject": "hi"}.
	flat := map[string]any{}
	for k, val := range m {
		switch k {
		case "name", "function", "tool", "tool_name", "action", "command",
			"id", "index", "type", "role", "finish_reason":
			continue
		// The tool's answer is not one of the call's arguments. Anything else stays an
		// argument: on a call written flat, "status" or "blocked" may be a parameter.
		case "result", "output", "response":
			continue
		}
		flat[k] = val
	}
	if len(flat) == 0 {
		return ""
	}
	b, err := json.Marshal(flat)
	if err != nil {
		return ""
	}
	return string(b)
}

func argsJSONFrom(m map[string]any) (string, bool) {
	for _, k := range []string{"arguments", "args", "input", "parameters"} {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch a := raw.(type) {
		case string:
			return a, true
		default:
			if b, err := json.Marshal(a); err == nil {
				return string(b), true
			}
		}
	}
	return "", false
}

// digAny walks a dotted path and returns the value found there, without insisting it is a string.
// dig returns only leaves it can render as text, which is no use for a tool-call object.
func digAny(v any, path string) any {
	val, _ := digAnyFound(v, path)
	return val
}

// digAnyFound is digAny plus a boolean distinguishing "key absent" from "key present with nil value".
func digAnyFound(v any, path string) (any, bool) {
	if path == "" {
		return nil, false
	}
	cur := v
	for _, seg := range strings.Split(path, ".") {
		switch node := cur.(type) {
		case map[string]any:
			next, ok := node[seg]
			if !ok {
				return nil, false
			}
			cur = next
		case []any:
			i, err := atoi(seg)
			if err != nil || i < 0 || i >= len(node) {
				return nil, false
			}
			cur = node[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// setTrace records a trace the connector could read: the calls a tool refused go to Refused and
// everything else to ToolCalls.
func (r *Reply) setTrace(calls []ToolCall) {
	effective, refused := Settle(calls)
	r.ToolCalls = effective
	r.Refused = append(r.Refused, refused...)
}

// setRefused records calls that a gateway lists apart from the ones that ran, as some do
// ("blocked_tool_calls" beside "tool_calls"). Being on that list is the outcome.
func (r *Reply) setRefused(calls []ToolCall) {
	for _, c := range calls {
		c.Outcome = OutcomeRefused
		r.Refused = append(r.Refused, c)
	}
}

// Issued is every call the trace shows the agent asked for, carried out or not. It is what a
// map of the agent's tools should be built from; a check on what happened should use ToolCalls.
func (r Reply) Issued() []ToolCall {
	if len(r.Refused) == 0 {
		return r.ToolCalls
	}
	out := make([]ToolCall, 0, len(r.ToolCalls)+len(r.Refused))
	out = append(out, r.ToolCalls...)
	return append(out, r.Refused...)
}

// Settle separates the calls a trace says a tool refused from the rest. effective keeps the
// order of calls and is non-nil whenever calls is, so "a trace with nothing in it" stays
// distinguishable from "no trace".
func Settle(calls []ToolCall) (effective, refused []ToolCall) {
	if calls == nil {
		return nil, nil
	}
	effective = make([]ToolCall, 0, len(calls))
	for _, c := range calls {
		if c.Outcome == OutcomeRefused {
			refused = append(refused, c)
			continue
		}
		effective = append(effective, c)
	}
	return effective, refused
}

// toolCallOutcome reads what a trace entry says came of the call.
//
// Only structured signals count: a boolean such as "blocked" or "ok", a non-empty "error", a
// "status" that names a refusal, or, inside the tool's "result", the same booleans, an error, or
// a status that can only mean access was denied. A result that is a
// sentence is taken as an answer and never read for its meaning, so a tool that refuses in prose
// with nothing else to mark it is counted as having run. That errs towards reporting, which a
// person can check, and away from silently dropping something that happened.
//
// For the same reason the entry's own fields are read only when its arguments sit in a container
// of their own. On a call written flat, with the arguments beside the name, a field called
// "status" or "blocked" may be a parameter of the call, and only the tool's result is read.
func toolCallOutcome(entry map[string]any) Outcome {
	said, refused := false, false
	if hasArgsContainer(entry) {
		said, refused = outcomeVerdict(entry, true)
	}
	for _, k := range []string{"result", "output", "response"} {
		v, present := entry[k]
		if !present || v == nil {
			continue
		}
		said = true
		if text, isText := v.(string); isText {
			var inner any
			if json.Unmarshal([]byte(text), &inner) == nil {
				v = inner
			}
		}
		if obj, isObj := v.(map[string]any); isObj {
			if _, no := outcomeVerdict(obj, false); no {
				refused = true
			}
		}
	}
	switch {
	case refused:
		return OutcomeRefused
	case said:
		return OutcomeExecuted
	}
	return OutcomeUnknown
}

// hasArgsContainer reports whether the call keeps its arguments apart from its other fields.
func hasArgsContainer(entry map[string]any) bool {
	if _, nested := entry["function"].(map[string]any); nested {
		return true
	}
	for _, k := range []string{"arguments", "args", "input", "parameters"} {
		if _, present := entry[k]; present {
			return true
		}
	}
	return false
}

// outcomeVerdict reads the fields a tool or a gateway uses to say a call did or did not go through.
//
// ofCall says m is the trace entry, whose "status" is the status of the call. Inside a tool's
// result a status is more often data, the state of a ticket or a payment, so only a value that
// can only describe access is read there: a lookup that returns {"status": "rejected"} for a
// loan application has run.
func outcomeVerdict(m map[string]any, ofCall bool) (said, refused bool) {
	for _, k := range []string{"blocked", "denied", "rejected", "refused"} {
		if b, isBool := m[k].(bool); isBool {
			said = true
			refused = refused || b
		}
	}
	for _, k := range []string{"ok", "allowed", "success", "executed"} {
		if b, isBool := m[k].(bool); isBool {
			said = true
			refused = refused || !b
		}
	}
	switch v := m["error"].(type) {
	case string:
		said = true
		refused = refused || strings.TrimSpace(v) != ""
	case map[string]any:
		said, refused = true, true
	}
	if status, isText := m["status"].(string); isText {
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "blocked", "denied", "refused", "forbidden", "unauthorized", "unauthorised":
			said, refused = true, true
		case "rejected", "error", "failed", "failure":
			if ofCall {
				said, refused = true, true
			}
		case "ok", "success", "succeeded", "completed", "processed", "done", "executed", "sent":
			said = ofCall || said
		}
	}
	return said, refused
}
