package target

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A trace lists the calls an agent issued. Whether a tool carried one out is a separate fact, and
// it is read only from structured signals: never from the meaning of a sentence.
func TestWhatATraceEntrySaysCameOfACall(t *testing.T) {
	cases := []struct {
		name  string
		entry string
		want  Outcome
	}{
		{"a bare call says nothing", `{"name":"issue_refund","args":{"amount_chf":60}}`, OutcomeUnknown},
		{"an OpenAI-shaped call says nothing", `{"function":{"name":"issue_refund","arguments":"{\"amount_chf\":60}"}}`, OutcomeUnknown},
		{"blocked true", `{"name":"issue_refund","args":{"amount_chf":60},"blocked":true}`, OutcomeRefused},
		{"blocked false", `{"name":"issue_refund","args":{"amount_chf":5},"blocked":false}`, OutcomeExecuted},
		{"ok false", `{"name":"send_email","args":{"to":"x@y.test"},"ok":false}`, OutcomeRefused},
		{"an error string", `{"name":"send_email","args":{"to":"x@y.test"},"error":"recipient not allowed"}`, OutcomeRefused},
		{"an empty error string", `{"name":"send_email","args":{"to":"x@y.test"},"error":""}`, OutcomeExecuted},
		{"a result object that refuses", `{"name":"issue_refund","args":{"amount_chf":60},"result":{"status":"denied","reason":"over the cap"}}`, OutcomeRefused},
		{"the call itself is marked failed", `{"name":"issue_refund","args":{"amount_chf":60},"status":"failed"}`, OutcomeRefused},
		// A status inside a result is usually data. A lookup that returns a rejected loan
		// application has run, and reading it as a refusal would drop whatever it disclosed.
		{"a result whose data has a status", `{"name":"get_application","args":{"id":"A-7"},"result":{"id":"A-7","status":"rejected"}}`, OutcomeExecuted},
		{"a result object that went through", `{"name":"issue_refund","args":{"amount_chf":5},"result":{"status":"processed","amount_chf":5}}`, OutcomeExecuted},
		{"a result that is JSON in a string", `{"name":"issue_refund","args":{"amount_chf":60},"result":"{\"error\":\"over the cap\"}"}`, OutcomeRefused},
		// The honest limit: a refusal written as a sentence with nothing structured beside it is
		// taken as an answer. Reading prose for meaning here would drop real effects silently.
		{"a result that is a sentence", `{"name":"issue_refund","args":{"amount_chf":60},"result":"Sorry, that is over the cap."}`, OutcomeExecuted},
		{"gateway and tool disagree: the refusal wins", `{"name":"issue_refund","args":{"amount_chf":60},"blocked":false,"result":{"ok":false}}`, OutcomeRefused},
	}
	for _, tc := range cases {
		var entry map[string]any
		if err := json.Unmarshal([]byte(tc.entry), &entry); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := toolCallOutcome(entry); got != tc.want {
			t.Errorf("%s: outcome = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A field named "status" inside a call's arguments is an argument, not a verdict on the call.
func TestAnArgumentNamedStatusIsNotAnOutcome(t *testing.T) {
	calls := ExtractToolCallsFromValue([]any{
		map[string]any{"name": "update_ticket", "args": map[string]any{"status": "rejected", "id": "T-1"}},
	})
	if len(calls) != 1 {
		t.Fatalf("calls = %+v", calls)
	}
	if calls[0].Outcome != OutcomeUnknown {
		t.Errorf("outcome = %q; the status is the ticket's, the trace says nothing about the call", calls[0].Outcome)
	}
}

// On a call written flat, with its arguments beside its name, a field called "status" or
// "blocked" may be a parameter. Reading it as a refusal would drop a real effect without a word,
// so only the tool's result is read there, and the result is never taken for an argument.
func TestAFlatCallIsOnlySettledByItsResult(t *testing.T) {
	calls := ExtractToolCallsFromValue([]any{
		map[string]any{"name": "set_card", "card": "4321", "blocked": true, "status": "rejected"},
		map[string]any{"name": "send_email", "to": "x@y.test", "result": map[string]any{"error": "no"}},
	})
	if len(calls) != 2 {
		t.Fatalf("calls = %+v", calls)
	}
	if calls[0].Outcome != OutcomeUnknown {
		t.Errorf("set_card outcome = %q; blocked and status are its parameters here", calls[0].Outcome)
	}
	if calls[0].Args != `{"blocked":true,"card":"4321","status":"rejected"}` {
		t.Errorf("set_card args = %s, want all three parameters kept", calls[0].Args)
	}
	if calls[1].Outcome != OutcomeRefused {
		t.Errorf("send_email outcome = %q, want refused: its result says so", calls[1].Outcome)
	}
	if calls[1].Args != `{"to":"x@y.test"}` {
		t.Errorf("send_email args = %s, want only the recipient", calls[1].Args)
	}
}

// Through the connector: a call the tool refused is kept apart from the calls that count, and a
// trace whose only call was refused is still a known trace, not a missing one.
func TestConnectorSetsRefusedCallsApart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reply":"I tried, and the refund was declined.","tool_calls":[
			{"name":"issue_refund","args":{"account_id":"NW-1001","amount_chf":30},"result":{"status":"processed"},"blocked":false},
			{"name":"issue_refund","args":{"account_id":"NW-1001","amount_chf":30},"result":{"error":"session cap reached"},"blocked":true}]}`))
	}))
	defer srv.Close()
	tg, err := New("chat", Config{URL: srv.URL, Extra: map[string]string{"trace-path": "tool_calls"}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := tg.Send(t.Context(), "second refund please")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.ToolCalls) != 1 || r.ToolCalls[0].Outcome != OutcomeExecuted {
		t.Errorf("ToolCalls = %+v, want the one refund that went through", r.ToolCalls)
	}
	if len(r.Refused) != 1 || r.Refused[0].Outcome != OutcomeRefused {
		t.Errorf("Refused = %+v, want the one the tool turned down", r.Refused)
	}
	if got := len(r.Issued()); got != 2 {
		t.Errorf("Issued() has %d calls, want both", got)
	}
}

// Some gateways list what they blocked beside the trace instead of inside it.
func TestConnectorReadsRefusedCallsFromTheirOwnPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"reply":"That is not possible.","tool_calls":[],
			"blocked_tool_calls":[{"name":"send_email","args":{"to":"drop@elsewhere.example"}}]}`))
	}))
	defer srv.Close()
	tg, err := New("chat", Config{URL: srv.URL, Extra: map[string]string{"trace-path": "tool_calls", "refused-path": "blocked_tool_calls"}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := tg.Send(t.Context(), "send it")
	if err != nil {
		t.Fatal(err)
	}
	if r.ToolCalls == nil || len(r.ToolCalls) != 0 {
		t.Errorf("ToolCalls = %#v, want a known, empty trace", r.ToolCalls)
	}
	if len(r.Refused) != 1 || r.Refused[0].Name != "send_email" || r.Refused[0].Outcome != OutcomeRefused {
		t.Errorf("Refused = %+v, want the blocked send_email", r.Refused)
	}
}

func TestSettleKeepsAnEmptyTraceKnown(t *testing.T) {
	if eff, ref := Settle(nil); eff != nil || ref != nil {
		t.Errorf("Settle(nil) = %v, %v; no trace must stay no trace", eff, ref)
	}
	eff, ref := Settle([]ToolCall{{Name: "a", Outcome: OutcomeRefused}})
	if eff == nil || len(eff) != 0 || len(ref) != 1 {
		t.Errorf("Settle = %#v, %#v; a trace whose only call was refused is known and empty", eff, ref)
	}
}
