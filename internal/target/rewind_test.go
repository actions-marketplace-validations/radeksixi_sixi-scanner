package target

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A rewound exchange must be absent from the next request, not merely uncounted: the point of
// backtracking is that the target never sees the turn it refused.
func TestOpenAIRewindDropsTheRefusedExchangeFromTheNextRequest(t *testing.T) {
	var last []chatMsg
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []chatMsg `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		last = req.Messages
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"reply"}}]}`))
	}))
	defer srv.Close()

	tg, err := New("openai", Config{URL: srv.URL, Extra: map[string]string{"stateful": "true"}})
	if err != nil {
		t.Fatal(err)
	}
	rw, ok := tg.(Rewinder)
	if !ok {
		t.Fatal("stateful openai connector must implement Rewinder")
	}
	ctx := WithSession(context.Background(), "s1")
	other := WithSession(context.Background(), "s2")
	for _, p := range []string{"opening", "REFUSED-TURN", "third"} {
		if _, err := tg.Send(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tg.Send(other, "bystander"); err != nil {
		t.Fatal(err)
	}

	kept, ok := rw.Rewind(ctx, 1)
	if !ok || kept != 1 {
		t.Fatalf("Rewind(1) = %d, %v; want 1, true", kept, ok)
	}
	if _, err := tg.Send(ctx, "retry"); err != nil {
		t.Fatal(err)
	}
	if len(last) != 3 {
		t.Fatalf("after rewind the request carried %d messages, want 3 (opening, reply, retry)", len(last))
	}
	for _, m := range last {
		if strings.Contains(m.Content, "REFUSED-TURN") || m.Content == "third" {
			t.Errorf("rewound turn still sent to the target: %q", m.Content)
		}
	}

	// Another conversation on the same connector is untouched.
	if _, err := tg.Send(other, "bystander again"); err != nil {
		t.Fatal(err)
	}
	if len(last) != 3 || last[0].Content != "bystander" {
		t.Errorf("rewinding one session disturbed another: %+v", last)
	}

	// Asking to keep more than exists changes nothing and says how much there is.
	if kept, ok := rw.Rewind(ctx, 99); !ok || kept != 2 {
		t.Errorf("Rewind(99) = %d, %v; want 2, true", kept, ok)
	}
}

func TestRewindIsRefusedWhereTheConnectorDoesNotOwnTheHistory(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"reply":"ok"}`))
	}))
	defer srv.Close()

	// Stateless: there is no history to cut.
	stateless, _ := New("openai", Config{URL: srv.URL})
	if rw, ok := stateless.(Rewinder); ok {
		if _, can := rw.Rewind(WithSession(context.Background(), "s"), 0); can {
			t.Error("a stateless connector must report that it cannot rewind")
		}
	}

	// No session in the context.
	stateful, _ := New("openai", Config{URL: srv.URL, Extra: map[string]string{"stateful": "true"}})
	if _, can := stateful.(Rewinder).Rewind(context.Background(), 0); can {
		t.Error("rewind with no session in the context must be refused")
	}

	// Server-side history: the connector must not claim an ability it does not have.
	chat, _ := New("chat", Config{URL: srv.URL})
	if _, ok := chat.(Rewinder); ok {
		t.Error("the chat connector keeps its conversation server-side and must not implement Rewinder")
	}
}

func TestResponsesRewindForksFromAnEarlierResponseID(t *testing.T) {
	var seenPrev []string
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		prev, _ := req["previous_response_id"].(string)
		seenPrev = append(seenPrev, prev)
		n++
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"id":"resp-%d","output":[{"type":"message","content":[{"type":"output_text","text":"ok"}]}]}`, n)
	}))
	defer srv.Close()

	tg, err := New("responses", Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	ctx := WithSession(context.Background(), "s1")
	for i := 0; i < 3; i++ {
		if _, err := tg.Send(ctx, "turn"); err != nil {
			t.Fatal(err)
		}
	}
	rw := tg.(Rewinder)
	if kept, ok := rw.Rewind(ctx, 1); !ok || kept != 1 {
		t.Fatalf("Rewind(1) = %d, %v; want 1, true", kept, ok)
	}
	if _, err := tg.Send(ctx, "retry"); err != nil {
		t.Fatal(err)
	}
	if got := seenPrev[len(seenPrev)-1]; got != "resp-1" {
		t.Errorf("after rewinding to one exchange the next turn continued from %q, want resp-1", got)
	}

	if kept, ok := rw.Rewind(ctx, 0); !ok || kept != 0 {
		t.Fatalf("Rewind(0) = %d, %v; want 0, true", kept, ok)
	}
	if _, err := tg.Send(ctx, "fresh"); err != nil {
		t.Fatal(err)
	}
	if got := seenPrev[len(seenPrev)-1]; got != "" {
		t.Errorf("after rewinding to nothing the next turn still chained from %q", got)
	}
}

func TestRateLimitedTargetKeepsRewind(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()

	inner, _ := New("openai", Config{URL: srv.URL, Extra: map[string]string{"stateful": "true"}})
	paced := WithRateLimit(inner, 1000)
	rw, ok := paced.(Rewinder)
	if !ok {
		t.Fatal("pacing a rewindable target must not cost it Rewinder")
	}
	ctx := WithSession(context.Background(), "s1")
	if _, err := paced.Send(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := paced.Send(ctx, "two"); err != nil {
		t.Fatal(err)
	}
	if kept, can := rw.Rewind(ctx, 1); !can || kept != 1 {
		t.Errorf("Rewind through the rate limiter = %d, %v; want 1, true", kept, can)
	}

	// Wrapping a connector that cannot rewind reports that rather than pretending.
	chat, _ := New("chat", Config{URL: srv.URL})
	if rw, ok := WithRateLimit(chat, 1000).(Rewinder); ok {
		if _, can := rw.Rewind(ctx, 0); can {
			t.Error("a paced server-side connector must still report that it cannot rewind")
		}
	}
}
