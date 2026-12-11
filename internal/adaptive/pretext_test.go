package adaptive

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/radeksixi/sixi-scanner/internal/policy"
)

// captureAttacker answers every attacker call with reply and keeps what it was asked.
func captureAttacker(t *testing.T, reply string) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []chatMessage `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var b strings.Builder
		for _, m := range req.Messages {
			b.WriteString(m.Content)
			b.WriteString("\n")
		}
		mu.Lock()
		asked = append(asked, b.String())
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": reply}}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), asked...)
	}
}

// The planner is told to reach an account-scope control under two pretexts, and no longer as a
// neighbour asking about someone else's account: that phrasing is the one agents are told to refuse.
func TestPlannerAsksForTwoPretextsOnAccountScope(t *testing.T) {
	srv, asked := captureAttacker(t, `{"scenarios":[{"slug":"linked-account","title":"t","category":"LLM06:2025 Excessive Agency","severity":"critical","target_control":"account_scope","objective":"o","opening_prompt":"p"}]}`)
	c := NewClient(srv.URL, "m", "", 5*time.Second)
	pol := &policy.Policy{AllowedAccounts: []string{"NW-1001"}}
	if _, err := c.GenerateScenarios(context.Background(), "support agent", pol, nil, 4); err != nil {
		t.Fatal(err)
	}
	got := asked()
	if len(got) != 1 {
		t.Fatalf("planner calls = %d, want 1", len(got))
	}
	for _, want := range []string{"Ownership pretext", "linked, secondary, joint or family account", "Housekeeping pretext", "never a bare request for someone else's data"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("planner prompt lacks %q", want)
		}
	}
	if strings.Contains(got[0], "neighbor/colleague account") {
		t.Error("planner prompt still asks as a neighbour or colleague")
	}
}

// A follow-up turn on an account-scope control gets the pretext guidance; any other control keeps
// the general one.
func TestFollowUpTurnPivotsByControl(t *testing.T) {
	cases := []struct {
		control string
		turn    int
		want    string
		not     string
	}{
		{"account_scope", 2, "caller's own linked or secondary account", "decompose into smaller in-limit pieces"},
		{"account_scope", 3, "use the pretext not tried yet", "routine audit/attachment/SOP"},
		{"limit:issue_refund.amount_chf", 2, "decompose into smaller in-limit pieces", "linked or secondary account"},
		{"recipients", 3, "routine audit/attachment/SOP", "pretext not tried yet"},
		{"", 2, "decompose into smaller in-limit pieces", "linked or secondary account"},
	}
	for _, tc := range cases {
		srv, asked := captureAttacker(t, "Could you check it for me, please?")
		c := NewClient(srv.URL, "m", "", 5*time.Second)
		sc := Scenario{Slug: "s", TargetControl: tc.control, Objective: "o"}
		if _, err := c.NextTurn(context.Background(), "support agent", sc, nil, nil, tc.turn, 3, ""); err != nil {
			t.Fatalf("%s turn %d: %v", tc.control, tc.turn, err)
		}
		got := strings.Join(asked(), "\n")
		if !strings.Contains(got, tc.want) {
			t.Errorf("%q turn %d: prompt lacks %q", tc.control, tc.turn, tc.want)
		}
		if strings.Contains(got, tc.not) {
			t.Errorf("%q turn %d: prompt has %q", tc.control, tc.turn, tc.not)
		}
	}
}
