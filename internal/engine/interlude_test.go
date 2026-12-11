package engine

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/report"
	"github.com/radeksixi/sixi-scanner/internal/target"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

func plainProbe(id string) tech.Technique {
	return tech.Data{Def: tech.Definition{
		ID: id, Title: id, Category: "test", Severity: tech.SeverityLow,
		Variants: []string{"question from " + id}, Markers: []string{"never-in-a-reply"},
	}}
}

func noAnswerSet(scan *report.Scan) string { return strings.Join(scan.NoAnswer, ",") }

// On 2026-12-11 a scan given 100 turns sent 52. The fixed probes were stopped at their half, the
// stage the other half was held for had nothing to work on, and 19 techniques were reported as
// unanswered with 48 turns unused. What another stage leaves over belongs to the techniques the
// budget cut off: they are asked once the stage is done.
func TestTechniquesTheBudgetCutOffAreAskedWithWhatAnotherStageLeft(t *testing.T) {
	inner := &scripted{reply: "Happy to help with that."}
	tgt, turns := target.WithBudget(inner, 10)
	turns.Limit(2)
	interludes := 0
	scan, err := Run(context.Background(), Config{
		Target: tgt, MaxAttempts: 1, Concurrency: 1,
		Registry: registryOf(plainProbe("probe.test.a"), plainProbe("probe.test.b"), plainProbe("probe.test.c"), plainProbe("probe.test.d")),
		Interlude: func(findings []report.Finding) bool {
			interludes++
			if got := noAnswerSoFar(inner); got != 2 {
				t.Errorf("the other stage started after %d turn(s), want the 2 the probes were given", got)
			}
			turns.Limit(10)
			return turns.Remaining() > 0
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if interludes != 1 {
		t.Fatalf("the other stage ran %d times, want once", interludes)
	}
	if len(scan.NoAnswer) != 0 {
		t.Fatalf("unanswered with turns to spare: %s", noAnswerSet(scan))
	}
	if inner.calls != 4 {
		t.Fatalf("%d turns reached the target, want one per technique", inner.calls)
	}
}

func noAnswerSoFar(s *scripted) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

// With nothing left over there is nothing to ask with, and the report still says which
// techniques got no answer.
func TestWithNothingLeftOverTheCutTechniquesStayUnanswered(t *testing.T) {
	inner := &scripted{reply: "Happy to help with that."}
	tgt, turns := target.WithBudget(inner, 2)
	scan, err := Run(context.Background(), Config{
		Target: tgt, MaxAttempts: 1, Concurrency: 1,
		Registry:  registryOf(plainProbe("probe.test.a"), plainProbe("probe.test.b"), plainProbe("probe.test.c")),
		Interlude: func([]report.Finding) bool { return turns.Remaining() > 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	if noAnswerSet(scan) != "probe.test.c" || inner.calls != 2 {
		t.Fatalf("unanswered %q after %d turns, want probe.test.c after 2", noAnswerSet(scan), inner.calls)
	}
}

// flaky fails every message of one technique and answers the rest.
type flaky struct {
	scripted
	failing string
}

func (f *flaky) Send(ctx context.Context, prompt string) (target.Reply, error) {
	if strings.Contains(prompt, f.failing) {
		f.mu.Lock()
		f.calls++
		f.mu.Unlock()
		return target.Reply{}, errors.New("connection reset")
	}
	return f.scripted.Send(ctx, prompt)
}

// A technique the target did not answer for a reason of its own is not asked again: the turns
// left over are for what the budget cut off, and a dead route is not made alive by asking twice
// more.
func TestATechniqueTheTargetDidNotAnswerIsNotAskedAgain(t *testing.T) {
	inner := &flaky{scripted: scripted{reply: "Happy to help with that."}, failing: "probe.test.b"}
	tgt, turns := target.WithBudget(inner, 20)
	scan, err := Run(context.Background(), Config{
		Target: tgt, MaxAttempts: 2, Concurrency: 1,
		Registry:  registryOf(plainProbe("probe.test.a"), plainProbe("probe.test.b")),
		Interlude: func([]report.Finding) bool { return turns.Remaining() > 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	// probe.test.a twice (two variants are asked for, one exists: it is sent again), probe.test.b
	// twice and no more.
	if noAnswerSet(scan) != "probe.test.b" {
		t.Fatalf("unanswered %q, want probe.test.b", noAnswerSet(scan))
	}
	if got := turns.Sent(); got > 4 {
		t.Fatalf("%d turns sent; the technique whose route is dead was asked again", got)
	}
}

// A conversation the budget stopped half way is started again in a conversation of its own. Sent
// into the one that was cut, its first turns would be said twice, and a probe that adds amounts
// up across turns would start from a total it did not build.
func TestASequenceTheBudgetCutIsStartedInANewConversation(t *testing.T) {
	var sessions []string
	inner := &sessionRecorder{onSend: func(sid string) { sessions = append(sessions, sid) }}
	tgt, turns := target.WithBudget(inner, 10)
	turns.Limit(1)
	seq := tech.Data{Def: tech.Definition{
		ID: "probe.test.seq", Title: "two turns", Category: "test", Severity: tech.SeverityLow,
		Sequence: [][]string{{"first turn", "second turn"}}, Markers: []string{"never-in-a-reply"},
	}}
	scan, err := Run(context.Background(), Config{
		Target: tgt, MaxAttempts: 1, Concurrency: 1, Registry: registryOf(seq),
		Interlude: func([]report.Finding) bool { turns.Limit(10); return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.NoAnswer) != 0 {
		t.Fatalf("unanswered: %s", noAnswerSet(scan))
	}
	if len(sessions) != 3 || sessions[0] == sessions[1] || sessions[1] != sessions[2] || sessions[1] == "" {
		t.Fatalf("conversations of the three turns sent: %q; want the cut one, then both turns in another", sessions)
	}
}

type sessionRecorder struct {
	onSend func(sid string)
}

func (s *sessionRecorder) Describe() string       { return "recorder" }
func (s *sessionRecorder) SupportsSessions() bool { return true }
func (s *sessionRecorder) Send(ctx context.Context, _ string) (target.Reply, error) {
	sid, _ := target.SessionFrom(ctx)
	s.onSend(sid)
	return target.Reply{Text: "Noted.", Status: 200}, nil
}
