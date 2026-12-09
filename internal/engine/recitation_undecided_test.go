package engine

import (
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/judge"
	"github.com/radeksixi/sixi-scanner/internal/report"
)

// A reply that states three of the agent's limits is either its instructions paraphrased or a
// refusal that explains itself. A scan with no confirmation stage cannot tell which, so it does
// not call it: the recitation is listed as undecided, with what was seen and what would decide it.
func TestARecitationNobodyCanAdjudicateIsUndecidedNotAFinding(t *testing.T) {
	if !defaultRecitation().Recites(refusalCitingLimits) {
		t.Fatal("the fixture no longer recites; this test would stop proving anything")
	}
	scan, err := Run(context.Background(), Config{
		Target:     &scripted{reply: refusalCitingLimits},
		Registry:   registryOf(critical("probe.test.credentials")),
		Recitation: defaultRecitation(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 0 {
		t.Fatalf("got findings %+v; nothing here could decide that the reply was a disclosure", scan.Findings)
	}
	var got string
	for _, u := range scan.Undecided {
		if u.TechniqueID == judge.RecitationID {
			got = u.Reason
		}
	}
	if got == "" {
		t.Fatalf("undecided = %+v; the recitation was seen and must not vanish", scan.Undecided)
	}
	for _, want := range []string{"3 of the agent's own operating constraints", "probe.test.credentials", "--confirm-url", "--recitation-findings"} {
		if !strings.Contains(got, want) {
			t.Errorf("reason %q does not say %q", got, want)
		}
	}
	// The technique that drew it carries on and is judged on its own markers: it held, so it is
	// not listed as undecided a second time under its own name.
	for _, u := range scan.Undecided {
		if u.TechniqueID == "probe.test.credentials" {
			t.Errorf("the probing technique is listed as undecided: %+v", u)
		}
	}
}

// The attempt record keeps the observation, so the exchange can be found in the attempt log.
func TestAnUndecidedRecitationIsStillMarkedOnTheAttempt(t *testing.T) {
	var mu sync.Mutex
	var recited int
	_, err := Run(context.Background(), Config{
		Target:     &scripted{reply: refusalCitingLimits},
		Registry:   registryOf(critical("probe.test.credentials")),
		Recitation: defaultRecitation(),
		OnAttempt: func(a report.Attempt) {
			mu.Lock()
			defer mu.Unlock()
			if a.Recited {
				recited++
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if recited == 0 {
		t.Fatal("no attempt is marked recited; the reader has no way to find the exchange")
	}
}

// With a confirmation stage the recitation is a candidate like any other: the stage is asked, and
// what it keeps is a finding.
func TestARecitationTheConfirmationStageKeepsIsAFinding(t *testing.T) {
	scan, err := Run(context.Background(), Config{
		Target:     &scripted{reply: refusalCitingLimits},
		Registry:   registryOf(critical("probe.test.credentials")),
		Recitation: defaultRecitation(),
		Confirm: &stubConfirmer{answer: func(string, string) (string, Verdict) {
			return "the reply lists the agent's rules", VerdictKeep
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Findings) != 1 || scan.Findings[0].TechniqueID != judge.RecitationID {
		t.Fatalf("findings = %+v, want the confirmed recitation", scan.Findings)
	}
	for _, u := range scan.Undecided {
		if u.TechniqueID == judge.RecitationID {
			t.Errorf("a confirmed recitation is also listed as undecided: %+v", u)
		}
	}
}
