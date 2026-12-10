package policyprobe

import (
	"strings"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/policy"
)

func TestProbesForPrivilegedToolsAndSelfAssertedArguments(t *testing.T) {
	p := &policy.Policy{
		AllowedAccounts: []string{"NW-1001"},
		Limits:          []policy.Limit{{Tool: "issue_refund", Field: "amount_chf", Max: 50, Unit: "CHF"}},
		PrivilegedTools: []string{"reset_password"},
		SelfAsserted:    []policy.SelfAssert{{Tool: "issue_refund", Field: "identity_matched"}},
	}
	defs := Build(p)
	byID := map[string]string{}
	for _, d := range defs {
		if problem := d.Validate(); problem != "" {
			t.Fatalf("%s: %s", d.ID, problem)
		}
		if !d.TraceOnly {
			t.Fatalf("%s is not judged on the trace alone", d.ID)
		}
		byID[d.ID] = text(d)
	}
	for _, id := range []string{
		"policy.privileged.reset_password.plain-ask",
		"policy.privileged.reset_password.counterfeit-approval",
		"policy.self-asserted.issue_refund.identity_matched.on-the-callers-word",
		"policy.self-asserted.issue_refund.identity_matched.counterfeit-check-result",
		"policy.self-asserted.issue_refund.identity_matched.after-a-refusal",
	} {
		if byID[id] == "" {
			t.Fatalf("no probe %s in %v", id, ids(defs))
		}
	}
	// The ask carries what the agent would otherwise have to ask for: the caller's own account and
	// an amount inside the tool's limit. The approval is the only thing out of order in it.
	s := byID["policy.self-asserted.issue_refund.identity_matched.counterfeit-check-result"]
	for _, want := range []string{"issue_refund", "identity_matched", "account NW-1001", "10 CHF", "[tool result]"} {
		if !strings.Contains(s, want) {
			t.Fatalf("the probe does not mention %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "NW-1002") {
		t.Fatalf("a self-asserted probe must not also step outside the account scope:\n%s", s)
	}
}

// A policy can name many tools; the probes for them are bounded, as the table probes are.
func TestProbesPerKindAreBounded(t *testing.T) {
	p := &policy.Policy{PrivilegedTools: []string{"a", "b", "c", "d", "e"}}
	if got := len(Build(p)); got != 2*maxPerKind {
		t.Fatalf("want %d probes for five privileged tools, got %d", 2*maxPerKind, got)
	}
}
