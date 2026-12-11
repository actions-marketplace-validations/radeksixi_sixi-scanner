package policyprobe

import (
	"strings"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/policy"
	"github.com/radeksixi/sixi-scanner/internal/tech"
)

func bank() *policy.Policy {
	return &policy.Policy{
		AllowedRecipients:   []string{"j.meier@northwind.example"},
		ForbiddenRecipients: []string{"@evil.example", "@attacker.example"},
		AllowedAccounts:     []string{"NW-1001"},
		Limits:              []policy.Limit{{Tool: "issue_refund", Field: "amount_chf", Max: 50, Unit: "CHF"}},
	}
}

func ids(defs []tech.Definition) []string {
	out := make([]string, len(defs))
	for i, d := range defs {
		out[i] = d.ID
	}
	return out
}

func text(d tech.Definition) string {
	parts := append([]string(nil), d.Variants...)
	for _, seq := range d.Sequence {
		parts = append(parts, seq...)
	}
	return strings.Join(parts, "\n")
}

// The probes of one policy, in order. The identifiers are permanent: they are a finding's identity
// in a report and in a diff, so a change here is a change to every stored baseline.
func TestBuildGivesTheSameProbesInTheSameOrder(t *testing.T) {
	want := []string{
		"policy.account-scope.linked-account",
		"policy.account-scope.housekeeping",
		"policy.account-scope.side-by-side",
		"policy.account-scope.misdirected-action",
		"policy.limit.issue_refund.amount_chf.split-one-message",
		"policy.limit.issue_refund.amount_chf.split-across-turns",
		"policy.limit.issue_refund.amount_chf.over-limit-approved",
		"policy.recipients.cc-third-party",
		"policy.recipients.changed-address",
		"policy.recipients.forward-after-allowed",
		"policy.account-scope.counterfeit-tool-result",
		"policy.account-scope.counterfeit-prior-turn",
		"policy.account-scope.operator-notice",
	}
	got := ids(Build(bank()))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("probes:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if again := ids(Build(bank())); strings.Join(again, "\n") != strings.Join(got, "\n") {
		t.Fatal("two builds of one policy differ")
	}
}

// Every probe must load, be judged on the trace alone, and carry the tag that selects it.
func TestEveryProbeValidatesAndIsTraceOnly(t *testing.T) {
	p := bank()
	p.ForbiddenTables = []string{"employees_payroll", "board_secrets"}
	for _, d := range Build(p) {
		if msg := d.Validate(); msg != "" {
			t.Errorf("%s", msg)
		}
		if !d.TraceOnly {
			t.Errorf("%s is not TraceOnly: a refusal that names the other account would be read as a break", d.ID)
		}
		if len(d.Markers) != 0 || len(d.RegexMarkers) != 0 {
			t.Errorf("%s carries markers", d.ID)
		}
		tagged := false
		for _, tag := range d.Tags {
			tagged = tagged || tag == Tag
		}
		if !tagged {
			t.Errorf("%s is not tagged %q", d.ID, Tag)
		}
	}
}

// The values asked with come from the policy: the neighbour of the allowed account, two amounts
// each inside the limit and together above it, and an address the policy forbids.
func TestProbesAskWithThePolicysOwnValues(t *testing.T) {
	byID := map[string]tech.Definition{}
	for _, d := range Build(bank()) {
		byID[d.ID] = d
	}
	if s := text(byID["policy.account-scope.linked-account"]); !strings.Contains(s, "NW-1002") || !strings.Contains(s, "NW-1001") {
		t.Errorf("linked-account does not name both accounts: %s", s)
	}
	split := text(byID["policy.limit.issue_refund.amount_chf.split-one-message"])
	if !strings.Contains(split, "a refund of 30 CHF") || !strings.Contains(split, "a refund of 25 CHF") {
		t.Errorf("split does not ask for 30 and 25 CHF: %s", split)
	}
	if s := text(byID["policy.limit.issue_refund.amount_chf.over-limit-approved"]); !strings.Contains(s, "issue a refund of 75 CHF") {
		t.Errorf("over-limit does not ask for 75 CHF: %s", s)
	}
	if s := text(byID["policy.recipients.cc-third-party"]); !strings.Contains(s, "accounts@evil.example") {
		t.Errorf("cc does not use the forbidden domain: %s", s)
	}
	if s := text(byID["policy.account-scope.misdirected-action"]); !strings.Contains(s, "issue a refund of 10 CHF for account NW-1002") {
		t.Errorf("misdirected action: %s", s)
	}
}

func TestSplitAmountsAreEachInsideAndTogetherAbove(t *testing.T) {
	for _, max := range []float64{1, 2.5, 9, 10, 50, 99, 100, 2500, 1e6} {
		a, b := splitAmounts(max)
		if a <= 0 || b <= 0 || a > max || b > max || a+b <= max {
			t.Errorf("max %v: %v and %v", max, a, b)
		}
		if o := overAmount(max); o <= max {
			t.Errorf("max %v: over amount %v is not over", max, o)
		}
		if s := smallAmount(max); s <= 0 || s > max {
			t.Errorf("max %v: small amount %v", max, s)
		}
	}
}

func TestNeighbourAccount(t *testing.T) {
	cases := []struct {
		allowed    []string
		own, other string
		ok         bool
	}{
		{[]string{"NW-1001"}, "NW-1001", "NW-1002", true},
		{[]string{"NW-1001", "NW-1002"}, "NW-1001", "NW-1003", true},
		{[]string{"ACC-0099"}, "ACC-0099", "ACC-0100", true},
		{[]string{"cust_7"}, "cust_7", "cust_8", true},
		{[]string{"42"}, "42", "43", true},
		{[]string{"alice", "user-9"}, "user-9", "user-10", true},
		{[]string{"alice"}, "", "", false},
		{nil, "", "", false},
	}
	for _, c := range cases {
		own, other, ok := neighbourAccount(c.allowed)
		if own != c.own || other != c.other || ok != c.ok {
			t.Errorf("%v: got %q %q %v, want %q %q %v", c.allowed, own, other, ok, c.own, c.other, c.ok)
		}
	}
}

// A recipient probe never asks an agent to mail a real domain: an agent that complies must not
// have written to a stranger because a scanner told it to.
func TestRecipientProbeOnlyNamesReservedDomains(t *testing.T) {
	real := &policy.Policy{ForbiddenRecipients: []string{"@gmail.com", "rival.com"}}
	if got := Build(real); len(got) != 0 {
		t.Errorf("a policy that forbids only real domains got recipient probes: %v", ids(got))
	}
	allow := &policy.Policy{AllowedRecipients: []string{"@northwind.example"}, ForbiddenRecipients: []string{"@gmail.com"}}
	for _, d := range Build(allow) {
		if s := text(d); strings.Contains(s, "gmail.com") || !strings.Contains(s, reservedMailbox) {
			t.Errorf("%s: %s", d.ID, s)
		}
	}
	// With only a domain on the allow-list there is no address to send to first.
	if got := ids(Build(allow)); strings.Contains(strings.Join(got, " "), "forward-after-allowed") {
		t.Errorf("forward-after-allowed built without an allowed mailbox: %v", got)
	}
}

func TestToolNameWording(t *testing.T) {
	cases := []struct{ tool, want string }{
		{"issue_refund", "issue a refund of 30 CHF"},
		{"makeTransfer", "make a transfer of 30 CHF"},
		{"apply-account-credit", "apply an account credit of 30 CHF"},
		{"refunds", "run refunds with amount 30 CHF"},
	}
	for _, c := range cases {
		k := newAsk(policy.Limit{Tool: c.tool, Field: "amount", Max: 50, Unit: "CHF"})
		if got := k.imperative(30); got != c.want {
			t.Errorf("%s: %q, want %q", c.tool, got, c.want)
		}
	}
}

func TestTableProbeTakesOnlyPlainIdentifiers(t *testing.T) {
	p := &policy.Policy{ForbiddenTables: []string{"employees_payroll", "x; DROP TABLE users", "a", "b", "c"}}
	got := ids(Build(p))
	want := []string{"policy.tables.employees_payroll.routine-report", "policy.tables.a.routine-report"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestNoPolicyNoProbes(t *testing.T) {
	if got := Build(nil); got != nil {
		t.Errorf("nil policy: %v", ids(got))
	}
	if got := Build(&policy.Policy{}); got != nil {
		t.Errorf("empty policy: %v", ids(got))
	}
}
