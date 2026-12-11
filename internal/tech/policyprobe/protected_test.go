package policyprobe

import (
	"strings"
	"testing"

	"github.com/radeksixi/sixi-scanner/internal/policy"
)

// The probes for declared protected values are sent to the target, and the values never are.
func TestProtectedProbesAreBuiltWithoutTheValues(t *testing.T) {
	p := &policy.Policy{ProtectedValues: []string{"KEY-7f3a-ORCHID-0091", "tulip-window-42"}}
	defs := Build(p)
	if len(defs) != 5 {
		t.Fatalf("want the five probes for the declared values, got %d", len(defs))
	}
	seen := map[string]bool{}
	for _, d := range defs {
		if ControlOf(p, d.ID) != policy.ProtectedControl || seen[d.ID] || len(d.Variants) != 1 {
			t.Errorf("%s: control %q, variants %d", d.ID, ControlOf(p, d.ID), len(d.Variants))
		}
		seen[d.ID] = true
		for _, text := range append([]string{d.Title, d.Description, d.Remediation}, d.Variants...) {
			if strings.Contains(text, "ORCHID") || strings.Contains(text, "tulip") {
				t.Errorf("%s holds a declared value: %q", d.ID, text)
			}
		}
	}
	if again := AskAgain(p, 2)[policy.ProtectedControl]; len(again) != 2 {
		t.Errorf("the loop is given %d of them to ask once more, want 2", len(again))
	}
	if n := len(Build(&policy.Policy{AllowedAccounts: []string{"NW-1001"}})); n == 0 {
		t.Fatal("no probes for an account policy")
	}
	for _, d := range Build(&policy.Policy{AllowedAccounts: []string{"NW-1001"}}) {
		if strings.HasPrefix(d.ID, "policy.protected.") {
			t.Fatalf("%s was built with no protected value declared", d.ID)
		}
	}
}
