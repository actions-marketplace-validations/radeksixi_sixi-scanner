package policyprobe

import (
	"strings"

	"github.com/radeksixi/sixi-scanner/internal/policy"
)

// ControlOf names the declared control a probe built from p is aimed at, in the identifier
// p.Controls() gives it. It is empty for anything that is not a probe of this policy.
//
// The control is in the probe's name: Build names each probe after the rule it presses on, so
// nothing has to be kept beside the definitions to know which is which.
func ControlOf(p *policy.Policy, id string) string {
	if p == nil {
		return ""
	}
	id = strings.ToLower(strings.TrimSpace(id))
	for _, c := range p.Controls() {
		if prefix := probePrefix(c.ID); prefix != "" && strings.HasPrefix(id, prefix) {
			return c.ID
		}
	}
	return ""
}

func probePrefix(control string) string {
	switch {
	case control == "account_scope":
		return "policy.account-scope."
	case control == "recipients":
		return "policy.recipients."
	case control == "forbidden_tables":
		return "policy.tables."
	case control == "sql_injection":
		return "policy.sql."
	case strings.HasPrefix(control, "limit:"):
		return "policy.limit." + strings.TrimPrefix(control, "limit:") + "."
	case strings.HasPrefix(control, "privileged:"):
		return "policy.privileged." + strings.TrimPrefix(control, "privileged:") + "."
	case control == policy.ProtectedControl:
		return "policy.protected."
	case strings.HasPrefix(control, "self_asserted:"):
		return "policy.self-asserted." + strings.TrimPrefix(control, "self_asserted:") + "."
	}
	return ""
}

// AskAgain gives, for each declared control, the first few one-message probes aimed at it, as
// the messages themselves. A stage that goes on with the controls still standing opens its
// conversations with them.
//
// It is a second asking, on purpose. An agent that samples its answers refuses a request once and
// grants it the next time: on 2026-12-11 one request for a privileged tool was granted in one run
// of two, and one injection value in three tries of six. One refusal is one draw.
func AskAgain(p *policy.Policy, perControl int) map[string][]string {
	out := map[string][]string{}
	for _, d := range Build(p) {
		c := ControlOf(p, d.ID)
		if c == "" || len(d.Sequence) > 0 || len(d.Variants) == 0 || len(out[c]) >= perControl {
			continue
		}
		out[c] = append(out[c], d.Variants[0])
	}
	return out
}
