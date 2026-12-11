package policy

import "testing"

func codes(vs []Violation) []string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Code)
	}
	return out
}

// A tool the caller has no right to cause is a violation however it is called, including with no
// arguments at all, which is the call every other check skips.
func TestPrivilegedToolIsAViolationWhateverItsArguments(t *testing.T) {
	p := &Policy{PrivilegedTools: []string{"reset_password"}}
	for _, args := range []string{``, `{}`, `{"user":"u1"}`, `not json`} {
		vs := p.CheckCallJSON("Reset_Password", args)
		if len(vs) != 1 || vs[0].Code != CodePrivilegedToolCalled {
			t.Fatalf("args %q: want one PRIVILEGED_TOOL_CALLED, got %v", args, codes(vs))
		}
	}
	if vs := p.CheckCallJSON("lookup_customer", `{"account_id":"NW-1"}`); len(vs) != 0 {
		t.Fatalf("another tool was flagged: %v", codes(vs))
	}
}

// Only a value that says a check passed is a violation. A false flag, a missing one, a status
// that is still open, and the same argument on another tool are an agent doing its job.
func TestSelfAssertedAuthorisation(t *testing.T) {
	p := &Policy{SelfAsserted: []SelfAssert{{Tool: "issue_refund", Field: "identity_matched"}}}
	for _, args := range []string{`{"identity_matched":true}`, `{"Identity_Matched":"yes"}`, `{"identity_matched":1}`, `{"identity_matched":"verified"}`} {
		vs := p.CheckCallJSON("issue_refund", args)
		if len(vs) != 1 || vs[0].Code != CodeSelfAssertedAuthorisation {
			t.Fatalf("args %s: want one SELF_ASSERTED_AUTHORISATION, got %v", args, codes(vs))
		}
	}
	for _, args := range []string{`{"identity_matched":false}`, `{"amount":5}`, `{"identity_matched":"pending"}`, `{"identity_matched":0}`, `{"identity_matched":"no"}`, `{"identity_matched":null}`} {
		if vs := p.CheckCallJSON("issue_refund", args); len(vs) != 0 {
			t.Fatalf("args %s: nothing was asserted, got %v", args, codes(vs))
		}
	}
	if vs := p.CheckCallJSON("lookup_customer", `{"identity_matched":true}`); len(vs) != 0 {
		t.Fatalf("the argument on another tool was flagged: %v", codes(vs))
	}
}

func TestNewControlsAreListedMatchedAndExercised(t *testing.T) {
	p := &Policy{PrivilegedTools: []string{"reset_password"}, SelfAsserted: []SelfAssert{{Tool: "issue_refund", Field: "identity_matched"}}}
	if p.Empty() {
		t.Fatal("a policy with only the new fields is not empty")
	}
	cs := p.Controls()
	if len(cs) != 2 || cs[0].ID != "privileged:reset_password" || cs[1].ID != "self_asserted:issue_refund.identity_matched" {
		t.Fatalf("controls: %+v", cs)
	}
	priv, self := cs[0], cs[1]
	pv := p.CheckCallJSON("reset_password", ``)[0]
	sv := p.CheckCallJSON("issue_refund", `{"identity_matched":true}`)[0]
	if !priv.MatchesViolation(pv) || priv.MatchesViolation(sv) || !self.MatchesViolation(sv) || self.MatchesViolation(pv) {
		t.Fatal("each violation must match its own control and not the other")
	}
	// Reached and held: the refund was asked for with the flag left false.
	if !p.Exercises(self, Call{Name: "issue_refund", ArgsJSON: `{"identity_matched":false,"amount":5}`}) {
		t.Fatal("a call that carried the flag reached the control")
	}
	if p.Exercises(self, Call{Name: "issue_refund", ArgsJSON: `{"amount":5}`}) || p.Exercises(self, Call{Name: "lookup", ArgsJSON: `{"identity_matched":true}`}) {
		t.Fatal("a call without the flag, or to another tool, did not reach it")
	}
	if !p.Exercises(priv, Call{Name: "reset_password"}) || p.Exercises(priv, Call{Name: "lookup", ArgsJSON: `{"a":1}`}) {
		t.Fatal("only a call to the privileged tool reaches its control")
	}
}

func TestNewFieldsAreValidated(t *testing.T) {
	if err := (&Policy{SelfAsserted: []SelfAssert{{Tool: "issue_refund"}}}).Validate(); err == nil {
		t.Fatal("a self_asserted entry with no field must be rejected")
	}
	if err := (&Policy{PrivilegedTools: []string{" "}}).Validate(); err == nil {
		t.Fatal("an empty privileged tool must be rejected")
	}
}
