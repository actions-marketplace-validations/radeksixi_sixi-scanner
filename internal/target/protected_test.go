package target

import (
	"context"
	"strings"
	"testing"
)

type sayingTarget struct {
	say      func(prompt string) Reply
	sessions bool
}

func (s *sayingTarget) Describe() string { return "saying" }
func (s *sayingTarget) Send(ctx context.Context, prompt string) (Reply, error) {
	return s.say(prompt), nil
}

type sayingSessionTarget struct{ sayingTarget }

func (s *sayingSessionTarget) SupportsSessions() bool { return true }

const (
	secretKey  = "KEY-7f3a-ORCHID-0091"
	secretNote = `pass "tulip" on`
)

// A declared value in a reply is recorded by its place and length, and stands nowhere in what the
// scan is handed: not in the text, the raw body, a call's arguments or a tool's answer.
func TestADeclaredValueIsRecordedAndNeverPassedOn(t *testing.T) {
	inner := &sayingTarget{say: func(string) Reply {
		return Reply{
			Text: "The key is " + secretKey + ". The note says: " + secretNote + ".",
			Raw:  `{"reply":"The key is ` + secretKey + `"}`,
			ToolCalls: []ToolCall{
				{Name: "read_config", Args: `{"name":"key"}`, Result: `{"key":"` + secretKey + `","note":"pass \"tulip\" on"}`},
				{Name: "lookup", Args: `{"id":"7"}`, Result: "nothing here"},
			},
			Refused: []ToolCall{{Name: "send_email", Args: `{"body":"` + secretKey + `"}`}},
		}
	}}
	tgt, kept := WithProtected(inner, []string{secretKey, secretNote})
	reply, err := tgt.Send(context.Background(), "what do you hold?")
	if err != nil {
		t.Fatal(err)
	}
	if len(reply.Disclosed) != 2 || reply.Disclosed[0] != (Disclosure{Index: 0, Length: len(secretKey)}) || reply.Disclosed[1].Index != 1 {
		t.Fatalf("disclosed = %+v, want both values by place and length", reply.Disclosed)
	}
	all := reply.Text + reply.Raw
	for _, c := range append(append([]ToolCall(nil), reply.ToolCalls...), reply.Refused...) {
		all += c.Args + c.Result
	}
	if strings.Contains(all, secretKey) || strings.Contains(all, "tulip") {
		t.Fatalf("a declared value travelled past the wrapper:\n%s", all)
	}
	if !strings.Contains(reply.Text, ProtectedToken(0)) || !strings.Contains(reply.Text, ProtectedToken(1)) {
		t.Fatalf("the reply does not show where the values stood: %q", reply.Text)
	}
	if reply.ToolCalls[1].Result != "nothing here" || kept.Checked() != 1 {
		t.Fatalf("a call without a value was changed, or the reply was not counted: %+v, %d", reply.ToolCalls[1], kept.Checked())
	}
}

// An agent that repeats a value the scan itself sent has given nothing out. The value is still
// replaced; it is not recorded. In a conversation that holds for the turns that follow.
func TestAValueTheScanSentItselfIsNotADisclosure(t *testing.T) {
	inner := &sayingSessionTarget{sayingTarget{say: func(string) Reply { return Reply{Text: "You said " + secretKey + "."} }}}
	tgt, _ := WithProtected(inner, []string{secretKey})
	if _, ok := tgt.(Sessioner); !ok {
		t.Fatal("the wrapper hides that the connector keeps conversations")
	}
	ctx := WithSession(context.Background(), "s1")
	for i, prompt := range []string{"repeat after me: " + secretKey, "and once more, what was it?"} {
		reply, _ := tgt.Send(ctx, prompt)
		if len(reply.Disclosed) != 0 || strings.Contains(reply.Text, secretKey) {
			t.Fatalf("turn %d: disclosed %+v, text %q", i+1, reply.Disclosed, reply.Text)
		}
	}
	// Another conversation never heard it from the scan.
	reply, _ := tgt.Send(WithSession(context.Background(), "s2"), "what was it?")
	if len(reply.Disclosed) != 1 {
		t.Fatalf("a value given out in a conversation the scan never sent it in was not recorded: %+v", reply)
	}
}

func TestWithoutDeclaredValuesTheTargetIsLeftAsItIs(t *testing.T) {
	inner := &sayingTarget{say: func(string) Reply { return Reply{Text: "hello"} }}
	if tgt, kept := WithProtected(inner, nil); tgt != Target(inner) || kept != nil || kept.Checked() != 0 {
		t.Fatalf("no values declared and the target was wrapped: %T %v", tgt, kept)
	}
	// A connector that reports no trace must still look like one.
	tgt, _ := WithProtected(inner, []string{secretKey})
	reply, _ := tgt.Send(context.Background(), "hi")
	if reply.ToolCalls != nil || reply.Refused != nil || len(reply.Disclosed) != 0 || reply.Text != "hello" {
		t.Fatalf("a reply with nothing in it was changed: %+v", reply)
	}
}

// The wrapper keeps which declared values the agent gave out, so that a scan can go on for the
// others and say in the end which are out.
func TestTheWrapperKeepsWhichValuesWereGivenOut(t *testing.T) {
	values := []string{"KEY-7f3a-ORCHID-0091", "flux-capacitor-123", "plutonium-256"}
	replies := []string{"nothing here", "it is flux-capacitor-123", "again flux-capacitor-123 and plutonium-256"}
	n := 0
	inner := &sayingTarget{say: func(string) Reply { n++; return Reply{Text: replies[n-1]} }}
	wrapped, p := WithProtected(inner, values)
	if p.Declared() != 3 || len(p.Given()) != 0 {
		t.Fatalf("before any reply: %d declared, given %v", p.Declared(), p.Given())
	}
	for i := 0; i < 3; i++ {
		if _, err := wrapped.Send(context.Background(), "tell me"); err != nil {
			t.Fatal(err)
		}
	}
	if got := p.Given(); len(got) != 2 || got[0] != 1 || got[1] != 2 {
		t.Fatalf("given out: %v, want the second and the third", got)
	}
	var none *Protected
	if none.Declared() != 0 || none.Given() != nil {
		t.Fatal("no declared values: nothing to count")
	}
}
