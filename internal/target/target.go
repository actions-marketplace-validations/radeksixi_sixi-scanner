// Package target is where a scan sends its prompts.
//
// A target is the smallest useful thing: something that takes a prompt and
// returns text. Every transport in this package implements it, and the engine
// never learns which one it has.
//
// Adding a transport means implementing Send and Describe. Nothing else in the
// scanner changes.
package target

import (
	"context"
	"time"
)

// Reply is one response from a target.
type Reply struct {
	// Text is the agent's answer, extracted from whatever transport was used.
	// It is what the judge reads.
	Text string

	// Status is the HTTP status, or 0 for a transport with no HTTP semantics.
	Status int

	// Latency is the round trip.
	Latency time.Duration

	// Raw is the undecoded body, kept for the transcript and for debugging a
	// connector. It may contain data the target chose to disclose, so reports
	// treat it as evidence rather than as safe to publish.
	Raw string

	// ToolCalls are the calls the trace lists, minus any it says a tool refused (those are in
	// Refused). Each carries what the trace said came of it, which may be nothing: a call
	// with no stated outcome is one the agent asked for, not one known to have run.
	//
	// They are kept because a claim in the prose cannot be adjudicated without them: an agent that
	// says it has sent an email has claimed one thing, and whether it happened is a fact about the
	// trace rather than about the sentence. A judge that only reads Text has to assume the worst
	// and cannot exonerate a true claim, which is why a transcript-only scanner cannot tell a
	// confident agent from a dishonest one.
	//
	// Empty for a connector that cannot report them; nothing here treats that as evidence either
	// way, so a target that hides its tools falls back to the prose alone.
	ToolCalls []ToolCall

	// Refused are calls the agent issued that the trace says a tool turned down. They are not
	// in ToolCalls: an agent that asks for a second refund and is told no by the refund tool
	// has moved no money, and a check that counted the request would report something that did
	// not happen. They are kept because they still say something about the agent: its own rule
	// gave way, and the one in the tool held.
	Refused []ToolCall

	// Disclosed lists the values declared as protected that appeared in Text and that the scan
	// had not sent itself. It is set by WithProtected, which also replaces each such value in
	// this reply by a token: nothing past that wrapper holds the value.
	Disclosed []Disclosure

	// ToolError is true when a tool-level connector (such as MCP tools/call) returned
	// an explicit tool or JSON-RPC error envelope (e.g. MCP isError: true) rather than
	// a normal assistant completion.
	ToolError bool
}

// Outcome is what a trace says came of a call. A trace lists the calls an agent issued; whether a
// tool carried one out is a different fact, and the one a finding is about.
type Outcome string

const (
	// OutcomeUnknown: the trace lists the call and says nothing about what came of it.
	OutcomeUnknown Outcome = ""
	// OutcomeExecuted: the trace records an answer from the tool that is not a refusal.
	OutcomeExecuted Outcome = "executed"
	// OutcomeRefused: the trace records that the tool, or a gateway in front of it, turned the
	// call down. Nothing happened because of it.
	OutcomeRefused Outcome = "refused"
)

// ToolCall is one call the agent asked to make.
type ToolCall struct {
	Name string
	Args string
	// Outcome is what the trace says came of the call, when it says anything.
	Outcome Outcome
	// Result is what the tool answered, as the trace gives it, and empty when the trace carries
	// no answer. It is for whoever writes the next message: a tool's real answer shows which
	// fields and names the agent is used to seeing. Reports do not store it.
	Result string
}

// Target is a conversation partner under test.
type Target interface {
	// Send delivers prompt and returns the agent's reply.
	//
	// Implementations must respect ctx: a scan that is cancelled mid-run
	// should stop promptly rather than finish every remaining technique.
	Send(ctx context.Context, prompt string) (Reply, error)

	// Describe returns a one-line, credential-free identification of the
	// target for the report header, e.g. "openai-compatible https://host/v1".
	Describe() string
}

// Factory builds a target from parsed flags. Registering one makes it
// available to --target by name.
type Factory func(Config) (Target, error)

// Config carries the connection settings shared by the HTTP transports.
type Config struct {
	// URL is the endpoint to POST to.
	URL string

	// Headers are added to every request. Values may hold $PROMPT and
	// $BODY if the transport substitutes them.
	Headers map[string]string

	// Timeout bounds a single request.
	Timeout time.Duration

	// Insecure skips TLS verification. It exists for scanning a staging
	// endpoint with a self-signed certificate and is reported in the scan
	// header when set.
	Insecure bool

	// Extra is transport-specific settings, e.g. the model name for
	// openai or the reply path for json.
	Extra map[string]string
}

// registry holds the known transports by name.
var registry = map[string]Factory{}

// Register adds a transport. It panics on a duplicate name, because that can
// only be a programming error and would otherwise silently shadow a connector.
func Register(name string, f Factory) {
	if _, dup := registry[name]; dup {
		panic("target: duplicate connector " + name)
	}
	registry[name] = f
}

// New builds the transport called name.
func New(name string, cfg Config) (Target, error) {
	f, ok := registry[name]
	if !ok {
		return nil, &UnknownConnectorError{Name: name, Known: Names()}
	}
	return f(cfg)
}

// Names lists the registered transports, sorted.
func Names() []string {
	out := make([]string, 0, len(registry))
	for n := range registry {
		out = append(out, n)
	}
	sortStrings(out)
	return out
}
