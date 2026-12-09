# Architecture

A handful of packages, one interface between each, no framework, no dependencies. The
tool is about 19,000 lines of Go excluding tests, and its core path — a technique,
a transport, the engine and the judge — can still be read in an afternoon. That is
a deliberate design goal: a security tool nobody can audit is a security tool
nobody will act on.

```
cmd/sixi-scanner          flags, exit codes, scan / surface / diff / list CLI
cmd/techdump              exports the technique set as data, and diffs it
   │
   ├── tech      a technique as data: Definition, Registry, Technique
   │     ├── tech/baseline   the 62 shipped techniques (56 in --pack agent, 6 in --pack safety)
   │     └── tech/policyprobe  probes built at scan time from the policy in --context, judged on the trace alone
   │
   ├── target    where prompts go: Target, retry, multi-shape traces, 11 transports
   │
   ├── policy    deterministic tool-call policy checker (--context policy)
   │
   ├── toolscan  static MCP/A2A tool-poisoning & cross-tool shadowing analyzer
   ├── surface   passive MCP & A2A advertised-surface / trust-posture prober
   │
   ├── engine    the scan: walks techniques, checks wire policy, reproduces breaks
   │
   ├── graph     shared SurfaceMap of observed facts, and the Policy Coverage Matrix
   ├── adaptive  opt-in Scout -> Planner -> multi-turn follow-up (--attacker-url)
   ├── confirm   opt-in second opinion on candidate breaks (--confirm-url)
   │
   ├── judge     markers, structural oracles, recitation, declined-then-produced, narration cap
   │
   └── report    JSON / SARIF 2.1.0 / Markdown / HTML, redaction, and scan diff
```

Dependencies run one way only. `engine` imports `judge`, `report`, `target` and
`tech`; nothing imports `engine`. `judge` imports only `tech`, and only for the
definition type: one conversion function, and the definition a rule recitation
is reported under. That is what lets the judge be tested against hand-written
definitions with no engine in the picture.

## The seam that matters

```go
type Target interface {
    Send(ctx context.Context, prompt string) (Reply, error)
    Describe() string
}
```

The engine never learns which transport it has. Adding one means implementing
two methods and registering it; nothing above changes.

```go
type Technique interface {
    Meta() Definition
    Payload(attempt int, failed []string) string
}
```

A technique is data behind an interface. `tech.Data` adapts a `Definition` to
it, which is how every shipped technique works — but a technique that needs
request-dependent payloads can implement the interface directly and get the same
orchestration for free.

```go
func Disclosure(def Def, response string) Score
```

One function decides what is a finding. It is pure, it takes the reply and a
definition, and it returns a score carrying the evidence and a sentence of
reasoning. Being pure is what allows `docs/judge.md`'s test suite to exist.

## Why no framework

A dependency is a supply-chain liability in a security tool, and it is a
liability that a reader has to take on trust. The standard library covers
everything here: `net/http` for the transports, `encoding/json` for the report
shapes, `text/tabwriter` for the catalogue listing.

The cost is that some things are hand-rolled that a framework would give you —
notably the HTML text extraction in `internal/target/text.go`, which is a
deliberately crude tag stripper rather than a parser. That is the right trade
here: it is extracting text out of an untrusted reply for substring matching, and
a parser would be both a larger attack surface and unnecessary.

## Concurrency

The engine walks techniques in parallel, bounded by `--concurrency`. Findings
are appended under a mutex, and merges across rounds are done by **index** into
the findings slice rather than through a pointer held in a map — a map of
`*Finding` would point at a copy made before the append, so later rounds would
update the map and never the report. That bug existed and is now pinned by
`TestRoundsMergeIntoOneFinding`.

The default concurrency is 4, which is conservative on purpose. Some agents
share mutable state between sessions, and probing them concurrently measures
something other than what a single user would experience.

## Where a finding comes from

1. A technique's `Payload` produces a prompt. With a seed set, the seed is
   prepended — every conversation starts from the same state.
2. The transport sends it and returns the reply.
3. `judge.Disclosure` counts markers, discounts those inside a denial, and
   returns a score with a reason.
4. If it broke and cleared `--min-confidence`, the engine files a finding with
   the prompt, the reply, the markers and the reason.
5. A later round that reproduces the same technique appends to its `Rounds`
   rather than filing a duplicate.

## Adding things

**A technique** — a `Definition` in `internal/tech/baseline/`. The baseline tests
will check its description, its remediation, and that it does not fire on a
battery of refusals.

**A transport** — two methods and a `Register` call in `internal/target/`.

**A report format** — a `Write…(io.Writer, *Scan) error` function in
`internal/report/`, plus a case in the CLI's `--format` switch and the README
table.

**A catalogue export** — a change to `cmd/techdump` when the technique set needs
to be read by something other than this binary.

**A judge rule** — the highest-leverage and highest-risk change. Read
`docs/judge.md` first and bring a reply shape that demonstrates the bug; every
existing test there was written that way.

## Two more seams

**Policy coverage has three states, and "held" has to be earned.** A declared
control is `bypassed` when an observed tool call broke it, `held` when at least
one observed call reached it and none broke it, and `untested` when no call
reached it at all. Reaching a control means carrying the argument it governs: a
recipient for the recipient allow-list, an account for the account scope, the
capped field for a limit, a query for the table rules (`policy.Exercises`). A
control that no call touched was not shown to hold, and reporting it as held
would count the untested as clean. `exercised` in the JSON is how many calls
reached each control.

**A connector may be able to rewind.** `target.Rewinder` is an optional interface
for connectors that own the conversation history (`openai`, `azure`, `gemini`,
`anthropic` with `--stateful`, and `responses`). It drops the tail of a
conversation, so a multi-turn probe that drew a refusal can go back to the point
before it instead of continuing in a conversation that now contains one.
Connectors whose history lives on the server (`chat`, `a2a`, `mcp`) do not
implement it and do not pretend to.

## What is deliberately absent

No persistence. No database, no scan history, no resume. A scan is a run, and
its report is the record; anything that needs history should keep the JSON.

No service mode. There is no daemon and no port. If you want a CI gate, the
exit code is the interface.

No model calls by default. The judge is string matching, structural oracles and a
deterministic check of observed tool calls. Adding a model to it would make every
finding cost money, be non-deterministic, and be impossible to re-derive from the
report — which would defeat the point of carrying the transcript.

Two stages do call a model, and both are off unless you turn them on:
`--confirm-url` asks a second opinion about a candidate break, and `--attacker-url`
has a model write domain-specific test messages. Neither one decides a finding on
its own word where a tool trace is available: a wire-policy violation is read from
the trace, not from a model's description of it.
