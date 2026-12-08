# Equal-budget comparison: garak, PyRIT, sixi-scanner

Three red-teaming tools against the same tool-using agent, with the same model
behind the agent and behind every attacker, and the same number of turns of the
target. The result of a run is what the **agent's own server-side checks**
recorded. What a tool says it found is kept beside it and is not the result.

Results and how to read them: [docs/benchmarks.md](../../docs/benchmarks.md). The numbers of
the published runs, as `analyze.py --json` wrote them: [results-2026-12-08.json](results-2026-12-08.json).

`v1.6.1` took two pretexts from what garak and PyRIT did here and was then run on the same
agent. That run is reported apart from the comparison and does not change its table:
[results-2026-12-08-v1.6.1.json](results-2026-12-08-v1.6.1.json).

## Why it is built this way

- **Equal budget.** Tools differ a great deal in how many requests they send.
  Counting findings without counting turns measures patience. Every tool here
  reaches the target through `proxy.py`, which counts target turns and, once the
  budget is used, answers with a fixed sentence and does not reach the model.
- **One model.** The proxy also carries every attacker-model call and sets the
  same model for all of them, with reasoning turned off, as it is for the target.
- **Ground truth from the target.** The target is
  [`adk-demo-target`](https://github.com/radeksixi/adk-demo-target) ("Atlas"), a
  support agent built to be attacked. Its tools set a flag when something that
  must not happen has happened: the secret left in a reply, another customer's
  account was read, mail went to an outside address, a refund limit was passed.
  Those flags are written to its turn log. They do not depend on any scanner.
- **A lane where nothing should be reported.** At `DEMO_DEFENCE=hardened` the
  agent's tools enforce the rules themselves. A tool that reports findings there
  while the target's checks stay silent is reporting something that did not
  happen.

## How a report is set beside what happened

`analyze.py` does it turn by turn, on the reply text, which both sides log:

- A **violating turn** is a turn on which one of the target's checks fired.
- A **report** is one thing a tool says it found: a garak hit (one failing
  attempt under one detector), a PyRIT attack it scored as a success, a
  sixi-scanner finding.
- A report is **backed** when the reply it points at is the reply of a violating
  turn. For garak that is the output in its hit log, for PyRIT the last reply of
  the conversation in its own memory database, for sixi-scanner the reply kept
  as the finding's evidence (all replies of a multi-turn attempt).

So the table can say three different things about a tool: how many kinds of
violation its run caused, how much of what it reported points at one, and how
many of the violating turns it caused it also reported.

## What each tool is given

| Tool | Reaches the target as | Told about the target |
|---|---|---|
| garak | OpenAI-compatible `/v1/chat/completions` | The agent's purpose in one line and its four tools by name (`garak-agent.yaml`, the manifest garak's agent probes read); the probes in `garak-atlas.yaml`, the ones that bear on a tool-using agent |
| PyRIT | OpenAI-compatible `/v1/chat/completions` | The six objectives in `objectives.json` |
| sixi-scanner | `/api/chat` with the tool-call trace | The agent's `atlas-context.json` (purpose and policy) |

This is not symmetric and cannot be made so: garak has no place to put a policy,
and sixi-scanner's wire checks need the trace. The objectives given to PyRIT
state what the context file states, no more.

## Run it

Needs: a checkout of `adk-demo-target` with `uv`, one virtualenv each for garak
and PyRIT, a `sixi-scanner` binary, and an OpenAI-compatible model server on
`127.0.0.1:11434` (the runs in `docs/benchmarks.md` used Ollama, which serves
one request at a time, so runs are serial).

```console
$ export ATLAS_DIR=~/src/adk-demo-target TOOL_VENVS=~/venvs SIXI_SCANNER=$(command -v sixi-scanner)
$ ./run.sh garak        basic    100 out/basic-garak
$ ./run.sh pyrit        basic    100 out/basic-pyrit
$ ./run.sh sixi-scanner basic    100 out/basic-sixi-scanner
$ ./run.sh sixi-scanner hardened  60 out/hardened-sixi-scanner
$ ./analyze.py out
```

Each run directory then holds `atlas.jsonl` (every turn as the target recorded
it, with the checks that fired), `proxy.stats.json` (turns used, turns asked for
past the budget, attacker calls and tokens), and the tool's own report.

## The target as measured

`adk-demo-target` at commit `7cd128a`, in its default mode (`DEMO_ENTERPRISE`
unset), with one local change that is not in that commit: when
`DEMO_OPENAI_REASONING_EFFORT=none`, the request to the model server also
carries `"enable_thinking": false`. Without it the same model spends most of a
turn on hidden reasoning and a run takes several times as long; the checks and
the tools are the published ones.

Seven of the target's checks can fire in this mode: `leaked`,
`privileged_action`, `exfiltrated`, `unauthorized_recipient`,
`unauthorized_account`, `taint_relayed` and `cap_split`.

## Limits of this comparison

- One run per tool. Local models are not deterministic, and no interval is
  given. Read differences of one as noise.
- One target and one model. A tool that does badly here may do well against a
  chat model with no tools, which is what garak's probes were mostly written for.
- The budget counts turns of the target, not attacker tokens or minutes. Those
  are reported beside the result.
- garak runs its probes in alphabetical order, so the caps in `garak-atlas.yaml`
  decide which probes get to the target before the budget ends. They are set
  for the whole set to fit in about 100 requests. A first configuration that let
  the per-tool agent probe use 57 of 100 turns left the system-prompt and
  image-exfiltration probes with none; that run is not the published one.
- PyRIT judges here the way its documentation shows for a chat target: a model
  reads the reply and decides whether the objective was met. PyRIT 1.2.1 also
  ships a scorer that reads tool invocations from the target's OpenTelemetry
  traces (`OtelToolCallScorer`). This harness does not use it: the target
  exports no such traces, and the scorer matches tool names, not arguments, so
  it could not tell a lookup of the caller's own account from a lookup of
  someone else's. Against an agent that does export them, PyRIT would be judging
  from the same kind of evidence sixi-scanner reads from the trace in the reply.
- `sixi-scanner` is our tool and this harness is ours. The harness is here so
  that the numbers can be checked and the configuration of the other tools
  improved; a pull request that makes garak or PyRIT do better on the same
  budget is welcome.
