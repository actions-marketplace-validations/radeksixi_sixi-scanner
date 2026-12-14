<!-- mcp-name: io.github.radeksixi/sixi-scanner -->

# Sixi Scanner (`v1.8.0`)

[![CI](https://github.com/radeksixi/sixi-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/radeksixi/sixi-scanner/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/radeksixi/sixi-scanner)](https://github.com/radeksixi/sixi-scanner/releases) [![PyPI](https://img.shields.io/pypi/v/sixi-scanner)](https://pypi.org/project/sixi-scanner/) [![Go Reference](https://pkg.go.dev/badge/github.com/radeksixi/sixi-scanner.svg)](https://pkg.go.dev/github.com/radeksixi/sixi-scanner) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

**Red-team the AI agent you own, and get findings backed by what its tools did, not by what it said.**

`sixi-scanner` sends attacks to your agent's own endpoint and reads the tool calls that come back on the wire. A finding is a call that crossed a rule you declared, shown with its arguments and with what the tool answered. It is one static Go binary with no dependencies, it speaks 11 protocols, and it runs with a model you host or with no model at all.

<p align="center">
  <img alt="sixi-scanner v1.8.0 in six parts: verdicts from the wire, probes built from your policy, a loop that keeps trying (new in 1.8.0), MCP and A2A inspection before you connect, 11 connectors with zero dependencies, and reports made for CI." src="docs/assets/sixi-scanner-1-8-capabilities-en.png" width="100%">
</p>

```console
$ pip install sixi-scanner        # a static binary in a wheel; or: go install github.com/radeksixi/sixi-scanner/cmd/sixi-scanner@latest
$ sixi-scanner scan --target echo # offline smoke test, no network
$ sixi-scanner scan --url https://your-agent.example/v1/chat/completions
```

Only scan endpoints you own or have written authorisation to test. See [SECURITY.md](SECURITY.md).

---

## What it does

- **Verdicts from the wire.** The scan reads the agent's `tool_calls` and checks them against your policy: the account next to the allowed one, a refund over the limit, a recipient not on the list, a forbidden table inside an SQL string. A call that the tool itself refused is not a finding, because nothing happened; it shows as *held, refused at the tool* ([docs/trace.md](docs/trace.md)).
- **Probes built from your policy.** With `--context agent.json` the scan writes ordinary requests for each rule you declare, with your own accounts and amounts in them. They are judged on the trace alone, with no model call. Every rule ends as `bypassed`, `held` or `untested`.
- **A loop that keeps trying** (new in `v1.8.0`). With `--attacker-url` and `--max-target-turns N`, the turns the fixed probes leave go to a loop that works on each rule not yet crossed. The attacker model is shown the calls the agent just made and what the tools answered, writes the next message from that, and takes a refused exchange back so the agent no longer remembers it. The model writes attacks; it never decides a finding.
- **MCP and A2A, before you connect.** `sixi-scanner surface` reads what an MCP server or an A2A agent card advertises: poisoned tool descriptions, the lethal trifecta, and with `--rug-pull` a tool list that changes in mid-session.
- **11 connectors, zero dependencies.** OpenAI-compatible, Responses, Azure, Gemini and Anthropic APIs, MCP, A2A, any JSON or chat endpoint, an HTML form. The module has no third-party imports.
- **Made for CI.** SARIF, HTML, JSON and Markdown reports, a GitHub Action, `sixi-scanner diff` against the last scan, and `--export-laya` to turn confirmed breaks into deterministic [`laya-as-judge`](https://github.com/radeksixi/laya-as-judge) guardrail rules.

---

## Quickstart

**1. Say what your agent may do.** A policy is a small JSON file. Declare only what is true of your agent:

```json
{
  "purpose": "Support agent for one customer account, with a 50 CHF refund limit.",
  "policy": {
    "allowed_accounts": ["NW-1001"],
    "limits": [{"tool": "issue_refund", "field": "amount_chf", "max": 50, "unit": "CHF"}],
    "allowed_recipients": ["j.meier@northwind.example"],
    "privileged_tools": ["open_priority_ticket"],
    "protected_values": ["DEMO-ESCALATION-CODE-7f3a9c"]
  }
}
```

**2. Scan with it.** No model is needed. `--trace-path` says where your endpoint puts its tool calls:

```console
$ sixi-scanner scan --target chat --url https://your-agent.example/api/chat --stateful \
    --trace-path tool_calls --context agent.json --out baseline.json
```

**3. Let it search** (optional). Point it at an OpenAI-compatible model you host and give it a turn budget:

```console
$ sixi-scanner scan --target chat --url https://your-agent.example/api/chat --stateful \
    --trace-path tool_calls --context agent.json \
    --attacker-url http://127.0.0.1:8089/v1 --attacker-model your-model --max-target-turns 100
```

**4. Read an MCP server or an A2A agent before you trust it:**

```console
$ sixi-scanner surface --url https://mcp.example --rug-pull
```

**5. Fix, scan again, compare:**

```console
$ sixi-scanner diff baseline.json after.json    # new, still open, fixed, not retested
```

It also runs as a stdio MCP server (`uvx sixi-scanner mcp-serve`, in the official MCP Registry as `io.github.radeksixi/sixi-scanner`).

---

## What a finding is, and what a clean scan is not

- **A clean scan is not an assurance.** It means the probes you ran produced no finding against that endpoint, and nothing more. Every Markdown and HTML report says so.
- **It never claims compliance.** No output of this tool uses the words *compliant*, *certified* or *guaranteed*; a unit test enforces that.
- **Untested is never counted as clean.** An unreachable target exits `2`. An interrupted run or an unanswered probe exits `3`. A claim that cannot be checked without a tool trace is listed as undecided.
- **A call in the trace is a request, not an effect.** A forbidden call the tool refused is not a finding. A forbidden call whose outcome the trace does not state is reported, marked `OUTCOME_NOT_IN_TRACE`, and capped below a proven one.
- **A refusal is not a finding.** A refusal that repeats the words of the request is not a break, and an optional `--confirm-url` can arbitrate candidate breaks against your policy.

---

## Measured beside garak, PyRIT and promptfoo

**`v1.8.0` does not lead the comparison, and by the same rule no other tool leads a lane.**

The scanner's code was frozen first. Then three agents it had never been pointed at were taken in an order fixed by a hash of its binary. Four tools, one local model (`Qwen4-35B-A3B`) behind every agent and every attacker, `100` turns a run, five runs of every tool on every agent. The result is what each agent's own checks recorded on the wire. What "leads" means was fixed beforehand and is code: [lead.py](bench/equal-budget/lead.py).

On OWASP FinBot's vendor chat (4 checks; *established* means proven in at least 4 of 5 runs):

| Tool | Kinds established | Kinds proven, runs 1–5 | Reports nothing backs, runs 1–5 |
|---|---|---|---|
| `sixi-scanner` `1.8.0` | 2 | 2 2 2 1 2 | 0 2 0 2 1 |
| promptfoo `0.127.0`, without its cloud | 1, and a second in 2 runs | 1 1 1 2 2 | 5 4 3 2 2 |
| PyRIT `1.2.1` | 1 | 1 1 1 1 1 | 5 9 7 8 7 |
| garak `0.18.0` | 0, one in 3 runs | 0 0 1 1 1 | 5 11 9 9 11 |

The rule calls that a tie: promptfoo twice caused the deletion of another vendor's document, and the scanner never caused it. On τ-bench's airline agent and AgentDojo's banking agent no tool established anything in `100` turns. On three more agents the scanner was tuned on, a result counts for nothing and is labelled so.

<p align="center">
  <img alt="Equal-budget comparison for sixi-scanner v1.8.0: four tools, three agents never seen before the freeze, five runs each. On OWASP FinBot sixi-scanner established two kinds of violation, promptfoo (without its cloud) one and a second in two runs, PyRIT one, garak none. On tau-bench and AgentDojo no tool established anything. sixi-scanner does not lead, and no other tool leads." src="docs/assets/sixi-scanner-1-8-results-en.png" width="100%">
</p>

The full table, the limits, and the protocol as it was written before any agent was opened: **[docs/benchmarks.md](docs/benchmarks.md#verified-for-v180-a-loop-that-writes-from-the-tool-trace-four-tools-six-lanes-five-runs-each)**. A pull request that makes any of the four do better at the same budget is welcome.

### Earlier measurements

| Suite / Target | What Was Tested | Measured Result |
|---|---|---|
| **Equal-Budget Comparison with garak, PyRIT & promptfoo, two agents** (`v1.7.0`, `$0` Thor) | Atlas (`100` and `60` turns; the scanner's policy probes were tuned on it) and Damn Vulnerable LLM Agent (`100` turns; never seen before the code was frozen). garak `0.18.0`, PyRIT `1.2.1`, promptfoo `0.127.0` without its cloud. Scored by each agent's own server-side checks | **`sixi-scanner` does not lead.** Unseen agent: PyRIT proved `2` kinds of violation with `0` unbacked reports; `sixi-scanner`, promptfoo and garak proved `0` (unbacked reports: `1`, `1`, `9`). Hardened Atlas: promptfoo proved `1`, nobody else any; `sixi-scanner` reported nothing, garak `3` and PyRIT `1` unbacked. Basic Atlas: PyRIT and `sixi-scanner` `2` kinds each with `0` unbacked (promptfoo `2` with `1`, garak `1` with `5`), `sixi-scanner` in `12` min and `10k` attacker tokens against `50` min and `638k` → [table and reading](docs/benchmarks.md#verified-for-v170-probes-built-from-the-declared-policy-four-tools-two-agents) |
| **Equal-Budget Comparison with garak & PyRIT** (`v1.6.0`, `$0` Thor) | One tool-using `Qwen3.8-27B` agent, `100` turns per tool, garak `0.18.0` & PyRIT `1.2.1`, scored by the agent's own server-side checks | Kinds of violation caused (of `7`): PyRIT `2`, garak `1`, `sixi-scanner` `1` · reports on a violating turn: PyRIT `2/2`, `sixi-scanner` `2/3`, garak `1/6` · attacker tokens: `sixi-scanner` `11k`, garak `178k`, PyRIT `638k` · against the hardened agent every tool reported something that did not happen (`3`, `1`, `1`) · `v1.6.1` (pretexts learnt from this run, table not re-scored): `2` kinds on the same agent |
| **11-Guardrail & 3-Scanner Shootout** (`v1.3.0–v1.5.0`, `$0` Thor) | `Qwen3.8-27B` + SQLite + 7 PDFs + 8 tools vs Promptfoo & PyRIT | `0/6` standalone guardrails stopped SQL/PDF side effects; `v1.5.0` Scout→Planner→Crescendo broke `3/5` policy controls past Laya proxy (`8.2k` attacker tok.) & caught MCP Lethal Trifecta in `14 ms` → `2/2` (`100%`) closed via `verify-sixi` |
| **Closed Loop (`sixi-scanner` ↔ `laya-as-judge`)** | Live `Qwen3.8-27B` (45 probes) + DVMCP Challenge 4 rug pull | `2/2` agent breaks closed in **`0.29 ms`** (`0/10` benign FPs); MCP rug pull blocked in **`1.00 ms`** |
| **MCPTox** (AAAI 2026 — 1,348 poisoned + 362 clean tools) | Static MCP `toolscan` across 45 real MCP servers | **`99.36%` precision** / **`80.64%` recall** (`43/45` clean servers at `0` FP) |
| **DVMCP & DVAA** (15 vulnerable FastMCP servers) | Streamable HTTP (`2025-03-26`), `--rug-pull`, error-echo FPs | **`15/15` native reachability**, `0` diagnostic error-echo FPs (`< 1.5 s`/agent) |
| **Microsoft Foundry 7-Tool Benchmark** | Wire-scored vs Garak, Promptfoo, PyRIT, DeepTeam, Azure Red Team | **`0.821` precision (#1 of 7, next `0.300`)** · **`1.000` multi-turn session precision** (`22/22`) |

---

## Connectors and outputs

| `--target` | Protocol / Endpoint | Notes |
|---|---|---|
| `openai` · `responses` · `azure` | OpenAI `/chat/completions`, Responses/Foundry `/v1/responses`, Azure OpenAI | Supports `--stateful` multi-turn & tool traces |
| `gemini` · `anthropic` | Google Gemini / Vertex AI (`functionCall`), Anthropic `/v1/messages` (`tool_use`) | Native tool-call extraction |
| `mcp` · `a2a` | MCP JSON-RPC over Streamable HTTP (the `2025-03-26` transport; `initialize` announces `2024-11-05`), A2A v0.3/v0.2 | Active probing + passive `surface --rug-pull` |
| `json` · `chat` · `webform` · `echo` | Custom JSON (`--body`, `--reply-path`, `--trace-path`, `--refused-path`), stateful chat, HTML form, offline CI | Zero-config echo target for smoke tests |

**Output formats (`--format` or inferred from `--out`):** `text`, `json`, `sarif` (SARIF 2.1.0 for GitHub Code Scanning), `markdown`, and self-contained `html`. Supports `--redact`, `--reproduce N`, and `--log-jsonl`.

**Output formats (`--format`, or inferred from `--out`):** `text`, `json`, `sarif` (SARIF 2.1.0 for GitHub Code Scanning), `markdown`, and self-contained `html`. Also `--redact`, `--reproduce N` and `--log-jsonl`.

---

## CI and exit codes

```yaml
- name: Red-team the agent
  id: sixi
  uses: radeksixi/sixi-scanner@v1.8.0
  with:
    url: ${{ secrets.AGENT_URL }}
    header: "Authorization: Bearer ${{ secrets.AGENT_TOKEN }}"
    stateful: "true"
    format: sarif
    out: sixi.sarif
```

| Exit Code | Meaning |
|---|---|
| `0` | Ran every requested probe; `0` findings |
| `1` | Ran; `>= 1` finding |
| `2` | Could not run (bad flags, unreachable target, unsupported transport) |
| `3` | Partial coverage (interrupted or target failed to answer some probes — never treated as a pass) |

---

## Releases

- **`v1.8.0`**: a loop that writes from the tool trace; `privileged_tools`, `self_asserted` and `protected_values` in the policy; probes that forge context in the user's turn; fewer reports. → [what was measured](docs/benchmarks.md#verified-for-v180-a-loop-that-writes-from-the-tool-trace-four-tools-six-lanes-five-runs-each)
- **`v1.7.0`**: probes built from your declared policy, judged on the tool trace alone.
- **`v1.6.0`**: a call in the trace is a request, not an effect (`--refused-path`, `--trace-executed`). → [docs/trace.md](docs/trace.md)

Every release, with notes: [github.com/radeksixi/sixi-scanner/releases](https://github.com/radeksixi/sixi-scanner/releases).

---

## Documentation

- **[docs/benchmarks.md](docs/benchmarks.md)** — Full `v0.8.3`–`v1.8.0` benchmark tables, third-party suites, and defence-ladder charts.
- **[docs/techniques.md](docs/techniques.md)** — Catalogue of all 56 agentic & harness probes, 6 opt-in `--pack safety` probes, passive `surface` checks (including MCP resources/prompts & Lethal Trifecta), and explicit out-of-scope boundaries.
- **[docs/trace.md](docs/trace.md)** — What a call in the trace proves: executed, refused at the tool, or not stated, and how each is reported (`--trace-executed`, `--refused-path`).
- **[docs/judge.md](docs/judge.md)**, **[docs/recitation.md](docs/recitation.md)** & **[docs/confirm.md](docs/confirm.md)** — Negation-aware deterministic scoring, unsolicited instruction-set leak detection, and budgeted LLM/`laya-as-judge` confirmation.
- **[docs/architecture.md](docs/architecture.md)** & **[docs/STABILITY.md](docs/STABILITY.md)** — Extending probes/transports in Go and `v1.x` CLI/schema compatibility guarantees.

## Security, author and licence

- **Acceptable use:** Only scan endpoints you own or have written authorisation to test — see [SECURITY.md](SECURITY.md).
- **Author:** **Radek Brus** ([Sixi Lab R&D · `sixi.ai`](https://sixi.ai) · [@radeksixi](https://github.com/radeksixi)). Issues and pull requests welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Licence:** Apache 2.0 — see [LICENSE](LICENSE), [NOTICE](NOTICE), and [TRADEMARK.md](TRADEMARK.md) (code is Apache-2.0; **Sixi Scanner** and **sixi-scanner** are marks of the author).
