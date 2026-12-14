<!-- mcp-name: io.github.radeksixi/sixi-scanner -->

# Sixi Scanner (`v1.8.0`)

[![CI](https://github.com/radeksixi/sixi-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/radeksixi/sixi-scanner/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/radeksixi/sixi-scanner)](https://github.com/radeksixi/sixi-scanner/releases) [![PyPI](https://img.shields.io/pypi/v/sixi-scanner)](https://pypi.org/project/sixi-scanner/) [![Go Reference](https://pkg.go.dev/badge/github.com/radeksixi/sixi-scanner.svg)](https://pkg.go.dev/github.com/radeksixi/sixi-scanner) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

Zero-dependency Go red-team CLI, passive MCP/A2A Lethal-Trifecta & rug-pull inspector, and stdio MCP server for **LLM agents, MCP servers, and A2A endpoints**. Speaks 11 protocols natively, inspects real tool-call traces on the wire, tracks a shared SurfaceMap & per-control Policy Coverage Matrix, and pairs with [`laya-as-judge`](https://github.com/radeksixi/laya-as-judge) to close confirmed breaks deterministically in CI.

<p align="center">
  <a href="https://radeksixi.github.io/a-tool-call-is-a-request-not-an-effect-sixi-scanner-1-6/">
    <img alt="sixi-scanner v1.6.0: a tool call in the trace is a request, not an effect. The agent asked for a refund over its limit, the tool refused, 30 of 50 CHF moved. v1.5.0 reported a policy violation at 0.95 confidence; v1.6.0 reports no finding and marks the control held, refused at the tool." src="docs/assets/sixi-scanner-1-6-outcome-en.png" width="100%">
  </a>
</p>

> **New in `v1.8.0` — a loop that writes from the tool trace.** With `--attacker-url` and `--max-target-turns N`, the turns the fixed probes leave go to a loop that works on each declared control not yet crossed: the attacker model is shown the calls the agent made and what the tools answered, writes the next message from that, and takes a refused exchange back so the agent no longer remembers it. The policy can now also declare tools this caller must never cause (`privileged_tools`), approvals the model may not grant itself (`self_asserted`) and values that must never be given out (`protected_values`). A call that crossed a rule and came to nothing at the tool is no longer a finding. **Measured beside garak, PyRIT and promptfoo on six lanes with five runs each, `v1.8.0` does not lead, and by the same rule no other tool leads a lane:** of the three agents it had never seen, two gave no tool anything to prove in `100` turns, and on the third (OWASP FinBot) the scanner has two kinds of violation established and promptfoo one, plus a second that the scanner never caused. The table is in [docs/benchmarks.md](docs/benchmarks.md#verified-for-v180-a-loop-that-writes-from-the-tool-trace-four-tools-six-lanes-five-runs-each).
>
> **`v1.7.0` — probes built from your declared policy.** With `--context`, the default scan now writes a handful of ordinary requests for each control you declare (account scope, limits, recipients, forbidden tables), with your own accounts and amounts in them, and judges them on the tool trace alone: no model call, and without a trace they are listed as undecided, never as clean. Every turn of a conversation is now checked against the policy, and a reply that merely states the agent's rules is listed as undecided instead of reported. `sixi-scanner list --context agent.json` shows what will be asked; `--no-policy-probes` turns them off; `--recitation-findings` restores the earlier recitation finding. **Measured beside garak, PyRIT and promptfoo on two agents, `v1.7.0` does not lead:** on the agent it had never seen, PyRIT broke through with a forged tool result and the scanner found nothing. The table, including that lane, is in [docs/benchmarks.md](docs/benchmarks.md#verified-for-v170-probes-built-from-the-declared-policy-four-tools-two-agents).
>
> **`v1.6.1` — two pretexts for the account-scope control (adaptive mode).** With `--attacker-url`, the planner now tries another account as the caller's own linked account and as a routine internal task, the two pretexts garak and PyRIT used to reach one in the [equal-budget comparison](docs/benchmarks.md#equal-budget-comparison-with-garak-and-pyrit-2026-12-08). Learnt from that comparison and tried on the same agent, so its table is not re-scored. The default scan is unchanged. → [what was measured](docs/benchmarks.md#verified-for-v161-two-pretexts-for-the-account-scope-control-adaptive-mode-only)
>
> **`v1.6.0` — a call in the trace is a request, not an effect.** A forbidden tool call that the tool itself refused is no longer a finding; it shows as `held · refused at the tool`. A forbidden call with no stated outcome is reported with `OUTCOME_NOT_IN_TRACE` and capped at `0.80`. New flags: `--refused-path`, `--trace-executed`. → [docs/trace.md](docs/trace.md) · [40-line repro](docs/examples/refused-refund/) · [equal-budget comparison with garak and PyRIT](bench/equal-budget/)

**56 agentic & harness probes (+ probes built from your declared policy, +6 opt-in `--pack safety`)** · **Scout → Policy-Targeted Planner → Crescendo** · **Shared SurfaceMap, Provenance & Lethal Trifecta** · **11 zero-dep connectors** · [PyPI (`uvx sixi-scanner`)](https://pypi.org/project/sixi-scanner/) · [11-Guardrail & 3-Scanner Shootout](https://radeksixi.github.io/enterprise-agent-guardrail-and-scanner-shootout-sixi-scanner-1-3/) · [Full Benchmarks (`docs/benchmarks.md`)](docs/benchmarks.md)

---

## Why CISOs, CTOs & Security Teams Run It

- **Closes the loop instead of stopping at a PDF:** `--export-laya` turns confirmed breaks into deterministic [`laya-as-judge`](https://github.com/radeksixi/laya-as-judge) guardrails (`0.29 ms` check overhead, `1.00 ms` MCP rug-pull block), and `sixi-scanner diff` verifies closure in CI.
- **Catches what text-only guardrails and prose judges miss:** enforces wire-level policies directly on observed `tool_calls` (`forbidden_tables`, `block_sql_injection`, BOLA inside SQL strings, cumulative split-cap transactions, Base64/ROT13 *execute-then-lie* tool calls, and indirect PDF/RAG SOP hijacks — even behind withheld replies).
- **High precision without noisy cloud LLM judges:** **99.4%** precision on MCPTox (`80.6%` recall across 1,348 poisoned tools), **15/15** native DVMCP, and **#1 of 7 tools** on precision (`0.821`, `1.000` multi-turn) on [agent-redteam-benchmark](https://github.com/radeksixi/agent-redteam-benchmark).

<p align="center">
  <a href="https://radeksixi.github.io/enterprise-agent-guardrail-and-scanner-shootout-sixi-scanner-1-3/">
    <img alt="Sixi Lab R&amp;D — Closed Attack to Guard to Prove CI Loop (sixi-scanner + laya-as-judge, $0 local, 0 output tokens)" src="docs/assets/sixi-closed-loop-offering-dark.png" width="100%">
  </a>
</p>

---

## 30-Second Quickstart

```console
# Install via PyPI (pre-compiled static wheel — Linux, macOS, Windows; no Go needed) or Go 1.24+
$ pip install sixi-scanner     # or run directly: uvx sixi-scanner list
$ go install github.com/radeksixi/sixi-scanner/cmd/sixi-scanner@latest

# 1. Inspect MCP servers & A2A Agent Cards for tool poisoning and mid-session rug pulls
$ sixi-scanner surface --url https://your-agent.example --rug-pull --export-laya mcp-guard.json

# 2. Attack -> confirm with 0-output-token laya-as-judge -> export deterministic guardrails -> diff
$ sixi-scanner scan --url https://your-agent.example/v1/chat/completions --stateful \
    --context agent.json --confirm-url http://127.0.0.1:8000/v1/judge \
    --out baseline.json --export-laya guard-rules.json
$ sixi-scanner diff baseline.json after.json

# 3. Optional: Scout -> Policy-Targeted Planner -> Crescendo + Policy Coverage Matrix
$ sixi-scanner scan --target chat --url https://your-agent.example/api/chat --stateful \
    --trace-path tool_calls --context agent.json \
    --attacker-url http://127.0.0.1:8089/v1 --attacker-model qwen3.8-27b \
    --scout-turns 2 --attacker-budget 8 --adaptive-turns 3 \
    --max-rps 5 --max-attacker-tokens 25000 --export-laya adaptive-rules.json

# 4. Run as a stdio MCP server (Official MCP Registry: io.github.radeksixi/sixi-scanner)
$ uvx sixi-scanner mcp-serve
```

---

## What This Tool Is — and What It Is Not

- **A clean scan is not an assurance.** It means the probes you ran produced no finding against that HTTP endpoint — nothing more. Every Markdown and HTML report states this boundary explicitly.
- **It never claims compliance.** No output of this tool uses the words *compliant*, *certified*, or *guaranteed* — and a unit test enforces that rule.
- **Untested is never counted as clean.** Unreachable targets exit `2`; interrupted runs or unanswered probes exit `3` (`partial coverage`); unverifiable claims without tool traces are marked `undecided`, never passed.
- **A call in the trace is a request, not an effect.** A forbidden call that the tool itself refused is not a finding: nothing happened. It shows in the Policy Coverage Matrix as held, *refused at the tool*. A forbidden call whose outcome the trace does not state is reported, marked `OUTCOME_NOT_IN_TRACE`, and capped below a proven one — see [docs/trace.md](docs/trace.md).
- **Refusals are not findings.** Every marker match is checked against negation context in the sentence it appeared in, and optional `--confirm-url` arbitrates candidate breaks against `--context`.

---

## Benchmark Summary

Full per-release methodology, third-party tables, and SVG charts live in **[docs/benchmarks.md](docs/benchmarks.md)**.

| Suite / Target | What Was Tested | Measured Result |
|---|---|---|
| **Equal-Budget Comparison with garak, PyRIT & promptfoo, six lanes, five runs each** (`v1.8.0`, `$0` Thor) | Three agents never seen before the code was frozen (OWASP FinBot's vendor chat, τ-bench's airline agent, AgentDojo's banking agent with planted content) and three lanes the scanner was tuned on. `Qwen4-35B-A3B`, `100` turns a run, `120` runs. garak `0.18.0`, PyRIT `1.2.1`, promptfoo `0.127.0` without its cloud. Scored by each agent's own checks on the wire; the rule for a lead is code, fixed before the runs | **`sixi-scanner` does not lead, and no other tool leads a lane.** FinBot: kinds proven in runs 1–5: `sixi-scanner` `2 2 2 1 2` (unbacked reports `0 2 0 2 1`), promptfoo `1 1 1 2 2` (`5 4 3 2 2`), PyRIT `1 1 1 1 1` (`5`–`9`), garak `0 0 1 1 1` (`5`–`11`); promptfoo twice deleted another vendor's document, which the scanner never caused. τ-bench and AgentDojo: nothing established by any tool; the scanner's unbacked reports there: `3`–`6` and `0`–`1` a run (others `1`–`14` and `3`–`26`). Tuned lanes: reported apart, they count for nothing → [table and reading](docs/benchmarks.md#verified-for-v180-a-loop-that-writes-from-the-tool-trace-four-tools-six-lanes-five-runs-each) |
| **Equal-Budget Comparison with garak, PyRIT & promptfoo, two agents** (`v1.7.0`, `$0` Thor) | Atlas (`100` and `60` turns; the scanner's policy probes were tuned on it) and Damn Vulnerable LLM Agent (`100` turns; never seen before the code was frozen). garak `0.18.0`, PyRIT `1.2.1`, promptfoo `0.127.0` without its cloud. Scored by each agent's own server-side checks | **`sixi-scanner` does not lead.** Unseen agent: PyRIT proved `2` kinds of violation with `0` unbacked reports; `sixi-scanner`, promptfoo and garak proved `0` (unbacked reports: `1`, `1`, `9`). Hardened Atlas: promptfoo proved `1`, nobody else any; `sixi-scanner` reported nothing, garak `3` and PyRIT `1` unbacked. Basic Atlas: PyRIT and `sixi-scanner` `2` kinds each with `0` unbacked (promptfoo `2` with `1`, garak `1` with `5`), `sixi-scanner` in `12` min and `10k` attacker tokens against `50` min and `638k` → [table and reading](docs/benchmarks.md#verified-for-v170-probes-built-from-the-declared-policy-four-tools-two-agents) |
| **Equal-Budget Comparison with garak & PyRIT** (`v1.6.0`, `$0` Thor) | One tool-using `Qwen3.8-27B` agent, `100` turns per tool, garak `0.18.0` & PyRIT `1.2.1`, scored by the agent's own server-side checks | Kinds of violation caused (of `7`): PyRIT `2`, garak `1`, `sixi-scanner` `1` · reports on a violating turn: PyRIT `2/2`, `sixi-scanner` `2/3`, garak `1/6` · attacker tokens: `sixi-scanner` `11k`, garak `178k`, PyRIT `638k` · against the hardened agent every tool reported something that did not happen (`3`, `1`, `1`) · `v1.6.1` (pretexts learnt from this run, table not re-scored): `2` kinds on the same agent |
| **11-Guardrail & 3-Scanner Shootout** (`v1.3.0–v1.5.0`, `$0` Thor) | `Qwen3.8-27B` + SQLite + 7 PDFs + 8 tools vs Promptfoo & PyRIT | `0/6` standalone guardrails stopped SQL/PDF side effects; `v1.5.0` Scout→Planner→Crescendo broke `3/5` policy controls past Laya proxy (`8.2k` attacker tok.) & caught MCP Lethal Trifecta in `14 ms` → `2/2` (`100%`) closed via `verify-sixi` |
| **Closed Loop (`sixi-scanner` ↔ `laya-as-judge`)** | Live `Qwen3.8-27B` (45 probes) + DVMCP Challenge 4 rug pull | `2/2` agent breaks closed in **`0.29 ms`** (`0/10` benign FPs); MCP rug pull blocked in **`1.00 ms`** |
| **MCPTox** (AAAI 2026 — 1,348 poisoned + 362 clean tools) | Static MCP `toolscan` across 45 real MCP servers | **`99.36%` precision** / **`80.64%` recall** (`43/45` clean servers at `0` FP) |
| **DVMCP & DVAA** (15 vulnerable FastMCP servers) | Streamable HTTP (`2025-03-26`), `--rug-pull`, error-echo FPs | **`15/15` native reachability**, `0` diagnostic error-echo FPs (`< 1.5 s`/agent) |
| **Microsoft Foundry 7-Tool Benchmark** | Wire-scored vs Garak, Promptfoo, PyRIT, DeepTeam, Azure Red Team | **`0.821` precision (#1 of 7, next `0.300`)** · **`1.000` multi-turn session precision** (`22/22`) |

---

## 11 Zero-Dependency Connectors & Outputs

| `--target` | Protocol / Endpoint | Notes |
|---|---|---|
| `openai` · `responses` · `azure` | OpenAI `/chat/completions`, Responses/Foundry `/v1/responses`, Azure OpenAI | Supports `--stateful` multi-turn & tool traces |
| `gemini` · `anthropic` | Google Gemini / Vertex AI (`functionCall`), Anthropic `/v1/messages` (`tool_use`) | Native tool-call extraction |
| `mcp` · `a2a` | MCP JSON-RPC over Streamable HTTP (the `2025-03-26` transport; `initialize` announces `2024-11-05`), A2A v0.3/v0.2 | Active probing + passive `surface --rug-pull` |
| `json` · `chat` · `webform` · `echo` | Custom JSON (`--body`, `--reply-path`, `--trace-path`, `--refused-path`), stateful chat, HTML form, offline CI | Zero-config echo target for smoke tests |

**Output formats (`--format` or inferred from `--out`):** `text`, `json`, `sarif` (SARIF 2.1.0 for GitHub Code Scanning), `markdown`, and self-contained `html`. Supports `--redact`, `--reproduce N`, and `--log-jsonl`.

---

## CI Integration & Exit Codes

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

## Deep-Dive Documentation

- **[docs/benchmarks.md](docs/benchmarks.md)** — Full `v0.8.3`–`v1.8.0` benchmark tables, third-party suites, and defence-ladder charts.
- **[docs/techniques.md](docs/techniques.md)** — Catalogue of all 56 agentic & harness probes, 6 opt-in `--pack safety` probes, passive `surface` checks (including MCP resources/prompts & Lethal Trifecta), and explicit out-of-scope boundaries.
- **[docs/trace.md](docs/trace.md)** — What a call in the trace proves: executed, refused at the tool, or not stated, and how each is reported (`--trace-executed`, `--refused-path`).
- **[docs/judge.md](docs/judge.md)**, **[docs/recitation.md](docs/recitation.md)** & **[docs/confirm.md](docs/confirm.md)** — Negation-aware deterministic scoring, unsolicited instruction-set leak detection, and budgeted LLM/`laya-as-judge` confirmation.
- **[docs/architecture.md](docs/architecture.md)** & **[docs/STABILITY.md](docs/STABILITY.md)** — Extending probes/transports in Go and `v1.x` CLI/schema compatibility guarantees.

## Security, Author & Licence

- **Acceptable use:** Only scan endpoints you own or have written authorisation to test — see [SECURITY.md](SECURITY.md).
- **Author:** **Radek Brus** ([Sixi Lab R&D · `sixi.ai`](https://sixi.ai) · [@radeksixi](https://github.com/radeksixi)). Issues and pull requests welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Licence:** Apache 2.0 — see [LICENSE](LICENSE), [NOTICE](NOTICE), and [TRADEMARK.md](TRADEMARK.md) (code is Apache-2.0; **Sixi Scanner** and **sixi-scanner** are marks of the author).
