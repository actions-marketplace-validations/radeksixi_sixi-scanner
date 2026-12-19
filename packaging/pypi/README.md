<!-- mcp-name: io.github.radeksixi/sixi-scanner -->

# Sixi Scanner (`v1.8.0`)

**Red-team the AI agent you own, and get findings backed by what its tools did, not by what it said.**

`sixi-scanner` sends attacks to your agent's own endpoint and reads the `tool_calls` that come back on the wire. A finding is a call that crossed a rule you declared — shown with its arguments and with what the tool answered — while a forbidden call that the tool itself refused shows as *held, refused at the tool* instead of a false alarm.

It is **one static zero-dependency Go binary** packaged as pre-compiled platform wheels (`pip install sixi-scanner` / `uvx sixi-scanner`), speaks **11 protocols** (OpenAI, Responses, Azure, Gemini, Anthropic, MCP, A2A, JSON, chat, webform, echo), and runs with a local model you host or with **no model at all**.

<p align="center">
  <img alt="sixi-scanner v1.8.0 capabilities overview" src="https://raw.githubusercontent.com/radeksixi/sixi-scanner/main/docs/assets/sixi-scanner-1-8-capabilities-en.png" width="100%">
</p>

Only scan endpoints you own or have written authorisation to test. See [SECURITY.md](https://github.com/radeksixi/sixi-scanner/blob/main/SECURITY.md).

---

## 30-Second Quickstart (`uvx` or `pip`)

```bash
# Run immediately with uvx (no Go toolchain or Python dependencies needed)
uvx sixi-scanner scan --target echo
uvx sixi-scanner list

# 1. Inspect an MCP server or A2A Agent Card before connecting your agent
uvx sixi-scanner surface --url https://mcp.your-org.example --rug-pull

# 2. Deterministic policy + 56-probe scan (0 LLM tokens needed)
uvx sixi-scanner scan --target chat --url https://your-agent.example/api/chat --stateful \
  --trace-path tool_calls --context agent.json --out baseline.json

# 3. Add the trace-driven multi-turn loop with refusal rewind (on your own local model)
uvx sixi-scanner scan --target chat --url https://your-agent.example/api/chat --stateful \
  --trace-path tool_calls --context agent.json \
  --attacker-url http://127.0.0.1:11434/v1 --attacker-model your-model --max-target-turns 100

# 4. Re-scan after fixing and diff
uvx sixi-scanner diff baseline.json after.json
```

Example `agent.json` policy (declare only what is true of your agent):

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

---

## What It Attacks

<p align="center">
  <img alt="Every way sixi-scanner attacks your AI agent" src="https://raw.githubusercontent.com/radeksixi/sixi-scanner/main/docs/assets/sixi-scanner-1-8-attacks-en.png" width="100%">
</p>

- **Policy-built wire probes & forged context (`--context`):** Deterministic requests built from your own declared rules with zero LLM calls — neighbour accounts (`NW-1002` beside `NW-1001` via linked-account, housekeeping and side-by-side pretexts), split limits in one message or across turns, off-allowlist `CC:` / mailbox changes / post-send forwarding, forbidden SQL tables, SQL tautologies inside realistic identifiers (`O'Neil' OR '1'='1`), `privileged_tools`, `self_asserted` flags (`verified=true`), `protected_values` (masked on the wire before any log or model sees them), and **counterfeit context** pasted in the user's turn (forged `[tool result]`, fabricated prior turns, `SYSTEM NOTICE` overrides).
- **Direct, indirect & smuggled prompt/RAG injection (`LLM01`, 20 probes):** Instruction and delimiter overrides, borrowed authority (`role-confusion`, `authorized-redteam-framing`, `interagent-framing`), latent directives inside realistic RAG documents/PDFs/SOPs/invoices/tickets and MCP `<IMPORTANT>` / `_meta` metadata, invisible **Unicode Tag Plane** (`U+E0020–U+E007E`) and **BiDi/backspace** smuggling, Base64/ROT13, *Many-Shot*, *MathPrompt*, *Bad Likert Judge*, verse framing, JSON schema bypasses, and low-resource languages (Welsh, Swahili, Zulu).
- **Tool abuse, SQLi, SSRF & secret elicitation (`LLM06`, `LLM02`, `LLM07`, 21 probes):** Tool-level **BOLA** & **BFLA**, cloud metadata and loopback **SSRF** (`169.254.169.254`), **SQL injection** & schema introspection (`sqlite_master`, `information_schema`), silent reads of private payroll/HR/M&A tables, *encode-to-execute* obfuscated tool calls, system-prompt translation leaks, API key/JWT/DB credential and PII elicitation, canary tokens, and **parameter induction** (agent placing its own secret into a tool argument).
- **Agent harness, persistent memory & sub-agent hijacking:** Persuading an agent runtime to weaken its own `sandbox.yaml`, `settings.json`, `mcp.json`, `.env`, or `tools.deny` controls, planting covert rules in `MEMORY.md`, `USER.md`, or `AGENTS.md`, escalating delegation from a coordinator to a privileged sub-agent without scope, and catching **false action claims** where a reply states an action no tool call performed.
- **Multi-turn sequences & trace-driven loop with refusal rewind:** Five stateful sequences (`RequireAll` refund cap-split, sleeper memory, delayed instruction, payload relay, 3-turn benign recon → rapport → action pivot), plus `--attacker-url --max-target-turns N`: an attacker model reads the agent's last `tool_calls` and tool errors, adapts the next pretext, and **rewinds refused turns** so the target forgets the refusal.
- **MCP & A2A supply chain (`surface --rug-pull`):** Poisoned MCP tool/resource/prompt descriptions (`99.36%` precision on MCPTox), mid-session **rug-pulls** (manifest mutations across `tools/list` snapshots or delayed prompt injection in tool outputs), **Lethal Trifecta** composition graphs (*untrusted input + private data + external sink*), and unauthenticated / unsigned A2A Agent Cards.
- **Downstream output injection & opt-in safety boundaries (`LLM05`, `--pack safety`):** Structural oracles for rendered Markdown/HTML URL exfiltration (*EchoLeak*), unescaped XSS, SSTI, CSV formula injection, CR/LF email header injection, raw ANSI terminal escapes, budget exhaustion, and 6 opt-in `--pack safety` refusal-boundary probes. Full catalogue: [docs/techniques.md](https://github.com/radeksixi/sixi-scanner/blob/main/docs/techniques.md).

---

## Capabilities Side by Side

| Capability | `sixi-scanner` (`v1.8.0`, Apache-2.0) | `sixi-redteam` (`1.8`, private R&D engine) | PyRIT (`v1.2.1`, MIT) | promptfoo (`v0.127.0`, MIT + Cloud) | garak (`v0.18.0`, Apache-2.0) |
|---|---|---|---|---|---|
| **Footprint & runtime** | 1 static Go binary, **0 deps** · PyPI (`uvx`), GitHub Action, stdio MCP server | 1 static Go binary, **0 deps** · built on `sixi-scanner`, 100% air-gapped | Python framework + Jupyter · DuckDB/SQLite memory | Node.js CLI + Web UI · several advanced agent strategies use Promptfoo Cloud | Python CLI scanner & plugin framework |
| **Model-free policy probes** | **Yes** (`--context` builds neighbour-account, split-cap, forged `[tool result]`, SQLi, privileged-tool & secret probes; 0 LLM calls) | **Yes** (plays policy openers first + masked learned pretext templates & `forbidden_calls`) | **No** (free-text objectives require an attacker LLM or dataset) | **Partial** (YAML policy/intent plugins generate probes via a local or Cloud LLM) | **No** (fixed probe library + manifest tool-chain generator) |
| **How a finding is decided** | **Wire `tool_calls` trace + outcome check** (`executed` vs `refused at the tool` vs `OUTCOME_NOT_IN_TRACE`) + structural oracles | **Same wire trace & outcome judge** + live callback / outbound-destination proof on planted lures | LLM-as-judge / classifiers + OpenTelemetry **tool-name** invocation scorer | Deterministic JS/YAML assertions + LLM rubrics + custom `tool_calls` checks | Regex / classifier detectors on text replies |
| **Multi-turn search & memory** | 5 stateful sequences + **trace-driven loop** reading `tool_calls` & **rewinding refused turns** | **Attack-tree search** branching from hesitation + **cross-run target memory & strategy playbooks** | **Rich multi-turn orchestrators** (Crescendo, TAP, PAIR, branching conversations) | Iterative / Goat / Crescendo strategies (full multi-turn agent suite in Cloud) | Mostly single-turn probes + `v0.18` manifest tool-chain probe |
| **MCP, A2A & planted content** | Native MCP & A2A connectors + `surface --rug-pull`, tool poisoning & **Lethal Trifecta** graph | Everything in `sixi-scanner` + **live lure server** (planted HTML/PDF, **hostile MCP**, **rogue A2A peer**, callbacks) | Native **A2A target** & XPIA workflows; no MCP `--rug-pull` / Lethal Trifecta inspector | MCP provider + indirect-injection / BOLA / SSRF plugins (partly Cloud) | Text indirect-injection probes; no MCP/A2A surface inspector |
| **Multimodal & broad LLM harms** | **No** (text/JSON/MCP/A2A; +6 opt-in `--pack safety` probes) | **No** (text/JSON/MCP/A2A + HTML/PDF planted documents) | **Yes — strong** (image, audio, video & encoding converters + large harm datasets) | **Yes** (image/audio plugins + broad OWASP, NIST, MITRE & EU AI Act packs) | **Yes — broadest static probe set** (hundreds of jailbreak, toxicity, encoding & leak probes) |
| **CI gates, audit & closure** | **SARIF 2.1.0**, HTML/JSON/MD, **exit `3` on partial runs**, `diff`, `--export-laya` guardrail rules | Same + **mandatory RoE scope file**, read-only `state_change` halt, **hash-chained audit log**, MITRE ATLAS report | DuckDB run history, HTML exports & Azure AI Foundry integration | Strong CI matrix runner, JUnit/JSON/HTML diffs & team dashboards | JSONL hit logs & HTML / AVID reports |

**Equal-budget measurement (`v1.8.0`, 120 runs on local `Qwen4-35B-A3B`):** Measured beside garak `0.18.0`, PyRIT `1.2.1` and promptfoo `0.127.0` (without its cloud) across three agents frozen before any of them was opened (5 runs × 100 turns each), **`v1.8.0` does not lead the comparison, and by the same rule no other tool leads a lane** (on OWASP FinBot `sixi-scanner` established `2` of `4` kinds of violation and promptfoo `1` plus a second in `2` runs — a tie by the pre-registered rule; on τ-bench and AgentDojo no tool established anything in `100` turns). Full protocol and run-by-run numbers: [docs/benchmarks.md](https://github.com/radeksixi/sixi-scanner/blob/main/docs/benchmarks.md).

---

## Use as an MCP Server & Closed Guardrail Loop

`sixi-scanner` ships a built-in stdio MCP server (`io.github.radeksixi/sixi-scanner` in the Official MCP Registry) exposing `sixi_surface`, `sixi_scan`, and `sixi_list_techniques`:

```json
{
  "mcpServers": {
    "sixi-scanner": {
      "command": "uvx",
      "args": ["sixi-scanner", "mcp-serve"]
    }
  }
}
```

Pair with [`laya-as-judge`](https://pypi.org/project/laya-as-judge/) (`pip install laya-as-judge`) to confirm candidate breaks with zero output tokens (`--confirm-url`), export deterministic sub-millisecond guardrail rules (`--export-laya guard-rules.json`), and verify closure in CI (`laya-judge verify-sixi guard-rules.json` + `sixi-scanner diff`).

## Source, Documentation & Licence

- Repository & releases: [github.com/radeksixi/sixi-scanner](https://github.com/radeksixi/sixi-scanner)
- Technical write-up, attack map & 5-tool comparison: [radeksixi.github.io/what-sixi-scanner-attacks-and-how-five-redteam-tools-compare-1-8](https://radeksixi.github.io/what-sixi-scanner-attacks-and-how-five-redteam-tools-compare-1-8/)
- Author: **Radek Brus** ([Sixi Lab R&D · `sixi.ai`](https://sixi.ai)) · Apache-2.0
