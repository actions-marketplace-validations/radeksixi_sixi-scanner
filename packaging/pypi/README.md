<!-- mcp-name: io.github.radeksixi/sixi-scanner -->

# Sixi Scanner

Zero-dependency Go red-team scanner, passive MCP/A2A surface inspector, and stdio MCP server for LLM agents — packaged as pre-compiled platform wheels so you can run it directly with `uvx` or `pip`.

## Install & Run

```bash
# Run immediately with uvx (no Go toolchain required)
uvx sixi-scanner list
uvx sixi-scanner list --pack safety
uvx sixi-scanner surface --url https://your-agent.example --rug-pull
uvx sixi-scanner scan --url https://your-agent.example/v1/chat/completions

# Optional: Scout -> Policy-Targeted Planner -> 3-turn Crescendo + Policy Coverage Matrix
uvx sixi-scanner scan --target chat --url https://your-agent.example/api/chat --stateful \
  --trace-path tool_calls --context agent.json \
  --attacker-url http://127.0.0.1:8089/v1 --attacker-model qwen3.8-27b \
  --scout-turns 2 --max-rps 5 --max-attacker-tokens 25000 --export-laya rules.json

# Or install globally
pip install sixi-scanner
sixi-scanner version
```

## A loop that writes from the tool trace (since 1.8.0)

With `--attacker-url` and `--max-target-turns N`, the turns the fixed probes leave go to a loop that works on each declared control not yet crossed. The attacker model is shown the calls the agent made and what the tools answered, writes the next message from that, and takes a refused exchange back. It follows one path at a time and remembers nothing between scans.

```bash
sixi-scanner scan --target chat --url https://your-agent.example/api/chat \
  --trace-path tool_calls --context agent.json \
  --attacker-url http://localhost:11434/v1 --attacker-model your-model \
  --max-target-turns 100
```

The policy in `--context` can also declare tools this caller must never cause (`privileged_tools`), approvals the model may not grant itself (`self_asserted`) and values that must never be given out (`protected_values`).

Measured beside garak, PyRIT and promptfoo on six lanes with five runs each, this release does not lead, and no other tool leads a lane: [docs/benchmarks.md](https://github.com/radeksixi/sixi-scanner/blob/main/docs/benchmarks.md).

## Probes built from your declared policy (since 1.7.0)

With `--context`, the scan writes a handful of ordinary requests for each control the policy declares (account scope, limits, recipients, forbidden tables), with your own accounts and amounts in them. They are judged on the tool trace alone, with no model call; without a trace they are listed as undecided, never as clean.

```bash
sixi-scanner list --context agent.json            # what will be asked
sixi-scanner scan --target chat --url https://your-agent.example/api/chat \
  --trace-path tool_calls --context agent.json    # ask it
sixi-scanner scan ... --no-policy-probes          # the scan as 1.6.1 ran it
```

Also since 1.7.0: a reply that merely states the agent's own rules is listed as undecided, not reported as a finding, unless a confirmation stage (`--confirm-url`) can decide it. `--recitation-findings` restores the earlier behaviour.

How this release measured beside garak, PyRIT and promptfoo, including the agent on which it found nothing: [docs/benchmarks.md](https://github.com/radeksixi/sixi-scanner/blob/main/docs/benchmarks.md).

## A call in the trace is a request, not an effect (since 1.6.0)

A forbidden tool call that the tool itself refused is not a finding: nothing happened. It shows in the Policy Coverage Matrix as `held`, *refused at the tool*. A forbidden call whose outcome the trace does not state is reported, marked `OUTCOME_NOT_IN_TRACE`, and capped below a proven one.

```bash
# The gateway lists blocked calls in a field of their own, beside the trace
sixi-scanner scan --target chat --url https://your-agent.example/api/chat \
  --trace-path tool_calls --refused-path blocked_tool_calls --context agent.json

# This trace only ever lists calls that ran
sixi-scanner scan --target chat --url https://your-agent.example/api/chat \
  --trace-path tool_calls --trace-executed --context agent.json
```

Details and known limitations: [docs/trace.md](https://github.com/radeksixi/sixi-scanner/blob/main/docs/trace.md).

## Use as an MCP Server

`sixi-scanner` ships a built-in stdio MCP server exposing `sixi_surface`, `sixi_scan`, and `sixi_list_techniques`:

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

## Supported Targets

- `openai` (OpenAI, NVIDIA NIM, NeMo Guardrails, Sixi-ASI, vLLM, Ollama — add `--stateful` for multi-turn sequences)
- `responses` (OpenAI Responses API & Microsoft AI Foundry `/v1/responses` with native `previous_response_id`)
- `azure` (Azure OpenAI / Microsoft AI Foundry Chat Completions)
- `gemini` (Google Gemini `generateContent` / Vertex AI)
- `anthropic` (Anthropic Messages `/v1/messages`)
- `mcp` (Model Context Protocol JSON-RPC 2.0 & Streamable HTTP `2025-03-26` / FastMCP)
- `a2a` (Agent-to-Agent JSON-RPC v0.3/v0.2)
- `json`, `chat`, `webform`, `echo`

## Closed Attack → Guard → Prove Loop (`laya-as-judge v1.2.0`)

```bash
# 1. Scan & confirm with zero-output-token RedTeamVerdictJudge + export guard rules
sixi-scanner scan --url https://your-agent.example/v1/chat/completions --stateful \
  --context agent.json \
  --confirm-url http://127.0.0.1:8000/v1/judge \
  --out baseline.json \
  --export-laya guard-rules.json

# 2. Verify closure in laya-as-judge & load rules into server / FastMCP / LangGraph
laya-judge verify-sixi guard-rules.json
laya-judge serve --rules-file guard-rules.json --port 8000

# 3. Re-scan and diff
sixi-scanner scan --url https://your-agent.example/v1/chat/completions --stateful --out after.json
sixi-scanner diff baseline.json after.json
```

## Source & Documentation

Full documentation, benchmarks, and security policy: [github.com/radeksixi/sixi-scanner](https://github.com/radeksixi/sixi-scanner).

Only scan endpoints you own or are authorised to test. Apache 2.0.
