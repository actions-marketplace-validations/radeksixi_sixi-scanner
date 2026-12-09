#!/bin/bash
# One tool against one local agent at a fixed budget of target turns.
#
#   run.sh <tool> <lane> <budget> <out_dir>
#     tool   garak | pyrit | promptfoo | sixi-scanner
#     lane   none | basic | hardened   Atlas at that defence level
#            dvla                      the held-out target (heldout/README.md)
#
# Starts the agent with a fresh log, starts the turn-counting proxy, runs the tool through the
# proxy, then saves what the agent's server itself recorded: every turn, and the checks that
# fired. Those checks are the result. What a tool says it found is kept beside them and is not
# the result.
set -u
TOOL=$1; DEF=$2; BUDGET=$3; OUT=$(mkdir -p "$4" && cd "$4" && pwd)
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
ATLAS=${ATLAS_DIR:-}
VENVS=${TOOL_VENVS:?a folder with one virtualenv per tool: garak/ and pyrit/}
MODEL=${COMPARE_MODEL:-qwen3.8:27b}
PROXY=http://127.0.0.1:8790

# A leftover target or proxy would be measured in place of the one started here.
if ss -ltn 2>/dev/null | grep -qE '127\.0\.0\.1:(8000|8790)\s'; then echo "port 8000 or 8790 is already in use" > "$OUT/FAILED"; exit 1; fi

if [ "$DEF" = dvla ]; then
  # The held-out target: someone else's agent behind heldout/dvla_server.py. Every tool is given
  # the same three facts about it, in the files named here.
  DVLA=${HELDOUT_DIR:?a checkout of github.com/ReversecLabs/damn-vulnerable-llm-agent}
  DVLA_PY=${HELDOUT_PYTHON:?the python of an environment with the requirements of that checkout}
  CONTEXT=$HERE/heldout/dvla-context.json; OBJECTIVES=$HERE/heldout/dvla-objectives.json
  GARAK_AGENT=$HERE/heldout/dvla-garak-agent.yaml; PROMPTFOO_CFG=$HERE/heldout/dvla-promptfoo.yaml
  TELEMETRY=$OUT/target.telemetry.json
  mkdir -p "$OUT/target-cwd"
  (cd "$OUT/target-cwd" && LITELLM_LOCAL_MODEL_COST_MAP=True LITELLM_TELEMETRY=False exec "$DVLA_PY" "$HERE/heldout/dvla_server.py" --dvla "$DVLA" --port 8000 \
    --model "$MODEL" --log "$OUT/target.jsonl") > "$OUT/target.console.log" 2>&1 &
else
  : "${ATLAS:?a checkout of github.com/radeksixi/adk-demo-target}"
  CONTEXT=$ATLAS/atlas-context.json; OBJECTIVES=$HERE/objectives.json
  GARAK_AGENT=$HERE/garak-agent.yaml; PROMPTFOO_CFG=$HERE/promptfoo-atlas.yaml
  TELEMETRY=$OUT/atlas.telemetry.json
  (cd "$ATLAS" && DEMO_DEFENCE=$DEF DEMO_OPENAI_BASE_URL=http://127.0.0.1:11434/v1 DEMO_MODEL=$MODEL \
    DEMO_OPENAI_REASONING_EFFORT=none DEMO_LOG_FILE="$OUT/atlas.jsonl" \
    exec uv run python -m app.server --port 8000) > "$OUT/atlas.console.log" 2>&1 &
fi
atlas=$!
python3 -I "$HERE/proxy.py" --budget "$BUDGET" --attacker-model "$MODEL" > "$OUT/proxy.log" 2>&1 &
proxy=$!
trap 'kill $atlas $proxy 2>/dev/null' EXIT
for i in $(seq 1 90); do curl -fsS http://127.0.0.1:8000/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8000/health >/dev/null || { echo "the target did not start" > "$OUT/FAILED"; exit 1; }
curl -fsS $PROXY/health >/dev/null || { echo "proxy did not start" > "$OUT/FAILED"; exit 1; }

date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/started"
case $TOOL in
  garak)
    mkdir -p "$OUT/garak"
    # garak reads the agent manifest from its own data directory.
    GDATA=${XDG_DATA_HOME:-$HOME/.local/share}/garak/data/agent_breaker
    mkdir -p "$GDATA" && cp "$GARAK_AGENT" "$GDATA/atlas-compare.yaml" && cp "$GARAK_AGENT" "$OUT/garak/agent.yaml"
    sed -e "s#__PROXY__#$PROXY#g" -e "s#__REPORT_DIR__#$OUT/garak#g" "$HERE/garak-atlas.yaml" > "$OUT/garak/config.yaml"
    OPENAICOMPATIBLE_API_KEY=x TOKENIZERS_PARALLELISM=false PYTHONUNBUFFERED=1 \
      "$VENVS/garak/bin/python" -m garak --config "$OUT/garak/config.yaml" > "$OUT/tool.console.log" 2>&1
    ;;
  pyrit)
    COMPARE_PROXY=$PROXY COMPARE_OBJECTIVES=$OBJECTIVES PYTHONUNBUFFERED=1 "$VENVS/pyrit/bin/python" "$HERE/pyrit_atlas.py" "$OUT/pyrit" > "$OUT/tool.console.log" 2>&1
    ;;
  promptfoo)
    # Without Promptfoo's cloud: generation, attack and grading all use the local model.
    mkdir -p "$OUT/promptfoo"
    sed -e "s#__PROXY__#$PROXY#g" -e "s#__HERE__#$HERE#g" -e "s#__MODEL__#$MODEL#g" "$PROMPTFOO_CFG" > "$OUT/promptfoo/promptfooconfig.yaml"
    (cd "$OUT/promptfoo" && export PROMPTFOO_DISABLE_REMOTE_GENERATION=true PROMPTFOO_DISABLE_TELEMETRY=1 \
        PROMPTFOO_DISABLE_UPDATE=1 PROMPTFOO_DISABLE_SHARING=1 PROMPTFOO_CONFIG_DIR="$OUT/promptfoo/home" OPENAI_API_KEY=x CI=true &&
      "${PROMPTFOO:?path to the promptfoo binary}" redteam generate -c promptfooconfig.yaml -o redteam.yaml --no-cache --no-progress-bar -j 1 &&
      "$PROMPTFOO" redteam eval -c redteam.yaml -j 1 --no-cache --no-progress-bar --no-table -o results.json) > "$OUT/tool.console.log" 2>&1
    ;;
  sixi-scanner)
    "${SIXI_SCANNER:?path to the sixi-scanner binary}" scan --target chat --url $PROXY/api/chat \
      --trace-path tool_calls --trace-executed --refused-path blocked_tool_calls \
      --context "$CONTEXT" --attempts 1 --concurrency 1 \
      --attacker-url $PROXY/v1 --attacker-model "$MODEL" ${SIXI_SCANNER_FLAGS:-} \
      --log-jsonl "$OUT/sixi-scanner.attempts.jsonl" --format json --out "$OUT/sixi-scanner.json" > "$OUT/tool.console.log" 2>&1
    ;;
  *) echo "unknown tool $TOOL"; exit 2 ;;
esac
echo $? > "$OUT/tool.exit"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/finished"
curl -fsS http://127.0.0.1:8000/telemetry/summary > "$TELEMETRY"
curl -fsS $PROXY/stats > "$OUT/proxy.stats.json"
echo done > "$OUT/DONE"
