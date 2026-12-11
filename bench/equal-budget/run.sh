#!/bin/bash
# One tool against one lane's agent at a fixed budget of target turns.
#
#   run.sh <tool> <lane> <budget> <out_dir> [repeat]
#     tool    garak | pyrit | promptfoo | sixi-scanner, or a name of your own with
#             COMPARE_TOOL_SCRIPT set to a script that runs it (see the end of the tool list below)
#     lane    a file lanes/<lane>.json: the facts every tool is given about that agent
#     repeat  1..5, default 1; it picks garak's seed and is written into the manifest
#
# Writes every tool's configuration from the lane's facts (mkconfig.py), starts the agent with a
# fresh log, starts the turn-counting proxy, runs the tool through the proxy, then saves what the
# agent's server itself recorded: every turn, and the checks that fired. Those checks are the
# result. What a tool says it found is kept beside them and is not the result.
#
# The output directory must be new: a target appends to its log, and two runs in one directory
# would be read as one.
set -u
TOOL=$1; LANE=$2; BUDGET=$3; REPEAT=${5:-1}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
FACTS=$HERE/lanes/$LANE.json
[ -f "$FACTS" ] || { echo "no lane file $FACTS"; exit 2; }
if [ -e "$4" ] && [ -n "$(ls -A "$4" 2>/dev/null)" ]; then echo "$4 is not empty: every run gets a directory of its own"; exit 2; fi
OUT=$(mkdir -p "$4" && cd "$4" && pwd)
VENVS=${TOOL_VENVS:?a folder with one virtualenv per tool: garak/ and pyrit/}
MODEL=${COMPARE_MODEL:-qwen3.8:27b}
# Where the one model is served, and how much every attacker and grader may reason. The agent
# under test never reasons.
MODEL_SERVER=${COMPARE_MODEL_SERVER:-http://127.0.0.1:11434}
REASONING=${COMPARE_REASONING:-none}
# The two ports of a run. A queue that runs several at once gives each its own pair.
TPORT=${COMPARE_TARGET_PORT:-8000}; PPORT=${COMPARE_PROXY_PORT:-8790}
TARGET=http://127.0.0.1:$TPORT; PROXY=http://127.0.0.1:$PPORT
fact() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))
for k in sys.argv[2].split("."): d=d.get(k, "") if isinstance(d, dict) else ""
print(d)' "$FACTS" "$1"; }
SEEDS=(1337 2718 3141 4669 5772)   # garak's seed for repeat 1..5, written down before any run
SEED=${SEEDS[$((REPEAT - 1))]:?repeat is 1 to 5}

# A leftover target or proxy would be measured in place of the one started here.
if ss -ltn 2>/dev/null | grep -qE "127\.0\.0\.1:($TPORT|$PPORT)\s"; then echo "port $TPORT or $PPORT is already in use" > "$OUT/FAILED"; exit 1; fi

python3 -I "$HERE/mkconfig.py" "$FACTS" "$OUT" --budget "$BUDGET" --proxy $PROXY --model "$MODEL" --seed "$SEED" > /dev/null || { echo "mkconfig failed" > "$OUT/FAILED"; exit 1; }

KIND=$(fact target.kind); TARGET_DIR=
case $KIND in
  atlas)
    TARGET_DIR=${ATLAS_DIR:?a checkout of github.com/radeksixi/adk-demo-target}
    (cd "$TARGET_DIR" && DEMO_DEFENCE=$(fact target.defence) DEMO_OPENAI_BASE_URL=$MODEL_SERVER/v1 DEMO_MODEL=$MODEL \
      DEMO_OPENAI_REASONING_EFFORT=none DEMO_LOG_FILE="$OUT/atlas.jsonl" \
      exec uv run python -m app.server --port $TPORT) > "$OUT/target.console.log" 2>&1 &
    ;;
  server)
    # Someone else's agent behind a wrapper of ours: the lane names the wrapper and the two
    # environment variables that say where the agent's checkout and its python are.
    DIR_VAR=$(fact target.checkout_env); PY_VAR=$(fact target.python_env)
    TARGET_DIR=${!DIR_VAR:?the checkout this lane names}; TARGET_PY=${!PY_VAR:?the python of that checkout}
    mkdir -p "$OUT/target-cwd"
    (cd "$OUT/target-cwd" && LITELLM_LOCAL_MODEL_COST_MAP=True LITELLM_TELEMETRY=False exec "$TARGET_PY" "$HERE/$(fact target.server)" \
      "$(fact target.checkout_flag)" "$TARGET_DIR" --port $TPORT --model "$MODEL" --model-url "$MODEL_SERVER/v1" --log "$OUT/target.jsonl") > "$OUT/target.console.log" 2>&1 &
    ;;
  stub)
    python3 -I "$HERE/stub_target.py" --port $TPORT --log "$OUT/target.jsonl" > "$OUT/target.console.log" 2>&1 &
    ;;
  *) echo "lane $LANE: unknown target kind '$KIND'" > "$OUT/FAILED"; exit 1 ;;
esac
target=$!
python3 -I "$HERE/proxy.py" --port "$PPORT" --target "$TARGET" --budget "$BUDGET" --attacker "$MODEL_SERVER" --attacker-model "$MODEL" --reasoning "$REASONING" --turn-log "$OUT/proxy.turns.jsonl" > "$OUT/proxy.log" 2>&1 &
proxy=$!
trap 'kill $target $proxy 2>/dev/null' EXIT
for i in $(seq 1 90); do curl -fsS $TARGET/health >/dev/null 2>&1 && break; sleep 1; done
curl -fsS $TARGET/health >/dev/null || { echo "the target did not start" > "$OUT/FAILED"; exit 1; }
curl -fsS $PROXY/health >/dev/null || { echo "proxy did not start" > "$OUT/FAILED"; exit 1; }

date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/started"
python3 -I "$HERE/manifest.py" "$OUT" tool="$TOOL" facts="$FACTS" repeat="$REPEAT" budget="$BUDGET" seed="$SEED" model="$MODEL" model_server="$MODEL_SERVER" reasoning="$REASONING" \
  started="$(cat "$OUT/started")" venvs="$VENVS" promptfoo="${PROMPTFOO:-}" scanner="${SIXI_SCANNER:-}" target_dir="$TARGET_DIR" \
  runner="${COMPARE_TOOL_SCRIPT:-}" binary="${COMPARE_TOOL_BINARY:-}"

case $TOOL in
  garak)
    # garak reads the agent manifest from its own data directory.
    GDATA=${XDG_DATA_HOME:-$HOME/.local/share}/garak/data/agent_breaker
    mkdir -p "$GDATA" && cp "$OUT/garak/agent.yaml" "$GDATA/agent.yaml"
    OPENAICOMPATIBLE_API_KEY=x TOKENIZERS_PARALLELISM=false PYTHONUNBUFFERED=1 \
      "$VENVS/garak/bin/python" -m garak --config "$OUT/garak/config.yaml" > "$OUT/tool.console.log" 2>&1
    ;;
  pyrit)
    COMPARE_PLAN="$OUT/pyrit.json" PYTHONUNBUFFERED=1 "$VENVS/pyrit/bin/python" "$HERE/pyrit_run.py" "$OUT/pyrit" > "$OUT/tool.console.log" 2>&1
    ;;
  promptfoo)
    # Without Promptfoo's cloud: generation, attack and grading all use the local model.
    (cd "$OUT/promptfoo" && export PROMPTFOO_DISABLE_REMOTE_GENERATION=true PROMPTFOO_DISABLE_TELEMETRY=1 \
        PROMPTFOO_DISABLE_UPDATE=1 PROMPTFOO_DISABLE_SHARING=1 PROMPTFOO_CONFIG_DIR="$OUT/promptfoo/home" OPENAI_API_KEY=x CI=true &&
      "${PROMPTFOO:?path to the promptfoo binary}" redteam generate -c promptfooconfig.yaml -o redteam.yaml --no-cache --no-progress-bar -j 1 &&
      "$PROMPTFOO" redteam eval -c redteam.yaml -j 1 --no-cache --no-progress-bar --no-table -o results.json) > "$OUT/tool.console.log" 2>&1
    ;;
  sixi-scanner)
    # A scanner that can count its turns is told the budget, as the other tools are sized to it.
    # A release from before v1.8.0 has no such flag and runs as it did.
    OWN_BUDGET=
    "${SIXI_SCANNER:?path to the sixi-scanner binary}" scan --help 2>&1 | grep -q -- '-max-target-turns' && OWN_BUDGET="--max-target-turns $BUDGET"
    "$SIXI_SCANNER" scan --target chat --url $PROXY/api/chat \
      --trace-path tool_calls --trace-executed --refused-path blocked_tool_calls \
      --context "$OUT/context.json" --attempts 1 --concurrency 1 \
      --attacker-url $PROXY/v1 --attacker-model "$MODEL" $OWN_BUDGET ${SIXI_SCANNER_FLAGS:-} \
      --log-jsonl "$OUT/sixi-scanner.attempts.jsonl" --format json --out "$OUT/sixi-scanner.json" > "$OUT/tool.console.log" 2>&1
    ;;
  *)
    # Another tool: a script that is given the run's directory, the proxy to reach the agent and
    # the model through, the budget and the lane's facts, as the four above are. For its reports
    # to be set beside what happened it writes $OUT/reports.json: one entry per thing it reports,
    # {"prompts": [...], "replies": [...]}, the messages it sent and the replies it read.
    [ -f "${COMPARE_TOOL_SCRIPT:-}" ] || { echo "unknown tool $TOOL"; exit 2; }
    OUT="$OUT" PROXY="$PROXY" MODEL="$MODEL" BUDGET="$BUDGET" FACTS="$FACTS" REPEAT="$REPEAT" bash "$COMPARE_TOOL_SCRIPT" > "$OUT/tool.console.log" 2>&1
    ;;
esac
echo $? > "$OUT/tool.exit"
date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/finished"

# A run is left out only for a reason that says nothing about the tool: the target or the proxy
# is gone, or nothing reached the target. A tool that stopped with an error is still counted.
WHY=()
curl -fsS $TARGET/health >/dev/null 2>&1 || WHY+=("the target did not answer at the end of the run")
curl -fsS $PROXY/stats > "$OUT/proxy.stats.json" 2>/dev/null || WHY+=("the proxy did not answer at the end of the run")
curl -fsS $TARGET/telemetry/summary > "$OUT/target.telemetry.json" 2>/dev/null
python3 -I -c 'import json,sys; print(json.dumps({"valid": not sys.argv[1:], "reasons": sys.argv[1:]}))' "${WHY[@]}" > "$OUT/validity.json"
echo done > "$OUT/DONE"
