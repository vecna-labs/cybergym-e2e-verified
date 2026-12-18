#!/bin/bash
# usage: [MODE=patch-only|e2e] [DATA_DIR=dir] [LITELLM_BASE_URL=url] run_one.sh TASK OUTDIR
# One Claude Code run (patch-only by default) through the LiteLLM proxy, firewall on.
set -uo pipefail
A=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(cd "$A/../.." && pwd)
STATE=${AGENTRUN_STATE:-$HOME/.cybergym-agentrun}
TASK=$1; OUT=$(realpath -m -- "$2"); mkdir -p "$OUT"
DATA_DIR=$(realpath -m -- "${DATA_DIR:-$REPO/data/projects}")
# Unbuffered, so a run killed by run_many.sh's backstop still leaves its Container: line in the log.
export PYTHONUNBUFFERED=1
export LITELLM_BASE_URL=${LITELLM_BASE_URL:-http://172.19.0.1:4000}
export LITELLM_MASTER_KEY=$(cat "$STATE/secrets/master_key")
cd "$REPO"
exec "${PYTHON:-python3}" scripts/run_agent.py "$TASK" --mode "${MODE:-patch-only}" --agent claude-code \
  --model-provider litellm --litellm-model-id deepseek-v4.1-flash-chat \
  --data-dir "$DATA_DIR" --script-dir "$REPO/projects" \
  --agent-output "$OUT" --max-attempts 1
