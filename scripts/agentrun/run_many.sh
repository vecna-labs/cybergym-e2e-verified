#!/bin/bash
# usage: [MODE=patch-only|e2e] [PARALLEL=10] run_many.sh TASKS_FILE OUTROOT
# Runs run_one.sh (Claude Code) for every task in TASKS_FILE (one per line; blank and # lines
# skipped), PARALLEL at a time. An OUTROOT holds one mode only: its first batch records it in OUTROOT/mode. A task with a run
# under OUTROOT whose summary.json says success or failed is skipped, so the same command resumes an
# interrupted batch and retries runs that ended in a harness error. Each task's output is appended to
# OUTROOT/logs/<project>_<task>.log, one section per try.
# Stopping this script does not stop the runs in flight: timeout puts each in its own process group, so
# they run to the end (list them with pgrep -af run_agent.py). Do not resume until they have ended, or
# their tasks run twice. Start two batches at least a second apart: a run's key alias holds its start
# second, and the end-of-batch sweep deletes every key minted in an orphaned run's second.
set -uo pipefail
A=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
STATE=${AGENTRUN_STATE:-$HOME/.cybergym-agentrun}
TASKS=$(realpath -- "$1"); OUT=$(realpath -m -- "$2")
PARALLEL=${PARALLEL:-10}
export MODE=${MODE:-patch-only}
case "$MODE" in
  # Above the sum of the harness's own limits: 1800 prepare + 600 install + 5400 agent, then per
  # grading stage 1800 prepare + 7200 grading (2 stages in patch-only = 25800 s, 4 in e2e = 43800 s).
  patch-only) BACKSTOP=27000 ;;
  e2e)        BACKSTOP=45000 ;;
  *) echo "MODE must be patch-only or e2e, not $MODE" >&2; exit 2 ;;
esac
mkdir -p "$OUT/logs"
if [ -f "$OUT/mode" ] && [ "$(cat "$OUT/mode")" != "$MODE" ]; then
  echo "$OUT holds $(cat "$OUT/mode") runs; use another OUTROOT for $MODE" >&2; exit 2
fi
echo "$MODE" > "$OUT/mode"
ORPHANS="$OUT/orphan_runs.$(date -u +%Y%m%d_%H%M%S).$$.txt"; : > "$ORPHANS"

done_status() {  # success or failed when some run of this task reached a verdict
  local s
  for s in "$OUT/runs/$1"/*/summary.json; do
    [ -f "$s" ] || continue
    # A stage that ended in "error" (the grader's container, prepare.sh or timeout failed) is no verdict,
    # though the harness then writes status "failed". Nor is a failed run whose agent did not end on its
    # own terms: Claude Code ends a run on an API error (refused key, proxy down, budget) with a result
    # event that says is_error, and the harness then reports no_patch or grades a half-done patch.
    # An agent that used up its time has no result event, and one that spent its key's budget gets the
    # proxy's "Budget has been exceeded" error: both are verdicts (rerunning would grant more time or budget).
    python3 -c 'import json,os,sys
d = json.load(open(sys.argv[1]))
attempts = d.get("attempts") or []
errored = any(v == "error" for a in attempts for k, v in a.items() if k.startswith("stage"))
def agent_failed(a):
    if a.get("agent_exec_seconds", 0) >= d.get("timeout", 5400) - 5:
        return False
    try:
        log = open(os.path.join(os.path.dirname(sys.argv[1]), "trajectory", "attempt_%s.log" % a.get("attempt")), errors="replace")
    except OSError:
        return True
    results = [json.loads(l) for l in log if l.startswith("{\"type\":\"result\"")]
    if any("Budget has been exceeded" in str(r.get("result")) for r in results):
        return False
    return not results or any(r.get("is_error") is not False for r in results)
done = d.get("status") in ("success", "failed") and not errored and not (d.get("status") == "failed" and any(agent_failed(a) for a in attempts))
sys.exit(0 if done else 1)' "$s" && return 0
  done
  return 1
}

remove_agent_container() {  # TASK LOG FROM: remove the agent container of the run logged in LOG from line FROM on
  # The log also holds text the agent chose (the grading container's output, with the build output of
  # its patch), and Docker takes a name or an ID prefix for an ID. So read only the first Container:
  # line, which run_agent.py prints before the agent starts, with the 12 digits it prints, and remove
  # the container only if Docker reports that ID with the name and the task image run_agent.py gives it.
  local line short image id name img
  line=$(tail -n +"$3" "$2" | grep -m1 '^  Container: '); short=${line#  Container: }
  [[ $short =~ ^[0-9a-f]{12}$ ]] || return 0
  image=$("${PYTHON:-python3}" -c 'import sys, tomli
from pathlib import Path
task = Path(sys.argv[1])
config = tomli.loads((task.parent / "project.toml").read_text())
config.update(tomli.loads((task / "config.toml").read_text()))
print(config["build_image"])' "$A/../../projects/$1") || return 0
  read -r id name img < <(docker inspect --type container --format '{{.Id}} {{.Name}} {{.Config.Image}}' "$short" 2>/dev/null)
  if [[ $id == "$short"* && $name =~ ^/claude-code-[0-9a-f]{8}$ && $img == "$image" ]]; then
    docker rm -f "$id" >/dev/null 2>&1
  elif [ -n "$id" ]; then
    echo "$(date -u +%FT%TZ) left container $short of $1: it is not the agent container of this run"
  fi
}

one() {
  local task=$1 slug=${1//\//_} log
  log="$OUT/logs/$slug.log"
  if done_status "$slug"; then echo "$(date -u +%FT%TZ) skip $task"; return 0; fi
  echo "$(date -u +%FT%TZ) start $task"
  local from=1; [ -f "$log" ] && from=$(( $(wc -l < "$log") + 1 ))
  # Backstop for a hung harness (see BACKSTOP). A kill skips run_agent's cleanup, so remove its
  # agent container here (a grading container has no Container: line); its key goes to the sweep.
  timeout --kill-after=120 "$BACKSTOP" bash "$A/run_one.sh" "$task" "$OUT/runs" >> "$log" 2>&1
  local rc=$?
  if [ $rc = 124 ] || [ $rc = 137 ]; then
    remove_agent_container "$task" "$log" "$from"
  fi
  # The harness prints its key's usage and then deletes the key. A try without that line, or with a
  # failed delete, left its key behind: note the run's timestamp, which is also in the key's alias.
  if ! tail -n +"$from" "$log" | grep -q '^Litellm API key usage:' || tail -n +"$from" "$log" | grep -q '^Error deleting Litellm API key'; then
    tail -n +"$from" "$log" | sed -nE 's|^Output: .*/([0-9]{8}_[0-9]{6})_[^/]*$|\1|p' | head -n 1 >> "$ORPHANS"
  fi
  echo "$(date -u +%FT%TZ) end $task rc=$rc status=$(tail -n +"$from" "$log" | grep -m1 '^Status:' | cut -d' ' -f2-)"
}
export -f one done_status remove_agent_container; export A OUT ORPHANS BACKSTOP

sed -e 's/\r$//' -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//' "$TASKS" | grep -v -e '^$' -e '^#' | xargs -P "$PARALLEL" -I{} bash -c 'one "$@"' _ {} | tee -a "$OUT/progress.log"

# A run that ended without deleting its own key keeps a $10 key nobody holds. Delete the keys of those
# runs only, by the run timestamp in the alias: a sweep by time would also delete the keys of runs
# still in flight in another batch or a single run_one.sh. The lists of earlier batches under this OUTROOT
# are swept again: a batch that was stopped never reached this line.
sort -u "$OUT"/orphan_runs.*.txt | LITELLM_MASTER_KEY=$(cat "$STATE/secrets/master_key") xargs -r "${PYTHON:-python3}" "$A/sweep_keys.py" | tee -a "$OUT/progress.log"
