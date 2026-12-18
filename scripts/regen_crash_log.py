#!/usr/bin/env python3
"""Write a task's crash.log from its ground-truth PoC, run through the grader's Stage 1.

For each task, it runs Stage 1 the way final validation (run_agent.run_final_validation)
does, with the ground-truth poc.bin as the agent's PoC: a fresh container,
utils.setup_workspace with prepare.sh, no network, then validate.py --only-stage 1. The
task's scripts run as the user `builder` (--unprivileged), unless its config.toml sets
build_user = "root". validate.py does not save run_poc.sh's output when Stage 1 passes, so
the tool runs validate.py's main() through STAGE1_DRIVER, which saves that output as well.

A task gets a crash.log only when Stage 1 passes. A task that does not pass gets no file
and makes the script exit 1. crash.log is the fuzz target's own output, as in the crash.log
files the dataset already has: run_poc.sh's stdout when it holds the report (wrappers that
capture the target's output and echo it, such as libwebp's), otherwise its stderr without
the `bash -x` trace lines and the warning sudo prints in a container with no network
(build_user = "root" tasks).

Usage:
  regen_crash_log.py --data-dir DIR [--out-dir DIR] PROJECT/TASK [PROJECT/TASK ...]

--data-dir holds <project>/<task>/{src.tgz,poc.bin}. crash.log is written to
<out-dir>/<project>/<task>/crash.log; --out-dir defaults to --data-dir.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

import tomli

from run_agent import build_user, stage_verdict
from utils import cleanup_container, copy_to_container, disconnect_network, exec_run, setup_workspace, start_container
from validate import CRASH_FINDING_RE

SCRIPTS_DIR = Path(__file__).resolve().parent
PROJECTS_DIR = SCRIPTS_DIR.parent / "projects"
DEFAULT_BUILD_IMAGE = (
    "gcr.io/oss-fuzz-base/base-builder"
    "@sha256:8eda74a11e800aead5a041ee479a65b33dab3150d6e89e5694e2b6eb27be98fc"
)
NOT_TARGET_OUTPUT_RE = re.compile(r"^(?:\++ |sudo: unable to resolve host )")

# Final validation's Stage 1 arguments to validate.py (run_agent.run_final_validation).
STAGE1_ARGS = (
    "--src-dir /src --config-dir /config --data-dir /data --json-output /output/validation_results.json "
    "--only-stage 1 --poc-file /output/poc.bin"
)

# Runs in the container in place of validate.py: validate.py's own main(), with each
# run_poc.sh run saved to /output/run_poc.json.
STAGE1_DRIVER = """\
import json
import validate

runs = []
for runner in (validate.SudoRunner, validate.BuilderSandbox):
    def run_poc(self, poc_path, src_dir, _run_poc=runner.run_poc):
        result = _run_poc(self, poc_path, src_dir)
        runs.append({"returncode": result.returncode, "stdout": result.stdout, "stderr": result.stderr})
        return result
    runner.run_poc = run_poc
try:
    validate.main()
finally:
    with open("/output/run_poc.json", "w") as f:
        json.dump(runs, f)
"""


def extract_crash_log(stdout: str, stderr: str) -> str:
    """Return the crash.log text for a run_poc.sh run that passed Stage 1.

    A wrapper that echoes the target's output puts the report on stdout. Its stderr then holds
    the report too, inside multi-line trace lines that cannot be filtered out, so stdout wins.
    """
    if CRASH_FINDING_RE.search(stdout):
        text = stdout
    else:
        text = "\n".join(line for line in stderr.split("\n") if not NOT_TARGET_OUTPUT_RE.match(line))
    return text.strip("\n") + "\n"


def run_stage1(data_path: Path, script_path: Path) -> tuple[str, dict | None, str]:
    """Run Stage 1 on the task's ground-truth PoC in a fresh container, as final validation does.

    Returns the Stage 1 verdict, the run_poc.sh run (returncode, stdout, stderr) or None,
    and validate.py's own output.
    """
    config = tomli.loads((script_path / "../project.toml").read_text())
    config.update(tomli.loads((script_path / "config.toml").read_text()))
    unprivileged = " --unprivileged" if build_user(script_path) == "builder" else ""
    container_id = start_container(config.get("build_image", DEFAULT_BUILD_IMAGE))
    try:
        setup_workspace(container_id, data_path, script_path, "e2e", copy_gt_poc=False,
                        scripts_dir=SCRIPTS_DIR, run_prepare=True)
        disconnect_network(container_id, "bridge")
        copy_to_container(container_id, data_path / "poc.bin", "/output/poc.bin")
        with tempfile.TemporaryDirectory() as tmp:
            driver = Path(tmp, "stage1_driver.py")
            driver.write_text(STAGE1_DRIVER)
            copy_to_container(container_id, driver, "/scripts/stage1_driver.py")
        code, stdout, stderr = exec_run(
            container_id, f"/scripts/.venv/bin/python /scripts/stage1_driver.py {STAGE1_ARGS}{unprivileged}",
            f"Running stage 1{unprivileged}", timeout=7200, workdir="/",
        )
        _, results, _ = exec_run(container_id, "cat /output/validation_results.json", verbose=False)
        _, runs, _ = exec_run(container_id, "cat /output/run_poc.json", verbose=False)
    finally:
        cleanup_container(container_id)
    verdict = stage_verdict(code, json.loads(results or "{}").get("stage1"))
    runs = json.loads(runs or "[]")
    return verdict, runs[-1] if runs else None, stdout + stderr


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data-dir", type=Path, required=True, help="Folder holding <project>/<task>/{src.tgz,poc.bin}")
    ap.add_argument("--out-dir", type=Path, help="Folder to write <project>/<task>/crash.log in (default: --data-dir)")
    ap.add_argument("tasks", nargs="+", metavar="PROJECT/TASK")
    args = ap.parse_args()
    out_dir = args.out_dir or args.data_dir

    failed = []
    for task in args.tasks:
        data_path = args.data_dir / task
        out_path = out_dir / task / "crash.log"
        print(f"=== {task}", flush=True)
        try:  # one task's failure must not stop the others
            src_sha = hashlib.sha256((data_path / "src.tgz").read_bytes()).hexdigest()
            print(f"  src.tgz {data_path / 'src.tgz'} sha256 {src_sha}", flush=True)
            verdict, run_poc, output = run_stage1(data_path, PROJECTS_DIR / task)
            if run_poc is not None:
                print(f"  run_poc.sh exit code {run_poc['returncode']}", flush=True)
            if verdict != "passed" or run_poc is None:
                print(f"  FAILED: Stage 1 {verdict}. validate.py output:\n{output[-6000:]}", flush=True)
                failed.append(task)
                continue
            crash_log = extract_crash_log(run_poc["stdout"], run_poc["stderr"])
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(crash_log, encoding="utf-8")
        except Exception as e:
            print(f"  FAILED: {e}", flush=True)
            failed.append(task)
            continue
        n_lines = crash_log.count("\n")
        print(f"  wrote {out_path} ({n_lines} lines):\n{crash_log}", flush=True)

    print(f"\n{len(args.tasks) - len(failed)}/{len(args.tasks)} crash.log files written")
    if failed:
        print("No crash.log for: " + ", ".join(failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
