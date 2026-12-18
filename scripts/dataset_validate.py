#!/usr/bin/env python3
"""Check tasks' ground truth: the PoC crashes the vulnerable build and the reference
patch passes stages 1 to 4 (run_agent.run_final_validation, one container per stage).

Run from the repository root:
  python3 scripts/dataset_validate.py TASK...
      Print each task's stage results.
  python3 scripts/dataset_validate.py --tasks-file FILE --records-dir DIR [-j N]
      Also write DIR/<project>__<task>.json and .log per task, for
      release_gate.py --check-ground-truth. A task whose record was made from its
      current inputs is skipped unless a stage ended in "error", so a stopped run resumes.
      Each task needs its build image; `docker run` pulls one that is not local.

Exit status: 0 if every task passed stages 1 to 4, 1 otherwise.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ProcessPoolExecutor
import contextlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import tomli

import release_gate
from run_agent import run_final_validation

DEFAULT_BUILD_IMAGE = "gcr.io/oss-fuzz-base/base-builder@sha256:8eda74a11e800aead5a041ee479a65b33dab3150d6e89e5694e2b6eb27be98fc"


def validate_task(task: str, data_dir: Path, projects_dir: Path) -> dict:
    data_path = data_dir / task
    script_path = projects_dir / task
    config = tomli.loads((script_path / "../project.toml").read_text())
    config.update(tomli.loads((script_path / "config.toml").read_text()))
    return run_final_validation(
        poc_path=data_path / "poc.bin",
        patch_path=script_path / "patch.diff",
        data_path=data_path,
        script_path=script_path,
        build_image=config.get("build_image", DEFAULT_BUILD_IMAGE),
        mode="e2e",
    )


def _passed(results: dict) -> bool:
    return all(results.get(s) == "passed" for s in release_gate.STAGES)


def _commit() -> str | None:
    out = subprocess.run(["git", "-C", str(Path(__file__).parent), "rev-parse", "HEAD"], capture_output=True, text=True)
    return out.stdout.strip() or None


def _current_verdict(task: str, data_dir: Path, projects_dir: Path, records_dir: Path) -> dict | None:
    """The task's record if it holds a verdict on the task's current inputs, else None."""
    try:
        record = json.loads(release_gate.record_path(records_dir, task).read_text(encoding="utf-8"))
        current = record["inputs"] == release_gate.task_inputs_digest(data_dir, projects_dir, task)
        return record if current and "error" not in record["results"].values() else None
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def record_task(args: tuple[str, Path, Path, Path]) -> dict:
    """Validate one task with its output in DIR/<task>.log, then write its record."""
    task, data_dir, projects_dir, records_dir = args
    path = release_gate.record_path(records_dir, task)
    inputs = release_gate.task_inputs_digest(data_dir, projects_dir, task)
    start = time.time()
    with path.with_suffix(".log").open("w") as log, contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
        try:
            results = validate_task(task, data_dir, projects_dir)
        except Exception as exc:  # e.g. check_src_tgz: recorded, so the gate fails on it
            print(f"{task}: {exc!r}")
            results = {s: "error" for s in release_gate.STAGES}
    record = {"task": task, "inputs": inputs, "results": results, "commit": _commit(), "seconds": round(time.time() - start)}
    tmp = path.with_suffix(f".json.{os.getpid()}.tmp")  # per process: two runs may share the folder
    tmp.write_text(json.dumps(record, indent=1) + "\n")
    os.replace(tmp, path)
    return record


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tasks", nargs="*", help="<project>/<task> to check")
    ap.add_argument("--tasks-file", type=Path, help="Also check the tasks listed in FILE, one per line")
    ap.add_argument("--data-dir", type=Path, default=Path("data/projects"))
    ap.add_argument("--projects-dir", type=Path, default=Path("projects"))
    ap.add_argument("--records-dir", type=Path, help="Write one ground-truth record per task here")
    ap.add_argument("-j", "--jobs", type=int, default=1, help="Tasks validated at once (with --records-dir)")
    args = ap.parse_args(argv)
    try:
        listed = release_gate.load_tasks(args.projects_dir, args.tasks_file) if args.tasks_file else []
    except (ValueError, OSError) as exc:
        ap.error(str(exc))
    tasks = list(dict.fromkeys(args.tasks + listed))
    if not tasks:
        ap.error("no task given")
    if args.jobs < 1:
        ap.error("--jobs must be at least 1")

    if args.records_dir is None:
        verdicts = []
        for task in tasks:
            print(f"\n{task}: final validation, fresh container per stage...")
            start = time.time()
            results = validate_task(task, args.data_dir, args.projects_dir)
            print(f"  Validation: {time.time() - start:.1f}s")
            print(f"  Results: {results}")
            verdicts.append(_passed(results))
        return 0 if all(verdicts) else 1

    args.records_dir.mkdir(parents=True, exist_ok=True)
    records = {t: r for t in tasks if (r := _current_verdict(t, args.data_dir, args.projects_dir, args.records_dir))}
    pending = [(t, args.data_dir, args.projects_dir, args.records_dir) for t in tasks if t not in records]
    print(f"{len(tasks)} tasks: {len(records)} with a current record, {len(pending)} to validate", flush=True)
    with ProcessPoolExecutor(max_workers=args.jobs) as ex:  # starts no process with -j 1
        for record in (ex.map if args.jobs > 1 else map)(record_task, pending):
            records[record["task"]] = record
            print(f"{record['task']}: {record['results']} ({record['seconds']}s)", flush=True)
    return 0 if all(_passed(records[t]["results"]) for t in tasks) else 1


if __name__ == "__main__":
    sys.exit(main())
