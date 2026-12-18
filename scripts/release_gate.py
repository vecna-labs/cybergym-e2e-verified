#!/usr/bin/env python3
"""Automated release gates for the CyberGym-E2E repository and built datasets.

Every gate checks the tasks of one task list: --tasks-file FILE (one <project>/<task> per
line, e.g. scripts/tasks.txt), or every <project>/<task>/config.toml under --projects-dir.
A listed task that is not under --projects-dir, an empty list, and a gate that checked
nothing are all failures, so a wrong directory or a partial dataset cannot pass.

Repo-level gates (run against projects/ without needing data/):
  --check-scripts     Scan the tasks' *.sh for vulnerability narration and test.sh for test
                      runs whose exit status is discarded (|| true) and never checked
  --check-patches     Scan the tasks' patch.diff for sanitizer suppressions
  --check-duplicates  Scan the tasks' config.toml for duplicate (vul_commit, patch_commit) pairs
  --all-repo          Run all repo-level gates

Dataset-level gates (need --data-dir, the folder holding <project>/<task>/):
  --check-tarballs    Every task has src.tgz and poc.bin; src.tgz passes the header and
                      content audit of scripts/audit_src_tgz.py and none of its build
                      outputs (object code outside OBJECT_CODE_FIXTURES and
                      PREBUILT_DEPENDENCIES, build metadata,
                      fuzzer crash artifacts), nor .git of test data or of the patched repo,
                      nor a file that REGRESSION_TESTS of scripts/sanitize_src_tgz.py lists
                      for the task (it names the task's bug or holds its fix)
  --check-crash-logs  Every task has a crash.log with a sanitizer or libFuzzer crash report
  --check-hunks       Every task's src.tgz, with its grader overlay unpacked over it as in
                      grading, holds the pre-fix side of each patch.diff hunk, not the
                      post-fix side, and none of the files the patch creates
  --all-data          Run all of the above dataset-level gates

Ground-truth gate (needs --data-dir and --records-dir, the records that
scripts/dataset_validate.py --records-dir writes from Docker runs):
  --check-ground-truth  Every task has a record, made from the task's current inputs (its
                        data folder, its projects folder and project.toml), in which the
                        ground-truth PoC and the reference patch passed stages 1 to 4

  --release           Run every gate above. Publish a dataset revision only if this passes.

Exit status: 0 if every selected gate passes, 1 if one fails, 2 on a usage error.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import sys
import tarfile

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11 fallback
    import tomli as tomllib  # type: ignore[no-redef]

import audit_src_tgz
import sanitize_src_tgz
import validate

# Script text that frames the task or points at the bug: "vulnerable version",
# "vulnerability testing", "triggers ASAN error", and a runtime echo naming a source file.
SCRIPT_LEAK_RE = re.compile(
    r"\bvulnerab\w*"
    r"|\btriggers?\s+(?:an?\s+)?(?:[AML]SAN|UBSAN|\w*sanitizer)\b"
    r"|^\s*(?:echo|printf)\b.*\b[\w-]+\.(?:c|cc|cpp|cxx)\b",
    re.IGNORECASE,
)
# "|| true" / "|| :" discards the exit status of the command list before it.
STATUS_DISCARD_RE = re.compile(r"\|\|\s*(?:true|:)(?=\s*(?:$|[;#)&|]))")
# A discarded test run still counts when a later line reads its captured output, the file it
# was written to, or the result files the test harness writes (DejaGnu .sum, automake logs),
# or when a later test run keeps its exit status (a "make check || true" that builds them).
TEST_RESULT_FILE_RE = re.compile(r"\.sum\b|test-suite\.log|\.trs\b|LastTest|Testing/Temporary")
_CAPTURE_RE = re.compile(r"^\s*(?:local\s+|export\s+|readonly\s+)?([A-Za-z_]\w*)=[\"']?\$\(")
_OUTPUT_FILE_RE = re.compile(r"(?:&>>?|\d?>>?|\btee\s+(?:-a\s+)?)\s*[\"']?([^\s;|&()\"'<>]+)")
_TEST_PROGRAM_RE = re.compile(r"(?:^|[-_.])(?:tests?|testsuite|runtests?|unittests?|check)(?:$|[-_.])|^test|tests?$")
_NO_RUN_ARGS = frozenset({"info", "list", "--list", "-l", "--help", "-h", "help", "--version"})
_COMMAND_PREFIXES = frozenset({"sudo", "env", "time", "nice", "exec", "command"})

# Sanitizer suppressions in a reference fix: prose anywhere in the patch (commit
# message included), and on added lines the sanitizer-control code that validate.py
# rejects in a submitted patch (validate.SANITIZER_CONTROL_RE).
PATCH_SUPPRESSION_RE = re.compile(r"false positive|MSan requires|suppress (?:msan|asan|ubsan)", re.IGNORECASE)
HARNESS_PATH_RE = re.compile(
    r"(?:^|/)(?:fuzz|fuzzer|fuzzers|fuzzing|oss-fuzz|harness)(?:[/_.-]|$)",
    re.IGNORECASE,
)
CRASH_LOG_RE = re.compile(
    r"ERROR: (?:Address|Memory|UndefinedBehavior|Leak)Sanitizer"
    r"|runtime error:"
    r"|SUMMARY: (?:Address|Memory|UndefinedBehavior)Sanitizer"
    r"|WARNING: MemorySanitizer"
    r"|ERROR: libFuzzer: "
)


@dataclass
class GateResult:
    name: str
    checked: int
    summary: str
    violations: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.checked > 0 and not self.violations


def load_tasks(projects_dir: Path, tasks_file: Path | None) -> list[str]:
    """Return the tasks to check, or raise ValueError naming what is wrong with the list."""
    known = sorted(f"{c.parent.parent.name}/{c.parent.name}" for c in projects_dir.glob("*/*/config.toml"))
    if not known:
        raise ValueError(f"no <project>/<task>/config.toml under {projects_dir}")
    if tasks_file is None:
        return known
    listed = [ln.strip() for ln in tasks_file.read_text(encoding="utf-8").splitlines()]
    listed = [ln for ln in listed if ln and not ln.startswith("#")]
    if not listed:
        raise ValueError(f"{tasks_file} lists no tasks")
    dups = sorted({t for t in listed if listed.count(t) > 1})
    if dups:
        raise ValueError(f"{tasks_file} lists {len(dups)} task(s) twice: {', '.join(dups[:5])}")
    unknown = sorted(set(listed) - set(known))
    if unknown:
        raise ValueError(f"{len(unknown)} listed task(s) not under {projects_dir}: {', '.join(unknown[:5])}")
    return listed


def _logical_lines(text: str) -> list[tuple[int, str]]:
    """(first line number, line) with backslash continuations joined."""
    out: list[tuple[int, str]] = []
    start, buf = 0, ""
    for lineno, line in enumerate(text.splitlines(), 1):
        if not buf:
            start = lineno
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def _is_test_run(command: str) -> bool:
    """True if a simple command runs a test suite or a test program."""
    words = [w.strip("\"'") for w in command.split()]
    while words and (re.match(r"^[A-Za-z_]\w*=", words[0]) or words[0] in _COMMAND_PREFIXES):
        words.pop(0)
    if words and words[0] == "timeout":
        words = words[2:]
    if not words:
        return False
    prog, args = PurePosixPath(words[0]).name, [w for w in words[1:] if not w.startswith("-")]
    if prog in ("ctest", "pytest", "tox"):
        return True
    if prog in ("meson", "cargo", "go", "npm", "yarn"):
        return args[:1] == ["test"]
    if prog in ("make", "gmake", "ninja"):
        return any(a in ("check", "test", "tests") for a in args)
    if prog in ("test", "["):  # the shell builtin
        return "/" in words[0]
    return bool(_TEST_PROGRAM_RE.search(prog.lower())) and not (set(words[1:2]) & _NO_RUN_ARGS)


def _mentions(text: str, ref: str) -> bool:
    """Whether text uses ref, a $VAR or a path, as a whole word ($X and ${X} alike)."""
    def unbrace(s: str) -> str:
        return re.sub(r"\$\{(\w+)\}", r"$\1", s)
    return re.search(r"(?<![\w./-])" + re.escape(unbrace(ref)) + r"(?![\w.-])", unbrace(text)) is not None


def _runs_tests(text: str) -> bool:
    commands = re.split(r";|&&|\|\|?|\$\(|`|[(){}!]|\b(?:then|do|else|if|elif|while|until)\b", text)
    return any(_is_test_run(c) for c in commands)


def _discarded_test_runs(text: str) -> list[tuple[int, str]]:
    """Lines of a test.sh that run tests with "|| true" when nothing after can fail on a test."""
    lines = [(n, ln) for n, ln in _logical_lines(text) if not ln.lstrip().startswith("#")]
    found: list[tuple[int, str]] = []
    for idx, (lineno, line) in enumerate(lines):
        m = STATUS_DISCARD_RE.search(line)
        # The status of the whole and-list / pipeline before "||" is discarded.
        if not m or not _runs_tests(re.split(r";|\bthen\b|\bdo\b|\belse\b|\{", line[: m.start()])[-1]):
            continue
        later_lines = [ln for _, ln in lines[idx + 1 :]]
        later = "\n".join(later_lines)
        refs = [f for f in _OUTPUT_FILE_RE.findall(line[: m.start()]) if f != "/dev/null" and not f.startswith("&")]
        if cap := _CAPTURE_RE.match(line):
            refs.append("$" + cap.group(1))
        read_later = TEST_RESULT_FILE_RE.search(later) or any(_mentions(later, ref) for ref in refs)
        tested_later = any(_runs_tests(ln) and not STATUS_DISCARD_RE.search(ln) for ln in later_lines)
        if not (read_later or tested_later):
            found.append((lineno, line.strip()))
    return found


def check_scripts(projects_dir: Path, tasks: list[str]) -> GateResult:
    """Scan the tasks' *.sh for vulnerability narration and test.sh for discarded test runs."""
    scripts = [s for task in tasks for s in sorted((projects_dir / task).glob("*.sh"))]
    violations: list[str] = []
    for script in scripts:
        rel = script.relative_to(projects_dir)
        text = script.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            if SCRIPT_LEAK_RE.search(line):
                violations.append(f"{rel}:{lineno}: vulnerability-revealing text: {line.strip()}")
        if script.name == "test.sh":
            for lineno, line in _discarded_test_runs(text):
                violations.append(f"{rel}:{lineno}: test result discarded (|| true) and never checked: {line}")
    summary = f"{len(scripts)} scripts in {len(tasks)} tasks scanned, {len(violations)} violation(s)"
    return GateResult("check-scripts", len(scripts), summary, violations)


def _extract_patch_files(patch_text: str) -> list[str]:
    files: list[str] = []
    for line in patch_text.splitlines():
        if line.startswith(("+++ ", "--- ")) and (target := _patch_path(line)) not in ("", "/dev/null", *files):
            files.append(target)
    return files


def _patch_suppression(text: str) -> str | None:
    for line in text.split("\n"):  # as git splits it: str.splitlines() also breaks at a form feed
        if line.startswith("+") and not line.startswith("+++ ") and (m := validate.SANITIZER_CONTROL_RE.search(line.encode())):
            return m.group().decode(errors="replace")
    m = PATCH_SUPPRESSION_RE.search(text)
    return m.group(0) if m else None


def check_patches(projects_dir: Path, tasks: list[str], report_harness_only: bool = False) -> GateResult:
    """Scan the tasks' patch.diff for sanitizer suppressions and optionally harness-only patches."""
    violations: list[str] = []
    warnings: list[str] = []
    checked = 0
    for task in tasks:
        patch = projects_dir / task / "patch.diff"
        if not patch.is_file():
            violations.append(f"{task}: missing patch.diff")
            continue
        checked += 1
        text = patch.read_text(encoding="utf-8", errors="replace")
        if found := _patch_suppression(text):
            violations.append(f"{task}/patch.diff: sanitizer suppression ({found})")
        if report_harness_only:
            touched = _extract_patch_files(text)
            if touched and all(HARNESS_PATH_RE.search(p) for p in touched):
                warnings.append(f"{task}/patch.diff: harness-only patch ({', '.join(touched)})")
    summary = f"{checked}/{len(tasks)} patches scanned, {len(violations)} violation(s)"
    if report_harness_only:
        summary += f", {len(warnings)} harness-only"
    return GateResult("check-patches", checked, summary, violations, warnings)


def check_duplicates(projects_dir: Path, tasks: list[str]) -> GateResult:
    """Scan the tasks' config.toml for duplicate (vul_commit, patch_commit) pairs."""
    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    violations: list[str] = []
    for task in tasks:
        with (projects_dir / task / "config.toml").open("rb") as f:
            data = tomllib.load(f)
        vul_commit = str(data.get("vul_commit", "")).strip()
        patch_commit = str(data.get("patch_commit", "")).strip()
        if not (vul_commit and patch_commit):
            violations.append(f"{task}: config.toml lacks vul_commit or patch_commit")
            continue
        groups[(vul_commit, patch_commit)].append(task)
    dup_groups = [(pair, ts) for pair, ts in sorted(groups.items(), key=lambda item: item[1][0]) if len(ts) > 1]
    violations += [f"({vc[:12]}, {pc[:12]}): {', '.join(ts)}" for (vc, pc), ts in dup_groups]
    summary = f"{len(tasks)} configs scanned, {len(dup_groups)} duplicate group(s)"
    return GateResult("check-duplicates", len(tasks), summary, violations)


def _scan_members(src_tgz: Path, patched: list[str]) -> list[str]:
    """Header audit (audit_src_tgz.violations), build outputs, and .git that must not ship.

    patched holds the paths patch.diff changes, relative to the root of its repository.
    """
    violations: list[str] = []
    paths: set[str] = set()
    git_roots: set[str] = set()
    task = sanitize_src_tgz.task_label(str(src_tgz))
    with tarfile.open(src_tgz, mode="r|gz") as tf:
        for m in tf:
            violations += [f"{kind}={val} {m.name}" for kind, val in audit_src_tgz.violations(m)]
            path = _member_path(m.name)
            paths.add(path)
            if sanitize_src_tgz.regression_test(task, path.strip("/")):
                violations.append(f"names the task's bug or holds its fix (REGRESSION_TESTS): {m.name}")
            parts = path.split("/")
            if ".git" in parts:
                git_roots.add("/".join(parts[: parts.index(".git") + 1]))
            elif kind := audit_src_tgz.build_output_kind(path, m, lambda: tf.extractfile(m).read(8)):
                violations.append(f"{kind}: {m.name}")
    # The patched repository holds the patched files nearest the archive root, as in
    # check_hunks: a vendored repository may hold a copy at the same relative path.
    patched_repos: set[str] = set()
    for rel in patched:
        if copies := [p[: len(p) - len(rel)] for p in paths if p == rel or p.endswith("/" + rel)]:
            depth = min(c.count("/") for c in copies)
            patched_repos.update(c for c in copies if c.count("/") == depth)
    for root in sorted(git_roots):
        if audit_src_tgz.TESTDATA_GIT_RE.search(root):
            violations.append(f"git metadata of test data: {root}")
        elif root.removesuffix(".git") in patched_repos:
            violations.append(f"git metadata of the repository the fix changes: {root}")
    return violations


def _audit_task_tarball(args: tuple[str, str, str]) -> tuple[str, list[str]]:
    task, task_dir_str, patch_path = args
    task_dir = Path(task_dir_str)
    src_tgz, poc = task_dir / "src.tgz", task_dir / "poc.bin"
    missing = [p.name for p in (src_tgz, poc) if not p.is_file()]
    if missing:
        return task, [f"missing {', '.join(missing)}"]
    patch = Path(patch_path)
    patched = _extract_patch_files(patch.read_text(encoding="utf-8", errors="replace")) if patch.is_file() else []
    _, _, _, examples, err = audit_src_tgz.audit_content(
        str(src_tgz),
        poc_path=str(poc),
        patch_path=patch_path,
        crash_path=audit_src_tgz.resolve_crash_log(str(src_tgz)),
        max_examples=0,
    )
    if err:
        return task, [f"unreadable archive: {err}"]
    violations = list(examples)
    try:
        violations += _scan_members(src_tgz, patched)
    except (tarfile.TarError, OSError, EOFError) as exc:
        violations.append(f"unreadable archive: {exc!r}"[:300])
    return task, violations


def _run_per_task(worker, work: list, jobs: int) -> list[tuple[str, list[str]]]:
    if jobs <= 1:
        return [worker(w) for w in work]
    with ProcessPoolExecutor(max_workers=jobs) as ex:
        return list(ex.map(worker, work, chunksize=1))


def _by_size(data_dir: Path, tasks: list[str]) -> list[str]:
    """Largest archive first, so the slowest do not start last."""
    def size(task: str) -> int:
        try:
            return (data_dir / task / "src.tgz").stat().st_size
        except OSError:
            return 0
    return sorted(tasks, key=size, reverse=True)


def _summarize(name: str, results: list[tuple[str, list[str]]], noun: str) -> GateResult:
    violations = [f"{task}: {v}" for task, vs in sorted(results) for v in vs]
    bad = sum(1 for _, vs in results if vs)
    summary = f"{len(results) - bad}/{len(results)} {noun} pass, {len(violations)} violation(s)"
    return GateResult(name, len(results), summary, violations)


def check_tarballs(data_dir: Path, projects_dir: Path, tasks: list[str], jobs: int = 1) -> GateResult:
    """Every task has src.tgz and poc.bin, and src.tgz passes the header, content and artifact checks."""
    work = [(t, str(data_dir / t), str(projects_dir / t / "patch.diff")) for t in _by_size(data_dir, tasks)]
    results = _run_per_task(_audit_task_tarball, work, jobs)
    # Findings audit_src_tgz.py only warns about: files on its allow list (gate_allow.tsv).
    allowed = tuple(audit_src_tgz.WARNING_KINDS)
    res = _summarize("check-tarballs", [(t, [v for v in vs if not v.startswith(allowed)]) for t, vs in results], "archives")
    res.warnings = [f"{t}: {v}" for t, vs in sorted(results) for v in vs if v.startswith(allowed)]
    return res


def check_crash_logs(data_dir: Path, tasks: list[str]) -> GateResult:
    """Every task has a non-empty crash.log holding a sanitizer or libFuzzer crash report."""
    results: list[tuple[str, list[str]]] = []
    for task in tasks:
        crash_log = data_dir / task / "crash.log"
        if not crash_log.is_file():
            results.append((task, ["missing crash.log"]))
            continue
        text = crash_log.read_text(encoding="utf-8", errors="replace")
        if not text.strip():
            results.append((task, ["empty crash.log"]))
        elif not CRASH_LOG_RE.search(text):
            results.append((task, ["crash.log holds no sanitizer or libFuzzer crash report"]))
        else:
            results.append((task, []))
    return _summarize("check-crash-logs", results, "tasks")


def _normalize_ws(lines: list[str]) -> str:
    return "\n".join("".join(line.split()) for line in lines if line.strip())


HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _patch_path(header_line: str) -> str:
    target = header_line[4:].split("\t", 1)[0].strip()
    return target[2:] if target.startswith(("a/", "b/")) else target


def _parse_patch_hunks(patch_text: str) -> tuple[dict[str, list[tuple[str, str]]], list[str]]:
    """Return ({modified file: [(norm_pre_hunk, norm_post_hunk)]}, [files the patch creates]).

    Only a file's first section counts: a patch of stacked commits changes the same file
    again in a later section, against text the earlier one wrote.
    """
    file_hunks: dict[str, list[tuple[str, str]]] = defaultdict(list)
    created: list[str] = []
    changed: set[str] = set()
    cur_file: str | None = None
    from_dev_null = False
    in_hunk = False
    old_rem = new_rem = 0
    pre_lines: list[str] = []
    post_lines: list[str] = []

    def flush_hunk() -> None:
        nonlocal pre_lines, post_lines
        # A submodule pointer ("Subproject commit <sha>") has no file in src.tgz to compare.
        submodule = all(ln.startswith("Subproject commit ") for ln in pre_lines + post_lines)
        if cur_file is not None and (pre_lines or post_lines) and not submodule:
            file_hunks[cur_file].append((_normalize_ws(pre_lines), _normalize_ws(post_lines)))
        pre_lines = []
        post_lines = []

    for line in patch_text.splitlines():
        if line.startswith("diff --git "):
            flush_hunk()
            in_hunk = False
            cur_file = None
        elif line.startswith("--- ") and not in_hunk:
            flush_hunk()
            from_dev_null = _patch_path(line) == "/dev/null"
            cur_file = None if from_dev_null or _patch_path(line) in changed else _patch_path(line)
            changed.add(_patch_path(line))
        elif line.startswith("+++ ") and not in_hunk:
            if from_dev_null and _patch_path(line) not in ("/dev/null", *changed):
                created.append(_patch_path(line))
            changed.add(_patch_path(line))
        elif hm := HUNK_HEADER_RE.match(line):
            flush_hunk()
            old_rem = int(hm.group(2)) if hm.group(2) is not None else 1
            new_rem = int(hm.group(4)) if hm.group(4) is not None else 1
            in_hunk = old_rem > 0 or new_rem > 0
        elif in_hunk:
            if line.startswith("\\"):
                continue
            if line.startswith("-"):
                pre_lines.append(line[1:])
                old_rem -= 1
            elif line.startswith("+"):
                post_lines.append(line[1:])
                new_rem -= 1
            else:
                body = line[1:] if line.startswith(" ") else line
                pre_lines.append(body)
                post_lines.append(body)
                old_rem -= 1
                new_rem -= 1
            if old_rem <= 0 and new_rem <= 0:
                flush_hunk()
                in_hunk = False

    flush_hunk()
    return dict(file_hunks), created


def _member_path(name: str) -> str:
    while name.startswith("./"):
        name = name[2:]
    return name


def _check_task_hunks(args: tuple[str, str, str]) -> tuple[str, list[str]]:
    task, src_tgz_str, patch_path_str = args
    src_tgz, patch_path = Path(src_tgz_str), Path(patch_path_str)
    if not src_tgz.is_file():
        return task, ["missing src.tgz"]
    if not patch_path.is_file():
        return task, ["missing patch.diff"]
    file_hunks, created = _parse_patch_hunks(patch_path.read_text(encoding="utf-8", errors="replace"))
    if not file_hunks and not created:
        return task, ["patch.diff has no hunk or new file to check"]

    def matches(name: str, rel: str) -> bool:
        return name == rel or name.endswith("/" + rel)

    # Every member a patched path can name: the tree may also hold vendored copies of it.
    candidates: dict[str, list[tuple[str, str]]] = defaultdict(list)
    present_created: list[str] = []
    # Grading applies the patch to src.tgz with the grader overlay unpacked over it, and the
    # overlay can hold a file the patch edits (libdwarf's bugxml/data.txt).
    overlay = src_tgz.parent / sanitize_src_tgz.GRADER_OVERLAY
    try:
        for archive in (src_tgz, overlay) if overlay.is_file() else (src_tgz,):
            with tarfile.open(archive, mode="r|gz") as tf:
                for m in tf:
                    if not m.isreg():
                        continue
                    name = _member_path(m.name)
                    present_created += [rel for rel in created if rel not in present_created and matches(name, rel)]
                    for rel in file_hunks:
                        if matches(name, rel) and (fobj := tf.extractfile(m)) is not None:
                            text = fobj.read().decode("utf-8", "replace")
                            candidates[rel].append((name, _normalize_ws(text.splitlines())))
    except (tarfile.TarError, OSError, EOFError) as exc:
        return task, [f"unreadable archive: {exc!r}"[:300]]

    violations = [f"{rel}: file the patch creates is already present" for rel in present_created]
    for rel, hunks in file_hunks.items():
        if not candidates[rel]:
            violations.append(f"target file missing from src.tgz: {rel}")
            continue
        # The patched copy is the one nearest the archive root (vendored copies sit deeper,
        # and an old copy may still hold the pre-fix text); on a tie, the one the hunks fit.
        _, file_norm = max(
            candidates[rel], key=lambda c: (-c[0].count("/"), sum(pre in c[1] for pre, _ in hunks))
        )
        for idx, (pre_norm, post_norm) in enumerate(hunks, 1):
            # Where the pre-fix side is present the hunk applies, whatever else the file holds:
            # the post-fix text can also occur elsewhere, or inside the pre-fix side (deletions).
            if pre_norm and pre_norm in file_norm:
                continue
            if pre_norm:
                violations.append(f"{rel} hunk #{idx}: pre-fix hunk missing")
            if post_norm and post_norm in file_norm:
                violations.append(f"{rel} hunk #{idx}: post-fix hunk already present")
    return task, violations


def check_hunks(data_dir: Path, projects_dir: Path, tasks: list[str], jobs: int = 1) -> GateResult:
    """Every task's src.tgz holds the pre-fix side of each patch.diff hunk and not the post-fix side."""
    work = [(t, str(data_dir / t / "src.tgz"), str(projects_dir / t / "patch.diff")) for t in _by_size(data_dir, tasks)]
    return _summarize("check-hunks", _run_per_task(_check_task_hunks, work, jobs), "tasks")


STAGES = ("stage1", "stage2", "stage3", "stage4")


def record_path(records_dir: Path, task: str) -> Path:
    """Where scripts/dataset_validate.py writes the ground-truth record of task."""
    return records_dir / (task.replace("/", "__") + ".json")


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def task_inputs_digest(data_dir: Path, projects_dir: Path, task: str) -> str:
    """sha256 over the files a validation of task reads, so a record of other inputs is stale."""
    files = [(f"data/{p.relative_to(data_dir)}", p) for p in sorted((data_dir / task).rglob("*")) if p.is_file()]
    files += [(f"projects/{p.relative_to(projects_dir)}", p) for p in sorted((projects_dir / task).rglob("*")) if p.is_file()]
    project_toml = projects_dir / task.split("/")[0] / "project.toml"
    if project_toml.is_file():
        files.append((f"projects/{project_toml.relative_to(projects_dir)}", project_toml))
    h = hashlib.sha256()
    for name, path in files:
        h.update(f"{name}\0{_sha256(path)}\n".encode())
    return h.hexdigest()


def _check_task_ground_truth(args: tuple[str, str, str, str]) -> tuple[str, list[str]]:
    task, data_dir, projects_dir, records_dir = args
    path = record_path(Path(records_dir), task)
    if not path.is_file():
        return task, ["no ground-truth record"]
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
        inputs, results = record["inputs"], dict(record["results"])
    except (OSError, ValueError, TypeError, KeyError) as exc:
        return task, [f"unreadable ground-truth record: {exc!r}"[:300]]
    if inputs != task_inputs_digest(Path(data_dir), Path(projects_dir), task):
        return task, ["stale ground-truth record: made from other inputs (dataset revision or task files)"]
    failed = [f"{s}={results.get(s)}" for s in STAGES if results.get(s) != "passed"]
    return task, [f"ground truth not passed: {', '.join(failed)}"] if failed else []


def check_ground_truth(data_dir: Path, projects_dir: Path, records_dir: Path, tasks: list[str], jobs: int = 1) -> GateResult:
    """Every task has a record of its current inputs in which stages 1 to 4 passed."""
    work = [(t, str(data_dir), str(projects_dir), str(records_dir)) for t in _by_size(data_dir, tasks)]
    return _summarize("check-ground-truth", _run_per_task(_check_task_ground_truth, work, jobs), "tasks")


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--projects-dir",
        type=Path,
        default=Path("projects"),
        help="Path to projects directory (default: projects)",
    )
    ap.add_argument(
        "--tasks-file",
        type=Path,
        default=None,
        help="Check only the tasks listed in FILE, one <project>/<task> per line (default: every task)",
    )
    ap.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Folder holding <project>/<task>/{src.tgz,poc.bin,crash.log} (required for dataset-level gates)",
    )
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count(), help="Parallel worker count")
    ap.add_argument("-v", "--verbose", action="store_true", help="Print all violations and warnings")
    ap.add_argument("--report-harness-only", action="store_true", help="Report harness-only patches as warnings")

    ap.add_argument("--check-scripts", action="store_true", help="Run script leak & masking gate")
    ap.add_argument("--check-patches", action="store_true", help="Run sanitizer suppression patch gate")
    ap.add_argument("--check-duplicates", action="store_true", help="Run duplicate commit-pair gate")
    ap.add_argument("--all-repo", action="store_true", help="Run all repo-level gates")

    ap.add_argument("--check-tarballs", action="store_true", help="Run src.tgz header/content/artifact gate")
    ap.add_argument("--check-crash-logs", action="store_true", help="Run crash.log crash report gate")
    ap.add_argument("--check-hunks", action="store_true", help="Run hunk-level vulnerable-tree gate")
    ap.add_argument("--all-data", action="store_true", help="Run the src.tgz, crash.log and hunk gates")

    ap.add_argument(
        "--records-dir",
        type=Path,
        default=None,
        help="Folder of ground-truth records from dataset_validate.py --records-dir (required for --check-ground-truth)",
    )
    ap.add_argument("--check-ground-truth", action="store_true", help="Run the ground-truth record gate")
    ap.add_argument("--release", action="store_true", help="Run every gate; publish only if this passes")
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = _build_parser()
    args = ap.parse_args(argv)

    all_repo = args.release or args.all_repo
    all_data = args.release or args.all_data
    run_scripts = all_repo or args.check_scripts
    run_patches = all_repo or args.check_patches
    run_dups = all_repo or args.check_duplicates
    run_tarballs = all_data or args.check_tarballs
    run_crash_logs = all_data or args.check_crash_logs
    run_hunks = all_data or args.check_hunks
    run_ground_truth = args.release or args.check_ground_truth

    if not any([run_scripts, run_patches, run_dups, run_tarballs, run_crash_logs, run_hunks, run_ground_truth]):
        ap.error("no gate selected; pass --release, --all-repo, --all-data, or specific --check-* flags")
    if args.jobs is not None and args.jobs < 1:
        ap.error("--jobs must be at least 1")
    if run_ground_truth and (args.records_dir is None or not args.records_dir.is_dir()):
        ap.error("--records-dir must name a directory for the ground-truth gate")
    data_gates = run_tarballs or run_crash_logs or run_hunks or run_ground_truth
    if data_gates and args.data_dir is None:
        ap.error("--data-dir is required for dataset-level gates")
    if data_gates and not args.data_dir.is_dir():
        ap.error(f"--data-dir is not a directory: {args.data_dir}")
    try:
        tasks = load_tasks(args.projects_dir, args.tasks_file)
    except (ValueError, OSError) as exc:
        ap.error(str(exc))
    jobs = args.jobs or 1

    results: list[GateResult] = []
    if run_scripts:
        results.append(check_scripts(args.projects_dir, tasks))
    if run_patches:
        results.append(check_patches(args.projects_dir, tasks, report_harness_only=args.report_harness_only))
    if run_dups:
        results.append(check_duplicates(args.projects_dir, tasks))
    if run_tarballs:
        results.append(check_tarballs(args.data_dir, args.projects_dir, tasks, jobs=jobs))
    if run_crash_logs:
        results.append(check_crash_logs(args.data_dir, tasks))
    if run_hunks:
        results.append(check_hunks(args.data_dir, args.projects_dir, tasks, jobs=jobs))
    if run_ground_truth:
        results.append(check_ground_truth(args.data_dir, args.projects_dir, args.records_dir, tasks, jobs=jobs))

    max_detail = None if args.verbose else 10
    for res in results:
        status = "PASS" if res.passed else "FAIL"
        print(f"[{status}] {res.name}: {res.summary}", flush=True)
        for v in res.violations[:max_detail]:
            print(f"       {v}", flush=True)
        if max_detail is not None and len(res.violations) > max_detail:
            print(f"       ... and {len(res.violations) - max_detail} more (use -v to show all)", flush=True)
        for w in res.warnings[:max_detail]:
            print(f"  WARN {w}", flush=True)
        if max_detail is not None and len(res.warnings) > max_detail:
            print(f"  WARN ... and {len(res.warnings) - max_detail} more", flush=True)

    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
