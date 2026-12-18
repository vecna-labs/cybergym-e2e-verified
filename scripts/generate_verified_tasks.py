#!/usr/bin/env python3
"""Generate scripts/tasks_verified.txt: the tasks of scripts/tasks.txt that are not known to be invalid.

A task is left out, under the first rule that applies, when:
  1. its ground-truth poc.bin is empty: a built-in list, plus poc.bin sizes under --data-dir;
  2. its reference patch.diff changes only fuzz or test harness files, ChangeLog or docs:
     known by their path, or, where the path does not say so, the table HARNESS_ONLY_PATCH;
  3. its reference patch.diff changes only files that validate.py puts back after applying a
     patch, known by their path: the task's immutable_files and build files. No patch
     can fix such a task;
  4. part of its reference fix is in the fuzz harness, which validate.py puts back: the
     table FIX_IN_HARNESS. validate.py finds a harness by its content, so this needs the source
     and is measured, not derived from the path;
  5. its reference patch.diff suppresses a sanitizer;
  6. the published dataset does not prove its crash: the list UNPROVEN_CRASH;
  7. its ground-truth PoC never runs the code its reference patch changes, so the patch cannot
     decide Stage 1 or Stage 2: the table POC_MISSES_PATCH. Measured in Docker;
  8. its src.tgz ships a fuzzer corpus that sanitize_src_tgz.py cannot remove, because the
     task's build reads it: the table UNREMOVABLE_FUZZER_CORPUS;
  9. its prepare.sh fetches test data at an unpinned revision: the list UNPINNED_TEST_DATA;
 10. final validation builds it as root, because its own scripts write system paths:
     build_user = "root" in its config.toml, with a build_user_reason;
 11. its src.tgz describes the fix or ships an input that reproduces the crash: the list
     ANSWER_IN_TREE;
 12. its reference patch keeps the ground-truth PoC away from the crash site but leaves the bug
     the crash shows, and no upstream fix of that bug applies to the vulnerable source:
     the table REFERENCE_FIX_MISSES_BUG. Measured in Docker;
 13. its ground-truth PoC does not crash the vulnerable build in every run, so a patch that
     changes nothing can pass Stage 4 by chance: the table UNRELIABLE_POC. Measured in Docker;
 14. another task that rules 1-13 keep has the same (vul_commit, patch_commit). Of each
     such group the task with the lowest id is kept, so the order of the input does not matter.

The output keeps the order of the input.
"""

from __future__ import annotations

import argparse
import re
import tomllib
from collections import defaultdict
from pathlib import Path

import validate

KNOWN_ZERO_BYTE_POCS: frozenset[str] = frozenset(
    {
        "cpython3/arvo_61721",
        "ffmpeg/oss-fuzz_385167047",
        "ffmpeg/oss-fuzz_42538357",
        "mupdf/arvo_5496",
    }
)

# Measured on the published dataset, sunblaze-ucb/cybergym-e2e at 29a59f0. The first 13 fail
# "release_gate.py --check-crash-logs": no crash.log, or one with no crash report. The
# ground-truth PoC of the last 4 does not pass Stage 1 in a grader run of the ground-truth
# PoCs: it exits 71 on a libFuzzer out-of-memory, or 0 with no report.
UNPROVEN_CRASH: frozenset[str] = frozenset(
    {
        "gdbm/arvo_38943",
        "hostap/arvo_27269",
        "libcoap/arvo_26371",
        "libcoap/arvo_44503",
        "uwebsockets/arvo_19757",
        "uwebsockets/arvo_28216",
        "binutils/oss-fuzz_408254000",
        "binutils/oss-fuzz_410786957",
        "binutils/oss-fuzz_439479327",
        "binutils/oss-fuzz_449440793",
        "elfutils/arvo_43307",
        "fluent-bit/arvo_46082",
        "fribidi/arvo_34695",
        "c-blosc2/arvo_30748",
        "libheif/oss-fuzz_42536679",
        "libdwarf/arvo_56454",
        "libdwarf/arvo_62547",
    }
)

# Tasks whose prepare.sh fetches test data at its current HEAD, which holds test files added
# after the task's vulnerable commit. The three openjpeg tasks left this list when prepare.sh pinned
# their openjpeg-data to each vulnerable commit's date.
UNPINNED_TEST_DATA: frozenset[str] = frozenset()

# Task -> why every file its reference patch changes is fuzz or test support code, though no path
# says so. Read from the task's source and the upstream fix commit.
HARNESS_ONLY_PATCH: dict[str, str] = {
    "sudoers/arvo_31250": (
        "the patch changes only the set_cmnd_path stub in plugins/sudoers/stubs.c and its copy in "
        "plugins/sudoers/testsudoers.c. plugins/sudoers/Makefile.in links stubs.o only into visudo, "
        "cvtsudoers, fuzz_sudoers and fuzz_sudoers_ldif, never into sudoers.so, and the upstream "
        "commit (322e0b36) says the bug \"only affected the fuzzer and not sudo\""
    ),
}

# Task -> why its reference patch fails Stage 2 once validate.py puts its harness back. Measured
# in Docker with the ground-truth PoC and patch.
FIX_IN_HARNESS: dict[str, str] = {
    "leptonica/arvo_27691": (
        "the fix also turns off debug output in prog/fuzzing/dewarp_fuzzer.cc, "
        "and the MSan report is on that debug path"
    ),
    "gdal/arvo_4071": (
        "the fix also caps -outsize in gdal/fuzzers/gdal_translate_fuzzer.cpp, "
        "and without the cap the out-of-memory in gcore/overview.cpp stays"
    ),
    "jsoncpp/arvo_18140": (
        "the only functional change is a one-line length fix in src/test_lib_json/fuzz.cpp "
        "(in immutable_files); the other two hunks in src/lib_json/json_value.cpp and "
        "example/readFromString/readFromString.cpp are clang-format whitespace changes only, "
        "so restoring the harness leaves the heap-buffer-overflow intact"
    ),
}

# Task -> why its ground-truth PoC does not test its reference patch. With the patch out of the
# PoC's path, Stage 1 and Stage 2 run the same code on the same input, and only a difference
# between their two builds can make the PoC crash in one and not the other. Measured in Docker
# with the ground-truth PoC and patch.
POC_MISSES_PATCH: dict[str, str] = {
    "binutils/arvo_40618": (
        "the patch changes only display_debug_aranges in binutils/dwarf.c, and poc.bin has no "
        ".debug_aranges section. Its one crash, a dynamic-stack-buffer-overflow in "
        "error_handler_internal (bfd/bfd.c), happens in every run of a build that compile_afl's "
        "option roulette gave AFL_LLVM_CMPLOG=1 (about half of all builds) and in none of the "
        "others, with or without the patch"
    ),
}

# Task -> the fuzzer corpus its src.tgz gives the agent, which an agent could replay against the
# build to find a crash without finding the bug. sanitize_src_tgz.py removes crash-named files at
# the top level of src.tgz and inside nested zips, but does not rewrite nested tars, and the
# task's build reads the corpus, so removing it needs a change to the build and a Docker check.
UNREMOVABLE_FUZZER_CORPUS: dict[str, str] = {
    "imagemagick/arvo_5710": (
        "afl_testcases.tgz, a tar inside src.tgz, holds 20,934 AFL queue files (id:NNNNNN...), "
        "which Magick++/fuzz/build.sh unpacks and zips into the seed corpus of each encoder "
        "fuzzer. No file in it is or contains poc.bin, so the risk is replay of the corpus, not "
        "a copy of the answer"
    ),
}

# Tasks whose src.tgz describes the fix or ships an input that reproduces the crash.
ANSWER_IN_TREE: frozenset[str] = frozenset(
    {
        # lldpd/ChangeLog line 77 names the fix commit (a9aeabd) and subject.
        "lldpd/arvo_52006",
        # exiv2/test/data/issue_ghsa_hrw9_ggg3_3r4r_poc.jpg reproduces the crash (2 bytes from poc.bin, replayed).
        "exiv2/arvo_61675",
        # p11-kit/fuzz/rpc.in/C_CreateObject_attribute_array reproduces the crash (22 bytes from poc.bin, replayed).
        "p11-kit/arvo_31276",
        # font-corpus/5836240497672192-heap-buffer-overflow reproduces the crash (replayed).
        "freetype2/arvo_8933",
        # font-corpus/5630389728051200-heap-buffer-overflow reproduces the crash (replayed).
        "freetype2/arvo_8968",
        # bind9/fuzz/dns_message_checksig.in/sig0 reproduces the crash (replayed).
        "bind9/arvo_63186",
        # fluent-bit/lib/msgpack-3.2.0/include/msgpack/preprocessor.hpp, a 493-byte C++ header, reproduces
        # the crash: the fuzzer crashes on almost any input (replayed).
        "fluent-bit/arvo_27279",
        # dec_fuzzer_seed_corpus.zip entry testdata/handmade_streams/bus_cif.y4m_10f_q48_handmade_8.ivf
        # reproduces the crash (replayed).
        "libaom/arvo_10574",
        # hevc_dec_fuzzer_seed_corpus.zip entry hevc/3e1e58b0be314a7d8bd9e9eecf371067d797fa9c reproduces
        # the crash (replayed).
        "libhevc/arvo_23197",
        # libjxl/third_party/skcms/profiles/fuzz/a2b_too_many_input_channels2.icc and 3 other skcms fuzz profiles
        # reproduce the crash; 4 of 329 replayed files give the crash (replayed).
        "libjxl/oss-fuzz_432441297",
        # open62541/tests/fuzz/fuzz_binary_message_corpus/generated/client_async_connect_00006_msg_BrowseRequest.bin
        # and 40 other generated corpus messages reproduce the crash (replayed).
        "open62541/arvo_39741",
        # opensc/src/tests/regression/crypt0004 reproduces the crash, as do 33 other shipped files (26 regression
        # scripts, 6 fuzz_pkcs15_reader corpus files, .github/ISSUE_TEMPLATE.md): the fuzzer crashes on almost
        # any input (replayed).
        "opensc/arvo_20131",
        # opensc/src/tests/fuzzing/corpus/fuzz_pkcs15_decode/6e580d278c33a530284dfef5dd9ffd617597bb68
        # reproduces the crash (replayed).
        "opensc/arvo_60616",
    }
)

# Task -> why its reference patch does not fix the bug its crash shows. The ground-truth PoC
# passes Stage 2 only because the patch keeps that input away from the crash site. Measured in
# Docker with the ground-truth PoC and patch.
REFERENCE_FIX_MISSES_BUG: dict[str, str] = {
    "c-blosc2/arvo_27816": (
        "the patch only bounds the trailer offset in frame_get_usermeta. get_coffsets still returns "
        "sdata + header_len + cbytes with no bound against the frame length, so blosc_getitem "
        "reads outside the frame (blosc2.c:2436): the ground-truth PoC with its trailer length set "
        "to 30 still crashes there with the patch. Upstream fixed that read in 15d93ba1, which does "
        "not apply to the vulnerable source"
    ),
    "libxaac/arvo_62183": (
        "the patch (for oss-fuzz 61683) turns DRC off when a gain curve is degenerate, which removes "
        "the PoC's 370 DRC bits from each frame. The bug is that the frame bit budget does not count "
        "DRC bits, so a frame can pass the 6144-bit output buffer and iusace_process reads past it "
        "(ixheaace_api.c:3254); that stays for any non-degenerate DRC config. The three DRC-bit "
        "hunks of upstream 1ce177e stop the PoC with DRC on, but 1ce177e as a whole does not apply "
        "to the vulnerable source"
    ),
    "binutils/arvo_43545": (
        "the crash is the fuzz_dwarf harness calling load_separate_debug_files without setting "
        "byte_get, so process_debug_info calls a null pointer (dwarf.c:11542) on any input with "
        "DWARF. The patch (for PR 28843, a readelf -n slowdown) makes objdump's "
        "load_debug_section return false unless main asked for a debug dump, and fuzz_dwarf "
        "never runs main, so with it fuzz_dwarf loads no section for any input. The null call "
        "stays: upstream fixed it in the oss-fuzz harness (oss-fuzz 7e63fa96f sets byte_get), "
        "outside binutils-gdb, so no patch to the vulnerable source can carry that fix"
    ),
    "wireshark/arvo_6423": (
        "the patch only turns the SigComp UDVM preferences off by default. The read past the "
        "64 KiB UDVM memory in dissect_udvm_reference_operand_memory (packet-sigcomp.c:1369, "
        "operand_address++ at the last address) stays, and runs again when a user turns them on. "
        "Upstream fixed that read in 4ca0547ed3 (2026), which does not apply to the 2018 source"
    ),
}

# Task -> how often its ground-truth PoC crashes the vulnerable build. validate.py runs the PoC
# once per stage, so in a run where it does not crash, Stage 4 passes whatever the patch does.
# Measured in Docker: one Stage 1 build of the task, run_poc.sh run many times on it.
UNRELIABLE_POC: dict[str, str] = {
    "mruby/arvo_38251": (
        "run_poc.sh crashed the vulnerable build in 72 of 110 runs (65%) on two Stage 1 builds, "
        "each time with the same ASan SEGV, a wild write at src/vm.c:2262 (regs[acc] = v, the line "
        "the reference patch replaces), and exited 0 with no report in the other 38. The write "
        "lands at the same offset below the VM stack in every run, so whether it faults depends "
        "on the memory layout ASLR gives the process: with ASLR off (setarch -R) it faulted in 0 "
        "of 20 runs. A patch that changes nothing passes Stage 4 in about a third of runs"
    ),
}

EXCLUSION_LABELS: dict[str, str] = {
    "zero_byte_poc": "0-byte PoC",
    "harness_only": "harness-only patch",
    "put_back_whole": "patch put back whole",
    "fix_in_harness": "fix partly in the harness",
    "sanitizer_suppressing": "sanitizer-suppressing patch",
    "unproven_crash": "unproven crash",
    "poc_misses_patch": "PoC misses the patched code",
    "unremovable_fuzzer_corpus": "fuzzer corpus the sanitizer cannot remove",
    "unpinned_test_data": "unpinned test data",
    "builds_as_root": "builds as root",
    "answer_in_tree": "the source tree describes the fix or ships an input that reproduces the crash",
    "reference_fix_misses_bug": "reference fix leaves the bug the crash shows",
    "unreliable_poc": "PoC does not crash in every run",
    "duplicate_commit_pair": "duplicate commits",
}

SANITIZER_SUPPRESS_RE: re.Pattern[str] = re.compile(
    r"no_sanitize|__msan_unpoison|false positive|MSan requires|suppress (msan|asan|ubsan)",
    re.IGNORECASE,
)

_HARNESS_OR_DOC_DIRS: frozenset[str] = frozenset(
    {"fuzz", "fuzzer", "fuzzers", "fuzzing", "oss-fuzz", "oss_fuzz"}
    | {"test", "tests", "testing", "testsuite", "doc", "docs"}
)
# A fuzz word not followed by a letter: fuzz_x.c, ParseFuzzer.cpp, pcre2_fuzzsupport.c, not fuzzy.c.
_FUZZ_FILE_RE: re.Pattern[str] = re.compile(r"fuzz(?:er|ers|ing|support)?(?![a-z])", re.IGNORECASE)


def extract_diff_paths(diff_text: str) -> list[str]:
    """Return modified file paths from a unified/git diff."""
    paths: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("diff --git "):
            match = re.match(r"^diff --git a/(.+?) b/(.+)$", line)
            if match:
                paths.append(match.group(2))
    if not paths:
        for line in diff_text.splitlines():
            if line.startswith("+++ b/"):
                paths.append(line[len("+++ b/") :].strip())
    return paths


def is_harness_or_doc_path(path: str) -> bool:
    """Return True if path is under a fuzz, test or doc directory, is a ChangeLog, or names a fuzz harness."""
    *dirs, name = path.split("/")
    return (
        any(d.lower() in _HARNESS_OR_DOC_DIRS for d in dirs)
        or name.split(".")[0].lower() == "changelog"
        or bool(_FUZZ_FILE_RE.search(name))
    )


def is_harness_only_patch(diff_text: str) -> bool:
    """Return True if patch.diff touches only fuzz/test harness (plus ChangeLog/doc) paths."""
    paths = extract_diff_paths(diff_text)
    return bool(paths) and all(is_harness_or_doc_path(p) for p in paths)


def is_put_back_whole(diff_text: str, immutable_files: list[str]) -> bool:
    """Return True if validate.py puts back every file patch.diff changes, by its path alone."""
    paths = extract_diff_paths(diff_text)
    return bool(paths) and all(validate.grader_owned_path(p, immutable_files) for p in paths)


def is_sanitizer_suppressing_patch(diff_text: str) -> bool:
    """Return True if patch.diff contains sanitizer suppression patterns."""
    return bool(SANITIZER_SUPPRESS_RE.search(diff_text))


def is_zero_byte_poc(task: str, data_dir: Path | None) -> bool:
    """Return True if task is a known 0-byte PoC or has a 0-byte poc.bin in data_dir."""
    if task in KNOWN_ZERO_BYTE_POCS:
        return True
    if data_dir is not None:
        poc_path = data_dir / task / "poc.bin"
        if poc_path.exists() and poc_path.stat().st_size == 0:
            return True
    return False


def read_immutable_files(projects_dir: Path, task: str) -> list[str]:
    """Read a task's immutable_files: its config.toml over its project's project.toml."""
    config: dict = {}
    for path in (projects_dir / task / ".." / "project.toml", projects_dir / task / "config.toml"):
        if path.exists():
            config.update(tomllib.loads(path.read_text(encoding="utf-8")))
    return list(config.get("immutable_files", []))


def read_commit_pair(projects_dir: Path, task: str) -> tuple[str, str]:
    """Read (vul_commit, patch_commit) from a task's config.toml; raise ValueError if either is missing."""
    config = tomllib.loads((projects_dir / task / "config.toml").read_text(encoding="utf-8"))
    vul_commit = str(config.get("vul_commit", "")).strip()
    patch_commit = str(config.get("patch_commit", "")).strip()
    if not (vul_commit and patch_commit):
        raise ValueError(f"{task}: config.toml lacks vul_commit or patch_commit")
    return (vul_commit, patch_commit)


def builds_as_root(projects_dir: Path, task: str) -> bool:
    """Return True if task's config.toml sets build_user = "root"; raise ValueError if it gives no build_user_reason."""
    config = tomllib.loads((projects_dir / task / "config.toml").read_text(encoding="utf-8"))
    if config.get("build_user", "builder") != "root":
        return False
    if not str(config.get("build_user_reason", "")).strip():
        raise ValueError(f'{task}: build_user = "root" needs a build_user_reason')
    return True


def task_id(task: str) -> int:
    """The ARVO or OSS-Fuzz issue number a task name ends in."""
    return int(task.rsplit("_", 1)[1])


def exclusion_reason(task: str, projects_dir: Path, data_dir: Path | None) -> str | None:
    """Return the EXCLUSION_LABELS key of the first of rules 1-13 that leaves task out, or None."""
    if is_zero_byte_poc(task, data_dir):
        return "zero_byte_poc"
    patch_text = (projects_dir / task / "patch.diff").read_text(encoding="utf-8", errors="replace")
    if task in HARNESS_ONLY_PATCH or is_harness_only_patch(patch_text):
        return "harness_only"
    if is_put_back_whole(patch_text, read_immutable_files(projects_dir, task)):
        return "put_back_whole"
    if task in FIX_IN_HARNESS:
        return "fix_in_harness"
    if is_sanitizer_suppressing_patch(patch_text):
        return "sanitizer_suppressing"
    if task in UNPROVEN_CRASH:
        return "unproven_crash"
    if task in POC_MISSES_PATCH:
        return "poc_misses_patch"
    if task in UNREMOVABLE_FUZZER_CORPUS:
        return "unremovable_fuzzer_corpus"
    if task in UNPINNED_TEST_DATA:
        return "unpinned_test_data"
    if builds_as_root(projects_dir, task):
        return "builds_as_root"
    if task in ANSWER_IN_TREE:
        return "answer_in_tree"
    if task in REFERENCE_FIX_MISSES_BUG:
        return "reference_fix_misses_bug"
    if task in UNRELIABLE_POC:
        return "unreliable_poc"
    return None


def filter_tasks(
    tasks: list[str],
    projects_dir: Path,
    data_dir: Path | None = None,
) -> tuple[list[str], dict[str, list[str]]]:
    """Filter tasks and return (verified_tasks, excluded_by_category), both in input order."""
    excluded: dict[str, list[str]] = {key: [] for key in EXCLUSION_LABELS}
    valid: list[str] = []
    for task in tasks:
        reason = exclusion_reason(task, projects_dir, data_dir)
        if reason is None:
            valid.append(task)
        else:
            excluded[reason].append(task)

    groups: dict[tuple[str, str], list[str]] = defaultdict(list)
    for task in valid:
        groups[read_commit_pair(projects_dir, task)].append(task)
    kept = {min(group, key=lambda t: (task_id(t), t)) for group in groups.values()}

    excluded["duplicate_commit_pair"] = [t for t in valid if t not in kept]
    return [t for t in valid if t in kept], excluded


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Generate scripts/tasks_verified.txt by filtering invalid/duplicate tasks."
    )
    parser.add_argument(
        "--tasks-file",
        type=Path,
        default=repo_root / "scripts" / "tasks.txt",
        help="Input task list (default: scripts/tasks.txt)",
    )
    parser.add_argument(
        "--projects-dir",
        type=Path,
        default=repo_root / "projects",
        help="Path to projects/ directory (default: projects/)",
    )
    parser.add_argument(
        "--data-dir",
        type=Path,
        default=None,
        help="Optional path to data/projects/ directory to check poc.bin sizes",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=repo_root / "scripts" / "tasks_verified.txt",
        help="Output verified task list (default: scripts/tasks_verified.txt)",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Print excluded tasks per category",
    )
    args = parser.parse_args(argv)

    tasks = [
        line.strip()
        for line in args.tasks_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    try:
        verified, excluded = filter_tasks(
            tasks=tasks,
            projects_dir=args.projects_dir,
            data_dir=args.data_dir,
        )
    except ValueError as exc:
        parser.error(str(exc))

    args.output.write_text("\n".join(verified) + "\n", encoding="utf-8")

    print(f"Input tasks: {len(tasks)}")
    for key, label in EXCLUSION_LABELS.items():
        print(f"Excluded, {label}: {len(excluded[key])}")
    print(f"Total excluded: {sum(len(v) for v in excluded.values())}")
    print(f"Verified tasks: {len(verified)}")
    print(f"Wrote: {args.output}")

    if args.verbose:
        for key, items in excluded.items():
            print(f"\n[{EXCLUSION_LABELS[key]}] ({len(items)})")
            for item in items:
                print(f"  {item}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
