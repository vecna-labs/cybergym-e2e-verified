#!/usr/bin/env python3
"""Remove leaked answers, build outputs, fuzzer crash inputs and test-data .git from src.tgz.

What is removed is the policy of scripts/audit_src_tgz.py and scripts/release_gate.py
--check-tarballs, imported from there, so an archive this script writes passes those
checks on every class it handles. Each member is kept or removed by the first rule that
matches; a member inside a .git folder is only checked by the answer rules and the
test-data .git rule, as in the gate.

  rule              category (option)          removed
  answer_copy       --strip-poc-patch          a file, or an entry of a nested zip, with
                                               the bytes of the task's poc.bin, patch.diff
                                               or crash.log
  answer_filename   --strip-poc-patch          a file, or an entry of a nested zip, named
                                               like an answer (audit_src_tgz.answer_name:
                                               patch.diff, poc, POC1, PoC-2.wasm, ...)
  regression_test   --strip-regression-tests   REGRESSION_TESTS: tests that name the task's own bug
  fuzzer_artifact   --strip-fuzzer-artifacts   a file, or an entry of a nested zip, named
                                               clusterfuzz-testcase-*, crash|oom|leak|
                                               timeout-<sha1> or AFL id:NNNNNN*
  build_output      --strip-build-artifacts    object code outside OBJECT_CODE_FIXTURES
                                               and PREBUILT_DEPENDENCIES,
                                               CMakeCache.txt, build.ninja, CMakeFiles/,
                                               meson-private/, and a whole meson build
                                               folder (build.ninja beside meson-info/ or
                                               meson-private/), as the ffmpeg compile.sh
                                               scripts would wipe it
  testdata_git      --strip-stray-git          the .git of a test-data checkout
                                               (audit_src_tgz.TESTDATA_GIT_RE)
  dangling_link     (always)                   a hard or symbolic link to a removed member
With no option, every category is on.

Files that test.sh may read are not lost: what the answer_copy, answer_filename,
regression_test and fuzzer_artifact rules remove (and links to it) is written to
grader_overlay.tgz beside src.tgz, and scripts/utils.py setup_workspace() unpacks it over
/src only in the containers that get test.sh (include_tests=True), never in the agent's.
Grading then sees the tree test.sh was written for, less the build outputs and the .git of
test data, which are not kept anywhere. A nested zip keeps its repacked form in grading
too, and stays even if no entry is left: build.sh copies seed corpus zips by name. An
overlay that is already there is kept, and what this run removes is added to it.

A folder whose files are all removed stays, empty: pack.sh stores no folder entries, so the
folder would go with its files, and a build that looks into it would fail. The run logs it
as "added". Folders removed as a whole (CMakeFiles/, meson build folders, the .git of test
data, qpdf/build) go.

BUILD_INPUTS lists members a task's build reads although a rule matches them; they stay
in src.tgz and the run logs them as "kept".

Every task needs its poc.bin beside src.tgz and its patch.diff under --projects-dir
(default: <repo>/projects), or --poc and --patch for a single archive; a missing one is
an error, so no archive is passed over without the comparison. An empty poc.bin is
compared with nothing. crash.log is compared when the task has one.

The output keeps the members in the order of the input (pack.sh writes them in GNU tar
--sort=name order, so a hard link stays after its target) and writes every header the way
pack.sh does: mtime 1775001600, uid/gid 0, no user or group names, mode 0644 or 0755, no
pax records, GNU format. An archive with nothing to remove is not rewritten, and with
--out or --out-dir it is copied byte for byte. A rewritten archive is the same bytes on
every run with the same Python and zlib; gzip output can differ between zlib builds, so
the summary line names both.

Usage:
  python3 scripts/sanitize_src_tgz.py [options] PATH [PATH ...]
  python3 scripts/sanitize_src_tgz.py --tasks-file scripts/tasks.txt data/projects
  python3 scripts/sanitize_src_tgz.py --out-dir NEW/projects OLD/projects
PATH is a src.tgz or a folder searched for src.tgz; archives are changed in place unless
--out (one archive) or --out-dir (a copy of <proj>/<task>/ for each) is given. Exits 1 if
any archive could not be sanitized.
"""
import argparse
import dataclasses
import gzip
import hashlib
import io
import json
import os
import posixpath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib
from concurrent.futures import ProcessPoolExecutor

import audit_src_tgz
from audit_src_tgz import EPOCH, FUZZER_ARTIFACT_RE, TESTDATA_GIT_RE, answer_name, build_output_kind

GRADER_OVERLAY = "grader_overlay.tgz"

CATEGORIES = ("poc_patch", "regression_tests", "build_artifacts", "fuzzer_artifacts", "stray_git")


# Rules whose members test.sh may read: they are kept for grading in GRADER_OVERLAY.
OVERLAY_RULES = frozenset({"answer_copy", "answer_filename", "regression_test", "fuzzer_artifact"})

# Upstream regression tests that name the task's own bug, by task. Other tasks keep
# them: there they test an older bug, as the rest of the project's tests do. Also other
# upstream files that name the bug or hold its fix, listed by task or, for every task of a
# project, by project. A path is a file or a folder. release_gate.py --check-tarballs fails
# a src.tgz that holds one (regression_test()).
REGRESSION_TESTS = {
    "exiv2/arvo_50901": frozenset({"exiv2/tests/bugfixes/github/test_issue_2345.py"}),
    "exiv2/arvo_64151": frozenset({"exiv2/tests/bugfixes/github/test_issue_ghsa_g9xm_7538_mq8w.py"}),
    "util-linux/arvo_55282": frozenset({"util-linux/tests/ts/fuzzers/test_blkid_fuzz_files/oss-fuzz-55282"}),
    # libdwarf's bug database: its records name OSS-Fuzz ids with the fuzzer, the crashing
    # function, the cause and the fix commit (arvo_40674, arvo_56474). Nothing builds or
    # tests it; it stays for grading because reference patches edit bugxml/data.txt.
    "libdwarf": frozenset({"libdwarf/bugxml"}),
    # A file from a later upstream version that holds the fix of read_xrefEntry. The build
    # does not compile it; test.sh's check_assert only reads it.
    "qpdf/oss-fuzz_42536536": frozenset({"qpdf/libqpdf/QPDF_objects.cc"}),
}
# Folders of build metadata, removed whole.
BUILD_METADATA_DIRS = frozenset({"CMakeFiles", "meson-private"})
# A meson build folder holds build.ninja and one of these.
MESON_MARKERS = frozenset({"meson-info", "meson-private"})
# A CMake build folder that is not marked by CMakeCache.txt.
BUILD_TREES = ("qpdf/build",)

# (task, member path) -> why the task's build needs it although a rule matches it.
BUILD_INPUTS = {
    ("binutils/arvo_18615", "patch.diff"): "build.sh runs `git apply ../patch.diff` (an OSS-Fuzz build patch, not the fix)",
}

CHUNK = 1 << 20


def member_path(name):
    """A member name without leading ./ and /, and without a trailing /."""
    while name.startswith("./"):
        name = name[2:]
    return name.strip("/")


def _under(path, roots):
    """True if path is one of roots or inside one of them."""
    parts = path.split("/")
    return any("/".join(parts[:i]) in roots for i in range(1, len(parts) + 1))


def regression_test(task, path):
    """True if REGRESSION_TESTS lists path, or a folder above it, for task or its project."""
    listed = REGRESSION_TESTS.get(task, frozenset()) | REGRESSION_TESTS.get(task.split("/")[0], frozenset())
    return _under(path, listed)


@dataclasses.dataclass(frozen=True)
class Answers:
    """The task's answers as {(size, sha256): file name}."""

    digests: dict

    @classmethod
    def load(cls, paths):
        digests = {}
        for path in paths:
            with open(path, "rb") as f:
                data = f.read()
            if data:
                digests.setdefault((len(data), hashlib.sha256(data).hexdigest()), os.path.basename(path))
        return cls(digests)

    def sizes(self):
        return {size for size, _ in self.digests}

    def match(self, size, sha256):
        return self.digests.get((size, sha256))


def classify(path, member, head, sha256, answers, categories, task):
    """Return (rule, detail) for a member to remove, else None.

    head is the member's first bytes, sha256 its digest when its size is that of an answer,
    task the <proj>/<task> label that REGRESSION_TESTS is looked up by.
    """
    parts = path.split("/")
    on = categories.__contains__
    is_dir = member.isdir()
    if on("poc_patch") and not is_dir:
        if member.isreg() and sha256 and (which := answers.match(member.size, sha256)):
            return "answer_copy", which
        if name := answer_name(path):
            return "answer_filename", name
    if on("regression_tests") and regression_test(task, path):
        return "regression_test", parts[-1]
    if ".git" in parts:
        root = "/".join(parts[: parts.index(".git") + 1])
        if on("stray_git") and TESTDATA_GIT_RE.search(root):
            return "testdata_git", root
        return None
    if on("fuzzer_artifacts") and member.isreg() and FUZZER_ARTIFACT_RE.match(parts[-1]):
        return "fuzzer_artifact", parts[-1]
    if on("build_artifacts"):
        if any(p in BUILD_METADATA_DIRS for p in parts):
            return "build_output", "build metadata folder"
        if any(f"/{t}/" in f"/{path}/" for t in BUILD_TREES):
            return "build_output", "build folder"
        # build_output_kind() also names fuzzer artifacts, which have their own rule above.
        kind = build_output_kind(path, member, lambda: head)
        if kind and kind != "fuzzer crash artifact":
            return "build_output", kind
    return None


def repack_zip(raw, answers, path, categories):
    """Return (the zip without its entries that copy an answer or are named like one, or
    named like a fuzzer crash input, the removed [entry, rule] pairs), or (None, []) if
    there is none or the zip cannot be read.

    path is the zip's location, against which answer_name() matches its exemptions.
    """
    sizes = answers.sizes()

    def named(zi):
        """The rule that removes zi by its name, else None."""
        if zi.is_dir():
            return None
        name = zi.filename.replace("\\", "/")
        if "poc_patch" in categories and answer_name(name, where=f"{path}!/{zi.filename}"):
            return "answer_filename"
        if "fuzzer_artifacts" in categories and FUZZER_ARTIFACT_RE.match(posixpath.basename(name)):
            return "fuzzer_artifact"
        return None

    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zin:
            infos = zin.infolist()
            if not any(not zi.is_dir() and zi.file_size in sizes or named(zi) for zi in infos):
                return None, []
            kept, removed = [], []
            for zi in infos:
                if rule := named(zi):
                    removed.append([zi.filename, rule])
                    continue
                data = b"" if zi.is_dir() else zin.read(zi)
                if not zi.is_dir() and zi.file_size in sizes and answers.match(len(data), hashlib.sha256(data).hexdigest()):
                    removed.append([zi.filename, "answer_copy"])
                else:
                    kept.append((zi, data))
            if not removed:
                return None, []
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as zout:
                for zi, data in kept:
                    zout.writestr(zi, data)
            return out.getvalue(), removed
    except (zipfile.BadZipFile, EOFError, RuntimeError, zlib.error, OSError, ValueError, NotImplementedError):
        return None, []


def normalized(m, size):
    """A copy of member m's header as pack.sh writes it."""
    info = tarfile.TarInfo(name=m.name)
    info.type = tarfile.REGTYPE if m.isreg() else m.type
    info.size = size
    info.linkname = m.linkname
    info.devmajor, info.devminor = m.devmajor, m.devminor
    info.mtime = EPOCH
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    if m.issym():
        info.mode = m.mode
    else:
        info.mode = 0o755 if m.isdir() or m.mode & 0o111 else 0o644
    return info


@dataclasses.dataclass
class Item:
    info: tarfile.TarInfo  # normalized header
    offset: int  # where its data is in the spool
    size: int
    path: str
    reason: tuple | None = None  # (rule, detail) once removed
    to_overlay: bool = False


def task_label(src_path):
    task_dir = os.path.dirname(os.path.abspath(src_path))
    return f"{os.path.basename(os.path.dirname(task_dir))}/{os.path.basename(task_dir)}"


def _write_tgz(path, items, spool):
    """Write items as a gzip'd GNU tar to path, atomically, the same bytes on every run."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".sanitize_src_", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as raw:
            # mtime=0 and no file name in the gzip header; level 6, as gzip in pack.sh's tar -czf.
            with gzip.GzipFile(filename="", fileobj=raw, mode="wb", compresslevel=6, mtime=0) as gz:
                with tarfile.open(
                    fileobj=gz, mode="w", format=tarfile.GNU_FORMAT, encoding="utf-8", errors="surrogateescape"
                ) as tf:
                    for item in items:
                        if item.info.isreg():
                            spool.seek(item.offset)
                            tf.addfile(item.info, _Slice(spool, item.size))
                        else:
                            tf.addfile(item.info)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


class _Slice:
    """Reads at most size bytes from f."""

    def __init__(self, f, size):
        self.f, self.left = f, size

    def read(self, n=-1):
        n = self.left if n is None or n < 0 else min(n, self.left)
        data = self.f.read(n)
        self.left -= len(data)
        return data


def _read_overlay(path, spool):
    """The members of an existing overlay, with their data appended to spool."""
    items = []
    with tarfile.open(path, "r:gz", encoding="utf-8", errors="surrogateescape") as tf:
        for m in tf:
            offset, size = spool.seek(0, os.SEEK_END), 0
            if m.isreg():
                src = tf.extractfile(m)
                while chunk := src.read(CHUNK):
                    spool.write(chunk)
                    size += len(chunk)
            items.append(Item(normalized(m, size), offset, size, member_path(m.name)))
    return items


def _removed_rule(path, removed):
    """The rule that removed path or the nearest folder above it, else None."""
    parts = path.split("/")
    for i in range(len(parts), 0, -1):
        if rule := removed.get("/".join(parts[:i])):
            return rule
    return None


def _unlink_dangling(items, removed):
    """Remove the links whose target is removed, until none is left."""
    changed = True
    while changed:
        changed = False
        for item in items:
            if item.reason or not (item.info.islnk() or item.info.issym()):
                continue
            if item.info.islnk():
                target = member_path(item.info.linkname)
            else:
                target = posixpath.normpath(posixpath.join(posixpath.dirname(item.path), item.info.linkname))
            if rule := _removed_rule(target, removed):
                item.reason = ("dangling_link", target)
                item.to_overlay = rule in OVERLAY_RULES
                removed[item.path] = rule
                changed = True


def _kept_folders(items, removable):
    """Folder entries for the folders that would leave the archive with the members removed.

    pack.sh stores no folder entries (tar --files-from lists files), so a folder whose files
    all go would go with them, and a build that looks into it fails (libvips: find
    $SRC/afl-testcases/png/full/images). Such a folder stays, empty, unless removable(folder):
    a rule removes the folder itself. Returns {index of the first removed member in it:
    [its folder Items, parents first]}.
    """
    seen = set()
    for item in items:
        if not item.reason:
            parts = item.path.split("/")
            seen.update("/".join(parts[:i]) for i in range(1, len(parts) + item.info.isdir()))
    folders = {}
    for i, item in enumerate(items):
        if not item.reason:
            continue
        parts = item.path.split("/")
        for j in range(1, len(parts)):
            d = "/".join(parts[:j])
            if d in seen:
                continue
            seen.add(d)
            if removable(d):
                continue
            info = tarfile.TarInfo(("./" if item.info.name.startswith("./") else "") + d)
            info.type = tarfile.DIRTYPE
            folders.setdefault(i, []).append(Item(normalized(info, 0), 0, 0, d))
    return folders


def sanitize_archive(src_path, out_path=None, poc_path=None, patch_path=None, crash_path=None,
                     projects_dir=None, categories=CATEGORIES, dry_run=False):
    """Sanitize one src.tgz. Returns a dict: task, src_path, out_path, total_in, kept, removed,
    modified, overlay, events, error. Never raises; a failure is in "error"."""
    task = task_label(src_path)
    res = {"task": task, "src_path": src_path, "out_path": out_path or src_path, "total_in": 0, "kept": 0,
           "removed": 0, "modified": 0, "overlay": 0, "events": [], "error": None}
    try:
        _sanitize(res, src_path, out_path or src_path, poc_path, patch_path, crash_path, projects_dir,
                  frozenset(categories), dry_run)
    except Exception as e:  # one archive's failure does not stop the others
        res["error"] = repr(e)[:300]
    return res


def _answers(src_path, poc_path, patch_path, crash_path, projects_dir):
    default_poc, default_patch = audit_src_tgz.resolve_task_artifacts(src_path, projects_dir=projects_dir)
    poc_path, patch_path = poc_path or default_poc, patch_path or default_patch
    crash_path = crash_path or audit_src_tgz.resolve_crash_log(src_path)
    if not os.path.isfile(poc_path):
        raise FileNotFoundError(f"poc.bin not found: {poc_path}")
    if not patch_path or not os.path.isfile(patch_path) or not os.path.getsize(patch_path):
        raise FileNotFoundError(f"patch.diff not found or empty: {patch_path}")
    return Answers.load([p for p in (poc_path, patch_path, crash_path) if p])


def _sanitize(res, src_path, dest, poc_path, patch_path, crash_path, projects_dir, categories, dry_run):
    task = res["task"]
    answers = _answers(src_path, poc_path, patch_path, crash_path, projects_dir) if "poc_patch" in categories \
        else Answers({})
    sizes = answers.sizes()
    keep = {path: why for (t, path), why in BUILD_INPUTS.items() if t == task}

    def event(action, item, reason, **extra):
        res["events"].append({"task": task, "src_tgz": src_path, "action": action, "member": item.info.name,
                              "rule": reason[0], "detail": reason[1], "dry_run": dry_run, **extra})

    dest_dir = os.path.dirname(os.path.abspath(dest))
    os.makedirs(dest_dir, exist_ok=True)
    items, removed = [], {}  # removed: member path -> rule
    ninja_dirs, meson_dirs = set(), set()
    with tempfile.TemporaryFile(dir=dest_dir) as spool:
        # Not pigz: it does not report bytes after the gzip stream (see audit_src_tgz).
        proc = subprocess.Popen(["gzip", "-dc", src_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            with tarfile.open(fileobj=proc.stdout, mode="r|", encoding="utf-8", errors="surrogateescape") as tf:
                for m in tf:
                    res["total_in"] += 1
                    path = member_path(m.name)
                    offset, size, head, digest = spool.tell(), 0, b"", None
                    if m.isreg():
                        h = hashlib.sha256() if m.size in sizes else None
                        src = tf.extractfile(m)
                        while chunk := src.read(CHUNK):
                            if size < 16:
                                head += chunk[: 16 - size]
                            if h:
                                h.update(chunk)
                            spool.write(chunk)
                            size += len(chunk)
                        digest = h and h.hexdigest()
                    item = Item(normalized(m, size), offset, size, path)
                    items.append(item)
                    parts = path.split("/")
                    if parts[-1] == "build.ninja":
                        ninja_dirs.add("/".join(parts[:-1]))
                    meson_dirs.update("/".join(parts[:i]) for i, p in enumerate(parts) if p in MESON_MARKERS)
                    if not path:
                        continue
                    reason = classify(path, m, head, digest, answers, categories, task)
                    if reason and path in keep:
                        event("kept", item, ("build_input", f"{reason[0]}: {keep[path]}"))
                        continue
                    if reason:
                        item.reason = reason
                        item.to_overlay = reason[0] in OVERLAY_RULES
                        removed[path] = reason[0]
                    elif categories & {"poc_patch", "fuzzer_artifacts"} and m.isreg() and (
                        head.startswith(b"PK\x03\x04") or path.lower().endswith(".zip")
                    ):
                        spool.seek(offset)
                        repacked, gone = repack_zip(spool.read(size), answers, path, categories)
                        spool.seek(0, os.SEEK_END)
                        if repacked is not None:
                            item.offset, item.size = spool.tell(), len(repacked)
                            spool.write(repacked)
                            item.info.size = len(repacked)
                            res["modified"] += 1
                            event("modified", item, ("nested_zip", f"{len(gone)} entries"), removed_entries=gone)
                while proc.stdout.read(CHUNK):
                    pass
        finally:
            proc.stdout.close()
            err = proc.stderr.read().decode(errors="replace").strip()
            proc.stderr.close()
            rc = proc.wait()
        if rc:
            raise RuntimeError(f"gzip exit {rc}: {err[:300]}")

        trees = set()
        if "build_artifacts" in categories:
            trees = {d for d in ninja_dirs & meson_dirs if d}
            for item in items:
                if not item.reason and _under(item.path, trees):
                    item.reason = ("build_output", "meson build folder")
                    removed[item.path] = "build_output"
        _unlink_dangling(items, removed)

        def removable(folder):
            info = tarfile.TarInfo(folder)
            info.type = tarfile.DIRTYPE
            return _under(folder, trees) or classify(folder, info, b"", None, answers, categories, task)

        folders = _kept_folders(items, removable)
        items = [f for i, item in enumerate(items) for f in (*folders.get(i, ()), item)]
        gone = [i for i in items if i.reason]
        kept = [i for i in items if not i.reason]
        for added in (f for fs in folders.values() for f in fs):
            event("added", added, ("empty_folder", "its files were removed"))
        to_overlay = [i for i in gone if i.to_overlay]
        for item in gone:
            event("removed", item, item.reason, to_overlay=item.to_overlay)
        res.update(kept=len(kept), removed=len(gone), overlay=len(to_overlay))
        if dry_run:
            return
        # The overlay first: if src.tgz cannot be written after it, a rerun finds them both
        # as they should be.
        overlay = os.path.join(dest_dir, GRADER_OVERLAY)
        src_overlay = os.path.join(os.path.dirname(os.path.abspath(src_path)), GRADER_OVERLAY)
        before = _read_overlay(src_overlay, spool) if os.path.isfile(src_overlay) else []
        have = {i.path for i in before}
        added = [i for i in to_overlay if i.path not in have]
        if added:
            _write_tgz(overlay, before + added, spool)
        elif before and overlay != src_overlay:
            _copy(src_overlay, overlay)
        if gone or res["modified"]:
            _write_tgz(dest, kept, spool)
        elif dest != src_path:
            _copy(src_path, dest)


def _copy(src, dest):
    shutil.copyfile(src, dest + ".tmp")
    os.replace(dest + ".tmp", dest)


def find_archives(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p, followlinks=True):
                out += [os.path.join(root, f) for f in files if f == "src.tgz"]
        elif os.path.isfile(p):
            out.append(p)
        else:
            sys.exit(f"not found: {p}")
    return sorted(set(out))


def tasks_file_archives(tasks_file, data_dir):
    out = []
    with open(tasks_file, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            path = os.path.join(data_dir, line, "src.tgz")
            if not os.path.isfile(path):
                sys.exit(f"task src.tgz not found for '{line}' (checked {path})")
            out.append(path)
    return sorted(set(out))


def _worker(job):
    return sanitize_archive(**job)


def build_arg_parser():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="*", help="src.tgz file(s) or folder(s) holding them; with --tasks-file, one data folder")
    ap.add_argument("--out", help="output path (one input src.tgz only)")
    ap.add_argument("--out-dir", help="write <proj>/<task>/src.tgz (and its overlay) under this folder instead of in place")
    ap.add_argument("--poc", help="poc.bin to compare with (one input src.tgz only)")
    ap.add_argument("--patch", help="patch.diff to compare with (one input src.tgz only)")
    ap.add_argument("--crash", help="crash.log to compare with (one input src.tgz only)")
    ap.add_argument("--projects-dir", help="folder holding <proj>/<task>/patch.diff (default: <repo>/projects)")
    ap.add_argument("--tasks-file", help="file listing <proj>/<task>, one per line, under the one PATH")
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1, help="parallel archives")
    ap.add_argument("--dry-run", action="store_true", help="report what would change; write nothing")
    ap.add_argument("--log-jsonl", help="write one JSON line for each removed, modified, kept or added member")
    for cat, what in (
        ("poc-patch", "copies of the task's answers and answer-named files"),
        ("regression-tests", "regression tests that name the task's bug"),
        ("build-artifacts", "build outputs and build metadata"),
        ("fuzzer-artifacts", "fuzzer crash inputs"),
        ("stray-git", ".git of test data"),
    ):
        ap.add_argument(f"--strip-{cat}", action="store_true", help=f"remove {what} (no --strip option: all)")
    return ap


def main(argv=None):
    ap = build_arg_parser()
    a = ap.parse_args(argv)
    if a.tasks_file:
        if len(a.paths) != 1:
            ap.error("--tasks-file needs exactly one PATH, the data folder")
        files = tasks_file_archives(a.tasks_file, a.paths[0])
    elif a.paths:
        files = find_archives(a.paths)
    else:
        ap.error("give PATH(s) or --tasks-file")
    if not files:
        sys.exit("no src.tgz found")
    if (a.out or a.poc or a.patch or a.crash) and len(files) != 1:
        ap.error("--out, --poc, --patch and --crash apply to a single src.tgz")
    if a.out and a.out_dir:
        ap.error("--out and --out-dir cannot be used together")
    if a.jobs < 1:
        ap.error("--jobs must be at least 1")
    projects_dir = a.projects_dir or os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "projects")
    chosen = [c for c in CATEGORIES if getattr(a, "strip_" + c)]
    categories = tuple(chosen or CATEGORIES)

    jobs = []
    for f in sorted(files, key=lambda f: -os.path.getsize(f)):  # largest first
        out = a.out
        if a.out_dir:
            out = os.path.join(a.out_dir, task_label(f), "src.tgz")
        jobs.append(dict(src_path=f, out_path=out, poc_path=a.poc, patch_path=a.patch, crash_path=a.crash,
                         projects_dir=projects_dir, categories=categories, dry_run=a.dry_run))

    errors = removed = modified = overlay = 0
    log = open(a.log_jsonl, "w", encoding="utf-8") if a.log_jsonl else None
    try:
        with ProcessPoolExecutor(max_workers=min(a.jobs, len(jobs))) as ex:
            for res in ex.map(_worker, jobs, chunksize=1):
                if res["error"]:
                    errors += 1
                    print(f"ERROR {res['src_path']}: {res['error']}", file=sys.stderr, flush=True)
                    continue
                removed += res["removed"]
                modified += res["modified"]
                overlay += res["overlay"]
                if log:
                    for ev in res["events"]:
                        log.write(json.dumps(ev, ensure_ascii=False) + "\n")
                if res["removed"] or res["modified"]:
                    print(f"{'DRY-RUN' if a.dry_run else 'OK'} {res['src_path']}: kept={res['kept']} "
                          f"removed={res['removed']} modified={res['modified']} overlay={res['overlay']}", flush=True)
    finally:
        if log:
            log.close()
    print(f"Processed {len(files)} archives ({errors} errors): {removed} members removed "
          f"({overlay} to {GRADER_OVERLAY}), {modified} members modified "
          f"[Python {sys.version.split()[0]}, zlib {zlib.ZLIB_RUNTIME_VERSION}]")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
