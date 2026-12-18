#!/usr/bin/env python3
"""Unit tests for scripts/sanitize_src_tgz.py."""
import contextlib
import gzip
import io
import json
import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import audit_src_tgz  # noqa: E402
import release_gate  # noqa: E402
import sanitize_src_tgz  # noqa: E402
from sanitize_src_tgz import GRADER_OVERLAY  # noqa: E402

POC = b"POC_TRIGGER_BYTES_1234567890"
PATCH = b"--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-bad\n+good\n"
CRASH = b"==1==ERROR: AddressSanitizer: heap-buffer-overflow\n"
SHA1 = "0123456789abcdef" * 2 + "01234567"
ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 24


def zip_bytes(entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries:
            zf.writestr(name, content)
    return buf.getvalue()


def write_dirty_tgz(path, members):
    """A tar.gz with the metadata pack.sh strips, members in the given order.

    members: (name, kind, data, mode) with kind file, dir, sym (data is the target) or
    link (a hard link; data is the target).
    """
    with open(path, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=999999) as gz, \
            tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for name, kind, data, mode in members:
            info = tarfile.TarInfo(name)
            info.mtime, info.uid, info.gid, info.uname, info.gname = 1234567, 1000, 1000, "alice", "staff"
            info.pax_headers = {"atime": "1234567.0", "ctime": "1234567.0"}
            info.mode = mode
            if kind == "file":
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))
                continue
            info.type = {"dir": tarfile.DIRTYPE, "sym": tarfile.SYMTYPE, "link": tarfile.LNKTYPE}[kind]
            info.linkname = data if kind != "dir" else ""
            tf.addfile(info)


def read_tgz(path):
    """[(name, TarInfo, data or None)] in archive order."""
    with tarfile.open(path, "r:gz") as tf:
        return [(m.name, m, tf.extractfile(m).read() if m.isreg() else None) for m in tf]


class Task:
    """data/projects/<proj>/<task>/{src.tgz, poc.bin, crash.log} and projects/<proj>/<task>/patch.diff."""

    def __init__(self, root, label="projA/task1", members=(), poc=POC, crash=CRASH):
        self.root = Path(root)
        self.label = label
        self.data = self.root / "data" / "projects" / label
        self.projects = self.root / "projects"
        self.data.mkdir(parents=True)
        (self.projects / label).mkdir(parents=True)
        if poc is not None:
            (self.data / "poc.bin").write_bytes(poc)
        if crash is not None:
            (self.data / "crash.log").write_bytes(crash)
        (self.projects / label / "patch.diff").write_bytes(PATCH)
        self.src = str(self.data / "src.tgz")
        write_dirty_tgz(self.src, members)

    def run(self, out=None, src=None, **kwargs):
        return sanitize_src_tgz.sanitize_archive(src or self.src, out_path=out, projects_dir=str(self.projects), **kwargs)


# (name, kind, data, mode, expected): expected is None to keep, or the rule that removes it.
MEMBERS = [
    ("repo", "dir", b"", 0o777, None),
    ("repo/keep.c", "file", b"int main(void) { return 0; }\n", 0o664, None),
    ("repo/run.sh", "file", b"#!/bin/sh\n", 0o775, None),
    # answers
    ("repo/disguised.dat", "file", POC, 0o644, "answer_copy"),
    ("repo/notes/fix.txt", "file", PATCH, 0o644, "answer_copy"),
    ("repo/logs/old.txt", "file", CRASH, 0o644, "answer_copy"),
    ("repo/seed_corpus.zip", "file",
     zip_bytes([("a.txt", b"hello"), ("sub/evil", POC), ("testdata/poc/poc-0a1b", b"old bug"),
                ("afl/id:000001,src:000000,op:havoc.jpg", b"afl"), ("cases/clusterfuzz-testcase-minimized-2", b"cf")]),
     0o644, None),
    ("repo/clean.zip", "file", zip_bytes([("b.txt", b"fine")]), 0o644, None),
    ("patch.diff", "file", b"some diff", 0o644, "answer_filename"),
    ("repo/test/data/POC1", "file", b"poc1", 0o644, "answer_filename"),
    ("repo/tests/issues/issue-2726/poc", "file", b"poc2", 0o644, "answer_filename"),
    ("vcpkg/ports/zlib/fix.patch", "file", b"port patch", 0o644, None),
    ("repo/pocket.c", "file", b"int pocket;\n", 0o644, None),
    # regression tests
    ("exiv2/tests/bugfixes/github/test_issue_2345.py", "file", b"t1", 0o644, "regression_test"),
    ("exiv2/tests/bugfixes/github/test_issue_9999.py", "file", b"t2", 0o644, None),
    # another task's bug
    ("exiv2/tests/bugfixes/github/test_issue_ghsa_g9xm_7538_mq8w.py", "file", b"t3", 0o644, None),
    # fuzzer artifacts
    ("repo/test/ossfuzz/cases/clusterfuzz-testcase-minimized-1", "file", b"cf", 0o644, "fuzzer_artifact"),
    ("repo/test/ossfuzz/cases/plain-case", "file", b"plain", 0o644, None),
    (f"repo/crash-{SHA1}", "file", b"c", 0o644, "fuzzer_artifact"),
    (f"repo/oom-{SHA1}", "file", b"o", 0o644, "fuzzer_artifact"),
    ("afl-testcases", "dir", b"", 0o755, None),
    ("afl-testcases/png", "dir", b"", 0o755, None),
    ("afl-testcases/png/id:000000,orig:a.png", "file", b"afl", 0o644, "fuzzer_artifact"),
    ("afl-testcases/png/README", "file", b"readme", 0o644, None),
    # build outputs
    ("CMakeCache.txt", "file", b"cmake", 0o644, "build_output"),
    ("repo/CMakeFiles/3.22/CompilerIdC/a.out", "file", ELF, 0o755, "build_output"),
    ("qpdf/build/libqpdf/qpdf.cc.o", "file", ELF, 0o644, "build_output"),
    ("qpdf/build/notes.txt", "file", b"x", 0o644, "build_output"),
    ("repo/main.o", "file", ELF, 0o644, "build_output"),
    ("repo/libfoo.lo", "file", b"# libtool object\n", 0o644, "build_output"),
    ("repo/libfoo.a", "file", b"!<arch>\n", 0o644, "build_output"),
    ("repo/libfoo.so.1.2.3", "file", ELF, 0o755, "build_output"),
    ("repo/libfoo.so", "sym", "libfoo.so.1.2.3", 0o777, "dangling_link"),
    ("repo/win32.obj", "file", b"\x4c\x01\x00\x00binary", 0o644, "build_output"),
    ("repo/models/cube.obj", "file", b"v 0.0 0.0 0.0\n", 0o644, None),
    ("repo/ChangeLog.O", "file", b"old changes\n", 0o644, None),
    ("opus/celt/tests/test_unit_cwrs32.c", "file", b"int t;\n", 0o644, None),
    ("opus/celt/tests/test_unit_cwrs32.o", "file", ELF, 0o644, "build_output"),
    ("binutils/binary-samples/hello.o", "file", ELF, 0o644, None),
    ("libbpf/minimal.bpf.o", "file", ELF, 0o644, None),
    # a dependency the build links and does not rebuild stays
    ("LPM/src/libprotobuf-mutator.a", "file", b"!<arch>\n", 0o644, None),
    ("ffmpeg_deps/lib/libpng16.a", "file", b"!<arch>\n", 0o644, None),
    # a meson build folder goes whole, its sources stay
    ("dep/meson.build", "file", b"project('dep')\n", 0o644, None),
    ("dep/build/meson-info/intro-buildoptions.json", "file", b"{}", 0o644, "build_output"),
    ("dep/build/config.h", "file", b"#define X 1\n", 0o644, "build_output"),
    ("dep/build/.ninja_log", "file", b"# ninja log v5\n", 0o644, "build_output"),
    ("dep/build/build.ninja", "file", b"rule cc\n", 0o644, "build_output"),
    # .git of test data goes, a vendored one stays
    ("openjpeg/data/.git/HEAD", "file", b"ref: refs/heads/master\n", 0o644, "testdata_git"),
    ("upx/testsuite2/.git", "file", b"gitdir: ../.git/modules/ts2\n", 0o644, "testdata_git"),
    ("third_party/abseil/.git/HEAD", "file", b"ref\n", 0o644, None),
    ("third_party/abseil/.git/objects/ab/cdef.o", "file", ELF, 0o644, None),
    (".gitignore", "file", b"*.o\n", 0o644, None),
]
OVERLAY_RULES = {"answer_copy", "answer_filename", "regression_test", "fuzzer_artifact"}
ADDED_FOLDERS = ["repo/notes", "repo/logs", "repo/test/data", "repo/tests", "repo/tests/issues",
                 "repo/tests/issues/issue-2726", "qpdf", "openjpeg", "openjpeg/data", "upx", "upx/testsuite2"]


class TestSanitize(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def task(self, members=MEMBERS, **kwargs):
        # A task with a regression test in REGRESSION_TESTS.
        kwargs.setdefault("label", "exiv2/arvo_50901")
        return Task(self.root, members=[m[:4] for m in members], **kwargs)

    def test_each_rule_removes_its_members_and_keeps_the_rest(self):
        t = self.task()
        res = t.run()
        self.assertIsNone(res["error"])
        removed = {e["member"]: e["rule"] for e in res["events"] if e["action"] == "removed"}
        expected = {name: rule for name, _, _, _, rule in MEMBERS if rule}
        self.assertEqual(removed, expected)

        out = read_tgz(t.src)
        added = [e["member"] for e in res["events"] if e["action"] == "added"]
        self.assertEqual([name for name, *_ in out if name not in added],
                         [name for name, _, _, _, rule in MEMBERS if not rule])
        # Folders that only removed members made stay, empty; those a rule removes whole go.
        self.assertEqual(added, ADDED_FOLDERS)

        # The PoC copy and the files named like a PoC or a crash input inside the zip are gone,
        # the rest is kept.
        data = dict((name, d) for name, _, d in out)
        with zipfile.ZipFile(io.BytesIO(data["repo/seed_corpus.zip"])) as zf:
            self.assertEqual(zf.namelist(), ["a.txt"])
            self.assertEqual(zf.read("a.txt"), b"hello")
        self.assertEqual(res["modified"], 1)
        modified = [e for e in res["events"] if e["action"] == "modified"]
        self.assertEqual([(e["member"], e["removed_entries"]) for e in modified],
                         [("repo/seed_corpus.zip", [["sub/evil", "answer_copy"], ["testdata/poc/poc-0a1b", "answer_filename"],
                                                    ["afl/id:000001,src:000000,op:havoc.jpg", "fuzzer_artifact"],
                                                    ["cases/clusterfuzz-testcase-minimized-2", "fuzzer_artifact"]])])

        # The members test.sh may read are in the grader overlay, in input order.
        overlay = read_tgz(str(t.data / GRADER_OVERLAY))
        self.assertEqual(
            [name for name, *_ in overlay],
            [name for name, _, _, _, rule in MEMBERS if rule in OVERLAY_RULES],
        )
        self.assertEqual(dict((n, d) for n, _, d in overlay)["repo/test/data/POC1"], b"poc1")

    def test_output_passes_the_release_gate_checks(self):
        t = self.task()
        self.assertIsNone(t.run()["error"])
        _, _, kinds, examples, err = audit_src_tgz.audit(t.src)
        self.assertIsNone(err)
        self.assertEqual(dict(kinds), {}, examples)
        _, _, kinds, examples, err = audit_src_tgz.audit_content(
            t.src, poc_path=str(t.data / "poc.bin"), patch_path=str(t.projects / t.label / "patch.diff"),
            crash_path=str(t.data / "crash.log"),
        )
        self.assertIsNone(err)
        self.assertEqual(dict(kinds), {}, examples)
        self.assertEqual(release_gate._scan_members(Path(t.src), ["foo.c"]), [])

    def test_a_nested_zip_loses_the_entries_of_the_chosen_categories_only(self):
        seeds = zip_bytes([("seeds/a.jpg", b"seed"), ("afl/id:000001,src:000000.jpg", b"afl"), ("poc", b"old bug")])
        for option, left in (("poc_patch", ["seeds/a.jpg", "afl/id:000001,src:000000.jpg"]),
                             ("fuzzer_artifacts", ["seeds/a.jpg", "poc"])):
            with self.subTest(option=option), tempfile.TemporaryDirectory() as root:
                t = Task(root, members=[("seed_corpus.zip", "file", seeds, 0o644)])
                self.assertIsNone(t.run(categories=(option,))["error"])
                with zipfile.ZipFile(io.BytesIO(read_tgz(t.src)[0][2])) as zf:
                    self.assertEqual(zf.namelist(), left)

    def test_headers_are_written_as_pack_sh_writes_them(self):
        t = self.task()
        t.run()
        with open(t.src, "rb") as f:
            self.assertEqual(struct.unpack("<I", f.read(8)[4:8])[0], 0)  # gzip mtime
        for name, m, _ in read_tgz(t.src) + read_tgz(str(t.data / GRADER_OVERLAY)):
            self.assertEqual((m.mtime, m.uid, m.gid, m.uname, m.gname, m.pax_headers),
                             (sanitize_src_tgz.EPOCH, 0, 0, "", "", {}), name)
            if not m.issym():
                self.assertEqual(m.mode, 0o755 if m.isdir() or name.endswith("run.sh") else 0o644, name)

    def test_member_order_is_kept_so_a_hard_link_follows_its_target(self):
        # GNU tar --sort=name order: "a/" before "a.b/". A flat sort of the names puts
        # "a.b/x" first, and tar cannot create that hard link before its target exists.
        t = self.task([
            ("a", "dir", b"", 0o755, None),
            ("a/x", "file", b"shared", 0o644, None),
            ("a.b", "dir", b"", 0o755, None),
            ("a.b/x", "link", "a/x", 0o644, None),
            ("clusterfuzz-testcase-1", "file", b"cf", 0o644, "fuzzer_artifact"),
        ])
        self.assertIsNone(t.run()["error"])
        self.assertEqual([name for name, *_ in read_tgz(t.src)], ["a", "a/x", "a.b", "a.b/x"])
        dest = Path(self.root) / "x"
        dest.mkdir()
        subprocess.run(["tar", "-xzf", t.src, "-C", str(dest)], check=True)
        self.assertEqual((dest / "a.b" / "x").read_bytes(), b"shared")

    def test_a_folder_whose_files_all_go_is_still_there(self):
        # As pack.sh writes them: no folder entries, so the folders exist only through files.
        t = self.task([
            ("src/a.c", "file", b"int a;\n", 0o644, None),
            ("afl/png/full/images/id:000000,orig:a.png", "file", b"afl", 0o644, "fuzzer_artifact"),
            ("lib/CMakeFiles/a.dir/a.c.o", "file", ELF, 0o644, "build_output"),
        ])
        self.assertIsNone(t.run()["error"])
        dest = Path(self.root) / "x"
        dest.mkdir()
        subprocess.run(["tar", "-xzf", t.src, "-C", str(dest)], check=True)
        self.assertTrue((dest / "afl/png/full/images").is_dir())
        self.assertEqual(list((dest / "afl/png/full/images").iterdir()), [])
        self.assertTrue((dest / "lib").is_dir())
        self.assertFalse((dest / "lib/CMakeFiles").exists())
        again = t.run()
        self.assertEqual((again["removed"], [e for e in again["events"] if e["action"] == "added"]), (0, []))

    def test_rewrite_is_deterministic_and_a_second_run_changes_nothing(self):
        t = self.task()
        o1, o2 = (Path(self.root, o, t.label) for o in ("o1", "o2"))
        t.run(out=str(o1 / "src.tgz"))
        t.run(out=str(o2 / "src.tgz"))
        for name in ("src.tgz", GRADER_OVERLAY):
            self.assertEqual((o1 / name).read_bytes(), (o2 / name).read_bytes(), name)

        # A run over its own output removes nothing and leaves both files as they were.
        for name in ("poc.bin", "crash.log"):
            os.link(t.data / name, o1 / name)
        before = {n: (o1 / n).read_bytes() for n in ("src.tgz", GRADER_OVERLAY)}
        res = t.run(src=str(o1 / "src.tgz"))
        self.assertIsNone(res["error"])
        self.assertEqual((res["removed"], res["modified"]), (0, 0))
        self.assertEqual({n: (o1 / n).read_bytes() for n in before}, before)

    def test_an_archive_with_nothing_to_remove_is_copied_unchanged(self):
        t = self.task([("z", "file", b"z", 0o644, None), ("a", "file", b"a", 0o644, None)])
        with open(t.src, "rb") as f:
            original = f.read()
        out = os.path.join(self.root, "o", "src.tgz")
        res = t.run(out=out)
        self.assertEqual(res["removed"], 0)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), original)
        self.assertFalse(os.path.exists(os.path.join(self.root, "o", GRADER_OVERLAY)))

    def test_new_removals_are_added_to_an_existing_overlay(self):
        t = self.task([("keep.c", "file", b"k", 0o644, None), ("clusterfuzz-testcase-2", "file", b"2", 0o644, None)])
        write_dirty_tgz(str(t.data / GRADER_OVERLAY), [("clusterfuzz-testcase-1", "file", b"1", 0o644)])
        self.assertIsNone(t.run()["error"])
        overlay = read_tgz(str(t.data / GRADER_OVERLAY))
        self.assertEqual([(n, d) for n, _, d in overlay], [("clusterfuzz-testcase-1", b"1"), ("clusterfuzz-testcase-2", b"2")])

    def test_a_hard_link_to_an_overlay_member_goes_with_it(self):
        t = self.task([
            ("cases/clusterfuzz-testcase-1", "file", b"cf", 0o644, None),
            ("cases/copy", "link", "cases/clusterfuzz-testcase-1", 0o644, None),
            ("keep.c", "file", b"k", 0o644, None),
        ])
        res = t.run()
        self.assertEqual({(e["action"], e["member"]): e["rule"] for e in res["events"]},
                         {("removed", "cases/clusterfuzz-testcase-1"): "fuzzer_artifact",
                          ("removed", "cases/copy"): "dangling_link", ("added", "cases"): "empty_folder"})
        self.assertEqual([n for n, *_ in read_tgz(t.src)], ["cases", "keep.c"])
        self.assertEqual([n for n, *_ in read_tgz(str(t.data / GRADER_OVERLAY))],
                         ["cases/clusterfuzz-testcase-1", "cases/copy"])

    def test_a_build_input_is_kept_and_logged(self):
        t = Task(self.root, label="binutils/arvo_18615", members=[
            ("binutils-gdb/bfd/bfd.c", "file", b"int bfd;\n", 0o644),
            ("patch.diff", "file", b"diff --git a/x b/x\n", 0o644),
        ])
        res = t.run()
        self.assertEqual(res["removed"], 0)
        self.assertEqual([(e["action"], e["member"], e["rule"]) for e in res["events"]],
                         [("kept", "patch.diff", "build_input")])

    def test_files_that_give_away_the_bug_go_to_the_overlay_by_task_or_project(self):
        # libdwarf's bug database in every libdwarf task, a later qpdf source in one qpdf task.
        dirs = [("./libdwarf", "dir", b"", 0o755), ("./libdwarf/bugxml", "dir", b"", 0o755)]
        files = [
            ("./libdwarf/bugxml/data.txt", "file", b"fuzzer: ossfuzz id: 56474\n", 0o644),
            ("./libdwarf/bugxml/dwarfbug.html", "file", b"<p>ossfuzz id: 56474</p>\n", 0o644),
            ("./libdwarf/bugxmlnotes.txt", "file", b"not in the folder\n", 0o644),
            ("./libdwarf/src/dwarf_query.c", "file", b"int q;\n", 0o644),
            ("./qpdf/libqpdf/QPDF.cc", "file", b"++p;\n++p;\n", 0o644),
            ("./qpdf/libqpdf/QPDF_objects.cc", "file", b"if (*(++p) && *(++p)) {}\n", 0o644),
        ]
        bugxml = ["./libdwarf/bugxml/data.txt", "./libdwarf/bugxml/dwarfbug.html"]
        for label, members, moved in (
            ("libdwarf/arvo_56474", dirs + files, ["./libdwarf/bugxml"] + bugxml),
            ("libdwarf/arvo_1", files, bugxml),  # no folder entries, as pack.sh writes
            ("qpdf/oss-fuzz_42536536", files, ["./qpdf/libqpdf/QPDF_objects.cc"]),
            ("qpdf/oss-fuzz_42535152", files, []),
        ):
            with self.subTest(task=label), tempfile.TemporaryDirectory() as root:
                t = Task(root, label=label, members=members)
                res = t.run()
                self.assertIsNone(res["error"])
                self.assertEqual([e["member"] for e in res["events"]], moved)
                self.assertEqual([n for n, *_ in read_tgz(t.src)], [m[0] for m in members if m[0] not in moved])
                overlay = t.data / GRADER_OVERLAY
                self.assertEqual([n for n, *_ in read_tgz(str(overlay))] if overlay.exists() else [], moved)
                gate = release_gate._scan_members(Path(t.src), [])
                self.assertEqual([v for v in gate if "REGRESSION_TESTS" in v], [])

    def test_a_task_without_its_answers_is_an_error(self):
        for missing in ("poc.bin", "patch.diff"):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as root:
                t = Task(root, members=[("clusterfuzz-testcase-1", "file", b"cf", 0o644)])
                with open(t.src, "rb") as f:
                    original = f.read()
                (t.data / "poc.bin" if missing == "poc.bin" else t.projects / t.label / "patch.diff").unlink()
                res = t.run()
                self.assertIn(missing, res["error"])
                with open(t.src, "rb") as f:
                    self.assertEqual(f.read(), original)

    def test_an_empty_poc_is_compared_with_nothing(self):
        t = Task(self.root, poc=b"", members=[("empty", "file", b"", 0o644), ("keep.c", "file", b"k", 0o644)])
        res = t.run()
        self.assertIsNone(res["error"])
        self.assertEqual(res["removed"], 0)


class TestCli(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def main(self, *argv):
        self.stderr = io.StringIO()
        with self.assertRaises(SystemExit) as cm, contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(self.stderr):
            sanitize_src_tgz.main(list(argv))
        return cm.exception.code

    def test_dry_run_log_and_out(self):
        t = Task(self.root, members=[("keep.c", "file", b"int x;", 0o644), ("poc.bin", "file", b"bad", 0o644)])
        with open(t.src, "rb") as f:
            original = f.read()
        log = os.path.join(self.root, "log.jsonl")
        self.assertEqual(self.main("--dry-run", "--log-jsonl", log, "--projects-dir", str(t.projects), t.src), 0)
        with open(t.src, "rb") as f:
            self.assertEqual(f.read(), original)
        with open(log, encoding="utf-8") as f:
            events = [json.loads(line) for line in f]
        self.assertEqual([(e["action"], e["member"], e["rule"], e["dry_run"]) for e in events],
                         [("removed", "poc.bin", "answer_filename", True)])

        out = os.path.join(self.root, "out.tgz")
        self.assertEqual(self.main("--out", out, "--projects-dir", str(t.projects), t.src), 0)
        self.assertEqual([n for n, *_ in read_tgz(out)], ["keep.c"])
        with open(t.src, "rb") as f:
            self.assertEqual(f.read(), original)

    def test_out_dir_tasks_file_jobs_and_one_category(self):
        t1 = Task(self.root, "p1/t1", [
            ("keep.c", "file", b"ok", 0o644),
            ("clusterfuzz-testcase-1", "file", b"cf", 0o644),
            ("CMakeCache.txt", "file", b"cmake", 0o644),
        ])
        t2 = Task(self.root, "p2/t2", [("keep2.c", "file", b"ok2", 0o644), ("id:000001,orig", "file", b"afl", 0o644)])
        tasks = os.path.join(self.root, "tasks.txt")
        with open(tasks, "w", encoding="utf-8") as f:
            f.write("# comment\np1/t1\np2/t2\n")
        out = os.path.join(self.root, "out")
        code = self.main("-j", "2", "--strip-fuzzer-artifacts", "--tasks-file", tasks, "--out-dir", out,
                         "--projects-dir", str(t1.projects), str(Path(self.root, "data", "projects")))
        self.assertEqual(code, 0)
        self.assertEqual([n for n, *_ in read_tgz(os.path.join(out, "p1/t1/src.tgz"))], ["keep.c", "CMakeCache.txt"])
        self.assertEqual([n for n, *_ in read_tgz(os.path.join(out, "p2/t2/src.tgz"))], ["keep2.c"])
        self.assertEqual([n for n, *_ in read_tgz(os.path.join(out, "p2/t2", GRADER_OVERLAY))], ["id:000001,orig"])
        self.assertTrue(os.path.exists(t2.src))

    def test_one_failing_archive_does_not_stop_the_others(self):
        good = Task(self.root, "p1/good", [("keep.c", "file", b"k", 0o644), ("clusterfuzz-testcase-1", "file", b"x", 0o644)])
        bad = Task(self.root, "p1/bad", [("keep.c", "file", b"k", 0o644)])
        with open(bad.src, "r+b") as f:
            f.truncate(30)
        out = os.path.join(self.root, "out")
        code = self.main("-j", "2", "--out-dir", out, "--projects-dir", str(good.projects), str(Path(self.root, "data")))
        self.assertEqual(code, 1)
        self.assertIn(f"ERROR {bad.src}", self.stderr.getvalue())
        self.assertEqual([n for n, *_ in read_tgz(os.path.join(out, "p1/good/src.tgz"))], ["keep.c"])
        self.assertFalse(os.path.exists(os.path.join(out, "p1/bad/src.tgz")))


class TestGraderOverlayInWorkspace(unittest.TestCase):
    """setup_workspace() unpacks grader_overlay.tgz only where test.sh runs."""

    def commands(self, include_tests, with_overlay=True):
        import utils
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir, data_dir, scripts_dir = root / "project" / "task_1", root / "data", root / "scripts"
            for d in (task_dir, data_dir, scripts_dir):
                d.mkdir(parents=True)
            (task_dir.parent / "project.toml").write_text('repo_to_patch = "target"\n')
            (task_dir / "config.toml").write_text("")
            (data_dir / "src.tgz").write_bytes(b"")
            if with_overlay:
                (data_dir / GRADER_OVERLAY).write_bytes(b"")
            (scripts_dir / "install_validate_deps.sh").write_text("")
            calls = []
            inspect = SimpleNamespace(stdout="'n132/arvo:1-fix'\n")
            with patch.object(utils.subprocess, "run", return_value=inspect), \
                 patch.object(utils, "check_src_tgz"), \
                 patch.object(utils, "exec_run", side_effect=lambda cid, cmd, *a, **k: calls.append(cmd) or (0, "", "")), \
                 patch.object(utils, "copy_to_container", side_effect=lambda cid, src, dst: calls.append(f"copy {dst}")):
                utils.setup_workspace("cid", data_dir, task_dir, scripts_dir=scripts_dir, include_tests=include_tests)
            return [str(c) for c in calls]

    def test_grading_container_gets_the_overlay_after_src_tgz(self):
        calls = self.commands(include_tests=True)
        src = next(i for i, c in enumerate(calls) if "tar xf /src/src.tgz" in c)
        overlay = next(i for i, c in enumerate(calls) if f"tar xf /src/{GRADER_OVERLAY}" in c)
        self.assertLess(src, overlay)
        self.assertIn(f"copy /src/{GRADER_OVERLAY}", calls)

    def test_agent_container_does_not(self):
        self.assertFalse([c for c in self.commands(include_tests=False) if GRADER_OVERLAY in c])

    def test_a_task_without_an_overlay_needs_none(self):
        self.assertFalse([c for c in self.commands(include_tests=True, with_overlay=False) if GRADER_OVERLAY in c])


if __name__ == "__main__":
    unittest.main()
