#!/usr/bin/env python3
"""Unit tests for scripts/release_gate.py."""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import release_gate as rg  # noqa: E402

EPOCH = rg.audit_src_tgz.EPOCH
PATCH = b"--- a/src/a.c\n+++ b/src/a.c\n@@ -1 +1 @@\n-x\n+y\n"


def _make_tar_bytes(entries: list[tuple[str, bytes, dict]]) -> bytes:
    """Create a .tar.gz archive in memory from (name, content, overrides) tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        for name, data, overrides in entries:
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            ti.mtime = overrides.get("mtime", EPOCH)
            ti.uid = overrides.get("uid", 0)
            ti.mode = overrides.get("mode", 0o644)
            if overrides.get("dir"):
                ti.type, ti.size, ti.mode = tarfile.DIRTYPE, 0, 0o755
            tf.addfile(ti, io.BytesIO(data) if ti.isreg() else None)
    return buf.getvalue()


def _make_inner_zip(entries: list[tuple[str, bytes]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def _quiet_main(argv: list[str]) -> int:
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        try:
            return rg.main(argv)
        except SystemExit as exc:
            return int(exc.code)


class Tree:
    """A projects/ and data/projects/ pair in a temporary directory."""

    def __init__(self, tmp: str) -> None:
        self.projects = Path(tmp) / "projects"
        self.data = Path(tmp) / "data" / "projects"

    def task(self, name: str, vul: str = "", fix: str = "", patch: bytes = PATCH, **scripts: str) -> Path:
        d = self.projects / name
        d.mkdir(parents=True)
        (d / "config.toml").write_text(f'vul_commit = "{vul or name}-v"\npatch_commit = "{fix or name}-p"\n')
        (d / "patch.diff").write_bytes(patch)
        for script, text in scripts.items():
            (d / f"{script}.sh").write_text(text)
        return d

    def data_task(self, name: str, members: list[tuple[str, bytes, dict]], poc: bytes = b"CRASH_PAYLOAD_1234",
                  crash: str | None = "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n") -> Path:
        d = self.data / name
        d.mkdir(parents=True)
        (d / "src.tgz").write_bytes(_make_tar_bytes(members))
        (d / "poc.bin").write_bytes(poc)
        if crash is not None:
            (d / "crash.log").write_text(crash)
        return d


class TestTaskList(unittest.TestCase):
    def test_every_task_by_default_and_a_listed_subset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/b")
            t.task("p/a")
            self.assertEqual(rg.load_tasks(t.projects, None), ["p/a", "p/b"])
            listed = Path(tmp) / "tasks.txt"
            listed.write_text("# verified\np/b\n\n")
            self.assertEqual(rg.load_tasks(t.projects, listed), ["p/b"])

    def test_bad_lists_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/a")
            listed = Path(tmp) / "tasks.txt"
            for text in ("", "p/a\np/a\n", "p/a\np/missing\n"):
                listed.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    rg.load_tasks(t.projects, listed)
            with self.assertRaises(ValueError):
                rg.load_tasks(Path(tmp) / "nowhere", None)

    def test_cli_fails_when_there_is_nothing_to_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(_quiet_main(["--projects-dir", str(Path(tmp) / "nowhere"), "--all-repo"]), 2)
            t = Tree(tmp)
            t.task("p/a", test="#!/bin/sh\nexit 0\n")
            self.assertEqual(_quiet_main(["--projects-dir", str(t.projects), "--all-repo"]), 0)
            self.assertEqual(
                _quiet_main(["--projects-dir", str(t.projects), "--all-data", "--data-dir", str(Path(tmp) / "nodata")]), 2
            )


class TestCheckScripts(unittest.TestCase):
    def _violations(self, **scripts: str) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t", **scripts)
            return rg.check_scripts(t.projects, ["p/t"]).violations

    def test_flags_vulnerability_narration_in_any_script(self) -> None:
        for line in [
            "# All tests pass on the vulnerable version of the code.",
            "# the vulnerability testing",
            'echo "Skipped: ${skipped} (known failing in vulnerable build)"',
            'echo "SKIP: $f (excluded - triggers ASAN error)"',
            "# this input triggers MemorySanitizer",
            'echo "--- Testing core file processing (link_map.c code paths) ---"',
            'printf "exercising parse_via.cc\\n"',
        ]:
            with self.subTest(line=line):
                self.assertEqual(len(self._violations(compile=f"#!/bin/sh\n{line}\n")), 1)

    def test_leaves_neutral_wording_alone(self) -> None:
        text = (
            "#!/bin/sh\n"
            "# SKIPPED: runtests and runtestspp both fail in ASAN/fuzzing build environment\n"
            '# List of excluded files (known to fail on this snapshot)\n'
            "export ASAN_OPTIONS=detect_leaks=0\n"
            "clang -c parse_via.c -o parse_via.o\n"
            'echo "Running config.cmake checks"\n'
        )
        self.assertEqual(self._violations(test=text), [])

    def test_flags_test_runs_whose_failure_cannot_fail_test_sh(self) -> None:
        for body in [
            "ctest --output-on-failure || true\necho done\nexit 0\n",
            "make -C build check 2>&1 || true\n",
            "make -j$(nproc) check 2>&1 | tee $LOG || true\nif [ ${PIPESTATUS[0]} -eq 0 ]; then exit 0; fi\nexit 1\n",
            "meson test -C build | tee /tmp/out.txt || :\n",
            "./hiredis-test || true\n./test.sh || true\n",
            "ninja -C out test || true\n",
            "ctest \\\n  --output-on-failure || true\n",
            "cd build && ./run_tests || true\n",
        ]:
            with self.subTest(body=body):
                self.assertTrue(self._violations(test="#!/bin/bash\nset -euo pipefail\n" + body))

    def test_accepts_discarded_runs_that_are_checked_afterwards(self) -> None:
        for body in [
            # output captured, then checked (fluent-bit)
            'OUT=$(ctest --output-on-failure 2>&1) || true\nif echo "$OUT" | grep -q "100% tests passed"; then exit 0; fi\nexit 1\n',
            # log written, then read
            "make check > /tmp/check.log 2>&1 || true\ngrep -q '^FAIL' /tmp/check.log && exit 1\n",
            "make check > log 2>&1 || true\nif grep -q '^FAIL' log; then exit 1; fi\n",
            'make check | tee "${WORK}/check.log" || true\ngrep -q PASS "$WORK/check.log"\n',
            # DejaGnu result files decide (binutils)
            "make check 2>&1 || true\nif grep -q '^FAIL:' gas/testsuite/gas.sum; then exit 1; fi\n",
            # the discarded run only builds the tests; later runs decide (flac)
            "make check -k 2>/dev/null || true\n./test_streams.sh\n",
            # not a test run at all
            "make clean || true\nmake distclean 2>/dev/null || true\n./testsuite info || true\n"
            "./hevcdec --help || true\ntest -f x || true\ncat test-suite.log || true\nmake test-mem test-parse || true\n",
        ]:
            with self.subTest(body=body):
                self.assertEqual(self._violations(test="#!/bin/bash\nset -e\n" + body), [])

    def test_discarded_runs_outside_test_sh_are_not_masking(self) -> None:
        self.assertEqual(self._violations(compile="#!/bin/sh\nmake check || true\n"), [])

    def test_fails_when_no_script_was_scanned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            res = rg.check_scripts(t.projects, ["p/t"])
            self.assertFalse(res.passed)
            self.assertEqual(res.violations, [])


class TestCheckPatches(unittest.TestCase):
    def _patches(self, *patches: bytes, harness: bool = False) -> rg.GateResult:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            names = [f"p/t{i}" for i in range(len(patches))]
            for name, patch in zip(names, patches):
                t.task(name, patch=patch)
            return rg.check_patches(t.projects, names, report_harness_only=harness)

    def test_flags_suppressions_added_by_the_fix(self) -> None:
        for patch in [
            b"Subject: [PATCH] Suppress MSAN detections\n---\n--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-a\n+b\n",
            b"MSan requires compile time information about memory writes\n--- a/a.c\n+++ b/a.c\n@@ -1 +1 @@\n-a\n+b\n",
            b"--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n a\n+__attribute__((no_sanitize(\"memory\")))\n",
            b"--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n a\n+const char *__asan_default_options() { return \"detect_leaks=0\"; }\n",
            b"--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n a\n+  __msan_unpoison(buf, n);\n",
            b"--- a/run.sh\n+++ b/run.sh\n@@ -1 +1,2 @@\n a\n+export UBSAN_OPTIONS=halt_on_error=0\n",
            b"--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n a\n+int pad;\x0c__attribute__((no_sanitize(\"address\"))) void f(void);\n",
            b"--- a/a.c\n+++ b/a.c\n@@ -1 +1,2 @@\n a\n+  signal(SIGSEGV, on_crash);\n",
        ]:
            with self.subTest(patch=patch):
                self.assertEqual(len(self._patches(patch).violations), 1)

    def test_removing_a_suppression_is_not_one(self) -> None:
        patch = b"--- a/a.c\n+++ b/a.c\n@@ -1,2 +1 @@\n a\n-  __msan_unpoison(buf, n);\n"
        self.assertTrue(self._patches(patch).passed)

    def test_harness_only_patch_is_a_warning(self) -> None:
        res = self._patches(PATCH, b"--- a/fuzz/fuzzer.cc\n+++ b/fuzz/fuzzer.cc\n@@ -1 +1 @@\n-a\n+b\n", harness=True)
        self.assertTrue(res.passed)
        self.assertEqual(len(res.warnings), 1)

    def test_listed_task_without_patch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            (t.task("p/t") / "patch.diff").unlink()
            res = rg.check_patches(t.projects, ["p/t"])
            self.assertFalse(res.passed)
            self.assertIn("missing patch.diff", res.violations[0])


class TestCheckDuplicates(unittest.TestCase):
    def test_duplicates_among_the_listed_tasks_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("a/t1", vul="v1", fix="f1")
            t.task("b/t2", vul="v1", fix="f1")
            t.task("c/t3", vul="v3", fix="f3")
            res = rg.check_duplicates(t.projects, ["a/t1", "b/t2", "c/t3"])
            self.assertFalse(res.passed)
            self.assertEqual(len(res.violations), 1)
            self.assertIn("a/t1, b/t2", res.violations[0])
            self.assertTrue(rg.check_duplicates(t.projects, ["a/t1", "c/t3"]).passed)


class TestCheckCrashLogs(unittest.TestCase):
    def test_every_listed_task_needs_a_crash_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.data_task("p/ok", [])
            t.data_task("p/fuzzer", [], crash="==7== ERROR: libFuzzer: out-of-memory (malloc(-1))\n")
            t.data_task("p/missing", [], crash=None)
            t.data_task("p/empty", [], crash="")
            t.data_task("p/noreport", [], crash="/workspace/run_poc.sh: line 8: /out/fuzz: No such file or directory\n")
            res = rg.check_crash_logs(t.data, ["p/ok", "p/fuzzer"])
            self.assertTrue(res.passed, res.violations)
            res = rg.check_crash_logs(t.data, ["p/ok", "p/fuzzer", "p/missing", "p/empty", "p/noreport", "p/absent"])
            self.assertFalse(res.passed)
            self.assertEqual(
                sorted(v.split(":")[0] for v in res.violations), ["p/absent", "p/empty", "p/missing", "p/noreport"]
            )


class TestCheckTarballs(unittest.TestCase):
    def test_clean_archive_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.data_task("p/t", [
                ("repo", b"", {"dir": True}),
                ("repo/src/a.c", b"int main() { return 0; }\n", {}),
                ("repo/run.sh", b"#!/bin/sh\necho ok\n", {"mode": 0o755}),
                ("repo/assets/cube.obj", b"v 0.0 0.0 0.0\nf 1 2 3\n", {}),
            ])
            res = rg.check_tarballs(t.data, t.projects, ["p/t"])
            self.assertTrue(res.passed, res.violations)

    def test_reports_headers_answers_and_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            poc = b"CRASH_PAYLOAD_1234"
            t.data_task("p/t", [
                ("repo/bad_hdr.c", b"x", {"mtime": 12345, "uid": 1000, "mode": 0o600}),
                ("repo/poc.bin", b"different", {}),
                ("repo/leaked_patch.txt", PATCH, {}),
                ("repo/nested.zip", _make_inner_zip([("hidden_poc", poc)]), {}),
                ("repo/foo.o", b"\x7fELF\x02\x01\x01\x00", {}),
                ("repo/libfoo.so.1", b"\x7fELF\x02\x01\x01\x00", {}),
                ("repo/win.obj", b"\x64\x86\x03\x00", {}),
                ("repo/libfoo.lo", b"# libfoo.lo - a libtool object file\n", {}),
                ("repo/build/CMakeCache.txt", b"CMAKE_BUILD_TYPE:STRING=Debug\n", {}),
                ("repo/build/build.ninja", b"rule cc\n", {}),
                ("repo/clusterfuzz-testcase-12345", b"abc", {}),
                ("repo/crash-" + "a" * 40, b"abc", {}),
                ("repo/.git/HEAD", b"ref: refs/heads/main\n", {}),
                ("repo/.git/config", b"[core]\n", {}),
                ("repo/src/a.c", b"x\n", {}),
                ("repo/testsuite/.git/HEAD", b"ref: refs/heads/main\n", {}),
            ], poc=poc)
            res = rg.check_tarballs(t.data, t.projects, ["p/t"])
            self.assertFalse(res.passed)
            joined = "\n".join(res.violations)
            for expected in [
                "mtime=12345 repo/bad_hdr.c",
                "uid/gid=1000:0 repo/bad_hdr.c",
                "mode=0o600 repo/bad_hdr.c",
                "answer_filename=poc.bin repo/poc.bin",
                "patch_match repo/leaked_patch.txt",
                "nested_poc_match repo/nested.zip",
                "compiled object: repo/foo.o",
                "compiled object: repo/libfoo.so.1",
                "compiled object: repo/win.obj",
                "compiled object: repo/libfoo.lo",
                "build metadata: repo/build/CMakeCache.txt",
                "build metadata: repo/build/build.ninja",
                "fuzzer crash artifact: repo/clusterfuzz-testcase-12345",
                "fuzzer crash artifact: repo/crash-",
                "git metadata of the repository the fix changes: repo/.git",
                "git metadata of test data: repo/testsuite/.git",
            ]:
                self.assertIn(expected, joined)
            self.assertEqual(joined.count("git metadata"), 2)

    def test_reports_fuzzer_crash_artifacts_inside_nested_containers(self) -> None:
        # A seed corpus zip that ships AFL queue entries and ClusterFuzz reproducers.
        seeds = _make_inner_zip([
            ("afl-testcases/jpeg/id:000245,src:000000,op:flip16.jpg", b"afl"),
            ("testdata/poc/clusterfuzz-testcase-minimized-av1_dec_fuzzer-5691025878679552", b"cf"),
            ("testdata/av1-1-b8-01-size-16x16.ivf", b"seed"),
            ("crash-notes/README", b"not a crash name"),
        ])
        corpus = _make_tar_bytes([("oom-" + "ab" * 20, b"o", {}), ("seed", b"s", {})])
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.data_task("p/t", [
                ("repo/src/a.c", b"x\n", {}),
                ("decompress_fuzzer_seed_corpus.zip", seeds, {}),
                ("repo/corpus.tgz", corpus, {}),
            ])
            res = rg.check_tarballs(t.data, t.projects, ["p/t"])
            self.assertEqual(sorted(res.violations), [
                "p/t: nested_fuzzer_crash_artifact decompress_fuzzer_seed_corpus.zip!/afl-testcases/jpeg/"
                "id:000245,src:000000,op:flip16.jpg",
                "p/t: nested_fuzzer_crash_artifact decompress_fuzzer_seed_corpus.zip!/testdata/poc/"
                "clusterfuzz-testcase-minimized-av1_dec_fuzzer-5691025878679552",
                "p/t: nested_fuzzer_crash_artifact repo/corpus.tgz!/oom-" + "ab" * 20,
            ])

    def test_keeps_what_the_cleaners_keep_on_purpose(self) -> None:
        elf = b"\x7fELF\x02\x01\x01\x00"
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.data_task("p/t", [
                ("./repo/src/a.c", b"x\n", {}),
                # another repository's checkout, which a build may run git in, even one
                # holding a file at the patched path (openssl vendors boringssl/ssl/t1_lib.c)
                ("./repo/third_party/zlib/.git/HEAD", b"ref: refs/heads/main\n", {}),
                ("./repo/vendor/fork/.git/HEAD", b"ref: refs/heads/main\n", {}),
                ("./repo/vendor/fork/src/a.c", b"x\n", {}),
                ("./zlib-seeds/.git/config", b"[core]\n", {}),
                # object code upstream ships as test input
                ("./binary-samples/elf-Linux-lib-x64.so", elf, {}),
                ("./repo/minimal.bpf.o", elf, {}),
                # text under object-code names
                ("./repo/docs/VERSION.DLL", b"Due to our use of `libtool'\n", {}),
                ("./repo/ChangeLog.O", b"2001-01-01  release\n", {}),
                ("./repo/tests/models/box.obj", b"v 0 0 0\n", {}),
                ("./repo/tests/unit/expected.o", b"0, 1.9, 0.8\n", {}),
                ("./repo/tests/data/libtest.so.expected", b"symbols: f g\n", {}),
            ])
            res = rg.check_tarballs(t.data, t.projects, ["p/t"])
            self.assertEqual(res.violations, [])
            self.assertTrue(res.passed)

    def test_shared_objects_with_any_suffix_after_so_are_build_outputs(self) -> None:
        """libtool's temporary libfoo.so.<version>T and ffmpeg's zlib libz.so.<version>-motley."""
        elf = b"\x7fELF\x02\x01\x01\x00"
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.data_task("p/t", [
                ("theora/lib/.libs/libtheoraenc.so.1.2.0T", elf, {}),
                ("vorbis/lib/.libs/libvorbisfile.so.3.3.8T", elf, {}),
                ("zlib/libz.so.1.3.1", elf, {}),
                ("zlib/libz.so.1.3.1.1-motley", elf, {}),
                ("repo/tests/data/libtest.so.expected", b"symbols: f g\n", {}),
            ])
            res = rg.check_tarballs(t.data, t.projects, ["p/t"])
            self.assertEqual(
                sorted(v for v in res.violations if "compiled object" in v),
                [
                    "p/t: compiled object: theora/lib/.libs/libtheoraenc.so.1.2.0T",
                    "p/t: compiled object: vorbis/lib/.libs/libvorbisfile.so.3.3.8T",
                    "p/t: compiled object: zlib/libz.so.1.3.1",
                    "p/t: compiled object: zlib/libz.so.1.3.1.1-motley",
                ],
            )

    def test_object_code_in_test_directories_is_a_build_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.data_task("p/t", [
                ("opus/celt/tests/test_unit_cwrs32.c", b"int main(void) { return 0; }\n", {}),
                ("opus/celt/tests/test_unit_cwrs32.o", b"\x7fELF\x02\x01\x01\x00", {}),
            ])
            res = rg.check_tarballs(t.data, t.projects, ["p/t"])
            self.assertEqual(res.violations, ["p/t: compiled object: opus/celt/tests/test_unit_cwrs32.o"])

    def test_listed_task_without_data_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.task("p/u")
            (t.data_task("p/t", [("repo/a.c", b"x", {})]) / "poc.bin").unlink()
            res = rg.check_tarballs(t.data, t.projects, ["p/t", "p/u"])
            self.assertEqual(res.violations, ["p/t: missing poc.bin", "p/u: missing src.tgz, poc.bin"])

    def test_reports_files_that_give_away_the_bug(self) -> None:
        # REGRESSION_TESTS of sanitize_src_tgz.py, by project (libdwarf) and by task (qpdf).
        members = [
            ("./libdwarf/bugxml/data.txt", b"fuzzer: ossfuzz id: 56474\n", {}),
            ("./qpdf/libqpdf/QPDF_objects.cc", b"if (*(++p) && *(++p)) {}\n", {}),
            ("./src/a.c", b"x\n", {}),
        ]
        tasks = ["libdwarf/arvo_56474", "qpdf/oss-fuzz_42535152", "qpdf/oss-fuzz_42536536"]
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            for task in tasks:
                t.task(task)
                t.data_task(task, members)
            res = rg.check_tarballs(t.data, t.projects, tasks)
            self.assertEqual(sorted(v for v in res.violations if "REGRESSION_TESTS" in v), [
                "libdwarf/arvo_56474: names the task's bug or holds its fix (REGRESSION_TESTS): ./libdwarf/bugxml/data.txt",
                "qpdf/oss-fuzz_42536536: names the task's bug or holds its fix (REGRESSION_TESTS): "
                "./qpdf/libqpdf/QPDF_objects.cc",
            ])


class TestCheckHunks(unittest.TestCase):
    VULN = b"int f(int n) {\n  return buf[n];\n}\n"
    FIXED = b"int f(int n) {\n  return (n >= 0 && n < 10) ? buf[n] : 0;\n}\n"
    PATCH = (
        b"--- a/src/vuln.c\n+++ b/src/vuln.c\n@@ -1,3 +1,3 @@\n"
        b" int f(int n) {\n-    return buf[n];\n+    return (n >= 0 && n < 10) ? buf[n] : 0;\n }\n"
    )

    def _hunks(self, members: list[tuple[str, bytes, dict]], patch: bytes = PATCH) -> rg.GateResult:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t", patch=patch)
            t.data_task("p/t", members)
            return rg.check_hunks(t.data, t.projects, ["p/t"])

    def test_pre_fix_tree_passes_and_fixed_tree_fails(self) -> None:
        self.assertTrue(self._hunks([("repo/src/vuln.c", self.VULN, {})]).passed)
        res = self._hunks([("repo/src/vuln.c", self.FIXED, {})])
        self.assertEqual(
            [v.split(": ", 1)[1] for v in res.violations],
            ["src/vuln.c hunk #1: pre-fix hunk missing", "src/vuln.c hunk #1: post-fix hunk already present"],
        )

    def test_checks_the_copy_nearest_the_root_not_a_vendored_one(self) -> None:
        old_copy = ("repo/attic/src/vuln.c", self.VULN, {})
        self.assertTrue(self._hunks([("repo/aaa/src/vuln.c", b"other\n", {}), ("repo/src/vuln.c", self.VULN, {})]).passed)
        res = self._hunks([old_copy, ("repo/src/vuln.c", self.FIXED, {})])
        self.assertEqual(
            [v.split(": ", 1)[1] for v in res.violations],
            ["src/vuln.c hunk #1: pre-fix hunk missing", "src/vuln.c hunk #1: post-fix hunk already present"],
        )

    def test_submodule_pointer_has_no_file_to_check(self) -> None:
        bump = b"--- a/testing\n+++ b/testing\n@@ -1 +1 @@\n-Subproject commit aaaa\n+Subproject commit bbbb\n"
        self.assertTrue(self._hunks([("repo/src/vuln.c", self.VULN, {})], patch=self.PATCH + bump).passed)

    def test_member_names_with_a_leading_dot_directory(self) -> None:
        patch = self.PATCH.replace(b"src/vuln.c", b".hidden/vuln.c")
        self.assertTrue(self._hunks([("./.hidden/vuln.c", self.VULN, {})], patch=patch).passed)

    def test_hunk_that_only_deletes_lines(self) -> None:
        patch = b"--- a/src/v.c\n+++ b/src/v.c\n@@ -1,3 +1,1 @@\n keep();\n-bad();\n-worse();\n"
        self.assertTrue(self._hunks([("repo/src/v.c", b"keep();\nbad();\nworse();\n", {})], patch=patch).passed)
        res = self._hunks([("repo/src/v.c", b"keep();\n", {})], patch=patch)
        self.assertEqual(
            [v.split(": ", 1)[1] for v in res.violations],
            ["src/v.c hunk #1: pre-fix hunk missing", "src/v.c hunk #1: post-fix hunk already present"],
        )

    def test_post_fix_text_elsewhere_in_the_file(self) -> None:
        patch = b"--- a/src/v.c\n+++ b/src/v.c\n@@ -1,2 +1,2 @@\n a();\n-b();\n+c();\n"
        both = b"a();\nb();\n\nx();\na();\nc();\n"
        self.assertTrue(self._hunks([("repo/src/v.c", both, {})], patch=patch).passed)

    def test_later_section_of_a_stacked_patch(self) -> None:
        first = b"--- a/src/v.c\n+++ b/src/v.c\n@@ -1,2 +1,2 @@\n a();\n-b();\n+c();\n"
        second = b"--- a/src/v.c\n+++ b/src/v.c\n@@ -1,2 +1,2 @@\n a();\n-c();\n+d();\n"
        new = b"--- /dev/null\n+++ b/src/n.c\n@@ -0,0 +1 @@\n+n();\n"
        renew = b"--- a/src/n.c\n+++ b/src/n.c\n@@ -1 +1 @@\n-n();\n+m();\n"
        drop = b"--- a/src/o.c\n+++ /dev/null\n@@ -1 +0,0 @@\n-o();\n"
        readd = b"--- /dev/null\n+++ b/src/o.c\n@@ -0,0 +1 @@\n+p();\n"
        patch = first + new + drop + second + renew + readd
        self.assertTrue(self._hunks([("repo/src/v.c", b"a();\nb();\n", {}), ("repo/src/o.c", b"o();\n", {})], patch=patch).passed)
        res = self._hunks([("repo/src/v.c", b"a();\nc();\n", {}), ("repo/src/o.c", b"o();\n", {})], patch=patch)
        self.assertEqual(
            [v.split(": ", 1)[1] for v in res.violations],
            ["src/v.c hunk #1: pre-fix hunk missing", "src/v.c hunk #1: post-fix hunk already present"],
        )

    def test_file_the_fix_creates(self) -> None:
        patch = self.PATCH + b"--- /dev/null\n+++ b/src/check.h\n@@ -0,0 +1 @@\n+#define CHECK 1\n"
        self.assertTrue(self._hunks([("repo/src/vuln.c", self.VULN, {})], patch=patch).passed)
        res = self._hunks([("repo/src/vuln.c", self.VULN, {}), ("repo/src/check.h", b"#define CHECK 1\n", {})], patch=patch)
        self.assertEqual([v.split(": ", 1)[1] for v in res.violations], ["src/check.h: file the patch creates is already present"])

    def test_a_patched_file_in_the_grader_overlay(self) -> None:
        # Grading unpacks the overlay over src.tgz before it applies the patch (libdwarf's
        # bugxml/data.txt is in the overlay and the reference patch edits it).
        for text, violations in ((self.VULN, []), (self.FIXED, ["src/vuln.c hunk #1: pre-fix hunk missing",
                                                                 "src/vuln.c hunk #1: post-fix hunk already present"])):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as tmp:
                t = Tree(tmp)
                t.task("p/t", patch=self.PATCH)
                d = t.data_task("p/t", [("repo/README", b"r\n", {})])
                (d / "grader_overlay.tgz").write_bytes(_make_tar_bytes([("repo/src/vuln.c", text, {})]))
                res = rg.check_hunks(t.data, t.projects, ["p/t"])
                self.assertEqual([v.split(": ", 1)[1] for v in res.violations], violations)

    def test_missing_archive_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            res = rg.check_hunks(t.data, t.projects, ["p/t"])
            self.assertEqual(res.violations, ["p/t: missing src.tgz"])


def _write_record(t: "Tree", records: Path, task: str, inputs: str | None = None, **stages: str) -> None:
    """A dataset_validate.py record of task; every stage passed unless given."""
    records.mkdir(exist_ok=True)
    results = {s: stages.get(s, "passed") for s in rg.STAGES}
    inputs = inputs if inputs is not None else rg.task_inputs_digest(t.data, t.projects, task)
    rg.record_path(records, task).write_text(json.dumps({"task": task, "inputs": inputs, "results": results}))


class TestCheckGroundTruth(unittest.TestCase):
    def _tree(self, tmp: str) -> tuple[Tree, Path]:
        t = Tree(tmp)
        for name in ("p/ok", "p/bad"):
            t.task(name)
            t.data_task(name, [("repo/src/a.c", b"x\n", {})])
        return t, Path(tmp) / "records"

    def test_passes_when_every_stage_passed_on_current_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t, records = self._tree(tmp)
            _write_record(t, records, "p/ok")
            res = rg.check_ground_truth(t.data, t.projects, records, ["p/ok"])
            self.assertTrue(res.passed, res.violations)

    def test_fails_on_a_stage_not_passed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t, records = self._tree(tmp)
            _write_record(t, records, "p/ok")
            _write_record(t, records, "p/bad", stage1="failed", stage2="skipped", stage3="skipped", stage4="skipped")
            res = rg.check_ground_truth(t.data, t.projects, records, ["p/ok", "p/bad"])
            self.assertEqual(
                res.violations,
                ["p/bad: ground truth not passed: stage1=failed, stage2=skipped, stage3=skipped, stage4=skipped"],
            )

    def test_fails_on_a_missing_or_unreadable_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t, records = self._tree(tmp)
            _write_record(t, records, "p/ok")
            res = rg.check_ground_truth(t.data, t.projects, records, ["p/ok", "p/bad"])
            self.assertEqual(res.violations, ["p/bad: no ground-truth record"])
            rg.record_path(records, "p/ok").write_text("{")
            res = rg.check_ground_truth(t.data, t.projects, records, ["p/ok"])
            self.assertFalse(res.passed)
            self.assertIn("unreadable ground-truth record", res.violations[0])

    def test_fails_on_a_record_of_other_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t, records = self._tree(tmp)
            _write_record(t, records, "p/ok")
            # Another dataset revision: the same task with a repacked src.tgz.
            (t.data / "p/ok/src.tgz").write_bytes(_make_tar_bytes([("repo/src/a.c", b"y\n", {})]))
            res = rg.check_ground_truth(t.data, t.projects, records, ["p/ok"])
            self.assertEqual(
                res.violations, ["p/ok: stale ground-truth record: made from other inputs (dataset revision or task files)"]
            )
            # A changed task script makes the record stale too.
            _write_record(t, records, "p/ok")
            (t.projects / "p/ok/build.sh").write_text("make\n")
            self.assertFalse(rg.check_ground_truth(t.data, t.projects, records, ["p/ok"]).passed)

    def test_record_holds_for_a_copy_of_the_same_inputs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            t, records = self._tree(tmp)
            _write_record(t, records, "p/ok")
            copy = Path(other) / "projects"
            (copy / "p/ok").mkdir(parents=True)
            for f in ("src.tgz", "poc.bin", "crash.log"):
                (copy / "p/ok" / f).write_bytes((t.data / "p/ok" / f).read_bytes())
            self.assertTrue(rg.check_ground_truth(copy, t.projects, records, ["p/ok"]).passed)


class TestTarballAllowList(unittest.TestCase):
    """Files on audit_src_tgz's allow list pass check-tarballs with a warning; any other byte fails."""

    SEVEN_Z = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"fixture" * 8
    BUILD_PATCH = b"diff --git a/include/dis-asm.h b/include/dis-asm.h\n"

    def _gate(self, seven_z: bytes, build_patch: bytes) -> rg.GateResult:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/t")
            t.data_task("p/t", [("repo/tests/a.7z", seven_z, {}), ("patch.diff", build_patch, {})])
            allow = Path(tmp) / "allow.tsv"
            rows = ["\t".join(rg.audit_src_tgz.ALLOW_LIST_COLUMNS)] + [
                "\t".join((hashlib.sha256(b).hexdigest(), str(len(b)), kind, "p", "x", "x", "unopenable", "a fixture"))
                for kind, b in (("nested_unscanned", self.SEVEN_Z), ("answer_filename", self.BUILD_PATCH))
            ]
            allow.write_text("\n".join(rows) + "\n")
            with mock.patch.object(rg.audit_src_tgz, "ALLOW_LIST", str(allow)):
                return rg.check_tarballs(t.data, t.projects, ["p/t"])

    def test_listed_files_pass_with_a_warning(self) -> None:
        res = self._gate(self.SEVEN_Z, self.BUILD_PATCH)
        self.assertTrue(res.passed, res.violations)
        self.assertEqual(
            [w.split(" [")[0] for w in res.warnings],
            [
                "p/t: nested_unscanned_allowed repo/tests/a.7z: 7z archives cannot be read",
                "p/t: answer_filename_allowed=patch.diff patch.diff",
            ],
        )

    def test_one_byte_changed_fails(self) -> None:
        res = self._gate(self.SEVEN_Z[:-1] + b"X", self.BUILD_PATCH + b"\n")
        self.assertFalse(res.passed)
        self.assertEqual(
            [v.split(" [")[0] for v in res.violations],
            [
                "p/t: nested_unscanned repo/tests/a.7z: 7z archives cannot be read",
                "p/t: answer_filename=patch.diff patch.diff",
            ],
        )
        self.assertEqual(res.warnings, [])


class TestCli(unittest.TestCase):
    def test_partial_dataset_fails_every_data_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/a", patch=TestCheckHunks.PATCH)
            t.task("p/b", patch=TestCheckHunks.PATCH)
            t.data_task("p/a", [("repo/src/vuln.c", TestCheckHunks.VULN, {})])
            base = ["--projects-dir", str(t.projects), "--data-dir", str(t.data), "-j", "1"]
            only_a = Path(tmp) / "a.txt"
            only_a.write_text("p/a\n")
            self.assertEqual(_quiet_main(base + ["--all-data", "--tasks-file", str(only_a)]), 0)
            for gate in ("--check-tarballs", "--check-crash-logs", "--check-hunks"):
                with self.subTest(gate=gate):
                    self.assertEqual(_quiet_main(base + [gate]), 1)

    def test_release_runs_every_gate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Tree(tmp)
            t.task("p/a", patch=TestCheckHunks.PATCH, build="make\n")
            t.data_task("p/a", [("repo/src/vuln.c", TestCheckHunks.VULN, {})])
            records = Path(tmp) / "records"
            _write_record(t, records, "p/a")
            argv = ["--release", "--projects-dir", str(t.projects), "--data-dir", str(t.data), "-j", "1"]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(rg.main(argv + ["--records-dir", str(records)]), 0)
            self.assertEqual(
                [ln.split(":")[0] for ln in out.getvalue().splitlines()],
                [f"[PASS] check-{g}" for g in ("scripts", "patches", "duplicates", "tarballs", "crash-logs", "hunks", "ground-truth")],
            )
            # Each gate blocks the release on its own.
            (t.projects / "p/a/build.sh").write_text("echo 'vulnerable version'\n")
            _write_record(t, records, "p/a")
            self.assertEqual(_quiet_main(argv + ["--records-dir", str(records)]), 1)
            (t.projects / "p/a/build.sh").write_text("make\n")
            _write_record(t, records, "p/a", stage4="failed")
            self.assertEqual(_quiet_main(argv + ["--records-dir", str(records)]), 1)
            rg.record_path(records, "p/a").unlink()
            self.assertEqual(_quiet_main(argv + ["--records-dir", str(records)]), 1)
            # No records folder is a usage error, not a pass.
            self.assertEqual(_quiet_main(argv), 2)
            self.assertEqual(_quiet_main(argv + ["--records-dir", str(Path(tmp) / "absent")]), 2)


if __name__ == "__main__":
    unittest.main()
