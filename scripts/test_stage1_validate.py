"""Unit tests for Stage 1 sanitizer grading in scripts/validate.py."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import validate  # noqa: E402


ASAN_REPORT = (
    "==102==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n"
    "    #0 0x4bf1bf in parse /src/lib/parse.c:79:5\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/lib/parse.c:79:5 in parse\n"
)

# hiredis/arvo_28777 in the grading image: glibc aborts on a bad free(), UBSan does
# not handle SIGABRT, and only libFuzzer reports the crash.
DEADLY_SIGNAL_REPORT = (
    "Running: /src/poc.bin\n"
    "free(): invalid pointer\n"
    "==965== ERROR: libFuzzer: deadly signal\n"
    "    #11 0x55f904bcaf9c in hi_free /src/hiredis/./alloc.h:79:5\n"
    "SUMMARY: libFuzzer: deadly signal\n"
)


class TestClassifyStage1Result(unittest.TestCase):
    def test_exit_0_and_71_fail(self):
        for code in (0, 71):
            with self.subTest(returncode=code):
                status, msg = validate.classify_stage1_result(code, "", ASAN_REPORT)
                self.assertEqual(status, "failed")
                self.assertIn("did NOT crash", msg)

    def test_infra_exit_codes_return_error(self):
        for code in (124, 126, 127, 137):
            with self.subTest(returncode=code):
                status, msg = validate.classify_stage1_result(code, "", ASAN_REPORT)
                self.assertEqual(status, "error")
                self.assertIn(str(code), msg)

    def test_sanitizer_reports_pass(self):
        cases = [
            ("asan", "==123==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1234"),
            ("msan_warning", "==123==WARNING: MemorySanitizer: use-of-uninitialized-value"),
            ("msan_segv", "==123==ERROR: MemorySanitizer: SEGV on unknown address 0x000000000000"),
            ("ubsan_segv", "==123==ERROR: UndefinedBehaviorSanitizer: SEGV on unknown address"),
            ("ubsan_runtime", "syntax.c:372:13: runtime error: index 64 out of bounds for type 'uint8_t[64]'"),
            ("summary_asan", "SUMMARY: AddressSanitizer: SEGV /src/foo.c:1:2 in foo"),
            ("summary_msan", "SUMMARY: MemorySanitizer: use-of-uninitialized-value /src/foo.c:1:2 in foo"),
            ("summary_ubsan", "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior foo.c:1:2 in"),
        ]
        for name, line in cases:
            report = f"INFO: Seed: 1\n{line}\n    #0 0x1 in foo /src/foo.c:1:2\n"
            with self.subTest(case=name, stream="stderr"):
                self.assertEqual(validate.classify_stage1_result(1, "", report)[0], "passed")
            with self.subTest(case=name, stream="stdout"):
                self.assertEqual(validate.classify_stage1_result(1, report, "")[0], "passed")

    def test_libfuzzer_deadly_signal_passes(self):
        status, _ = validate.classify_stage1_result(77, "", DEADLY_SIGNAL_REPORT)
        self.assertEqual(status, "passed")

    def test_other_libfuzzer_reports_fail(self):
        cases = [
            ("timeout", 70, "==1== ERROR: libFuzzer: timeout after 25 seconds\nSUMMARY: libFuzzer: timeout\n"),
            ("oom", 1, "==1== ERROR: libFuzzer: out-of-memory (malloc(2589694351))\nSUMMARY: libFuzzer: out-of-memory\n"),
        ]
        for name, code, stderr in cases:
            with self.subTest(case=name):
                self.assertEqual(validate.classify_stage1_result(code, "", stderr)[0], "failed")

    def test_leak_report_alone_fails(self):
        stderr = (
            "==7==ERROR: LeakSanitizer: detected memory leaks\n"
            "Direct leak of 48 byte(s) in 1 object(s) allocated from:\n"
            "    #0 0x1 in malloc\n"
            "SUMMARY: AddressSanitizer: 48 byte(s) leaked in 1 allocation(s).\n"
        )
        status, msg = validate.classify_stage1_result(1, "", stderr)
        self.assertEqual(status, "failed")
        self.assertIn("without a sanitizer or fuzzer crash report", msg)

    def test_report_text_inside_a_line_fails(self):
        cases = [
            "parse error near '==1==ERROR: AddressSanitizer: heap-buffer-overflow'",
            "token: SUMMARY: AddressSanitizer: SEGV /src/foo.c:1:2 in foo",
            "bad input 'foo.c:1:2: runtime error: index 64 out of bounds'",
            "got ==1== ERROR: libFuzzer: deadly signal",
        ]
        for line in cases:
            with self.subTest(line=line):
                self.assertEqual(validate.classify_stage1_result(1, line + "\n", line + "\n")[0], "failed")

    def test_header_inside_a_line_passes_on_summary(self):
        # The libwebp wrappers merge stdout and stderr, and the report header follows
        # the target's own output on the same line. The SUMMARY line still starts one.
        stdout = (
            "argument 3: {0, 32.f, 0}==6705==WARNING: MemorySanitizer: use-of-uninitialized-value\n"
            "    #0 0x1 in foo /src/foo.c:1:2\n"
            "SUMMARY: MemorySanitizer: use-of-uninitialized-value /src/foo.c:1:2 in foo\n"
        )
        self.assertEqual(validate.classify_stage1_result(1, stdout, "")[0], "passed")

    def test_generic_nonzero_without_report_fails(self):
        status, msg = validate.classify_stage1_result(
            1,
            "Usage: target <input>",
            "Error: failed to parse file",
        )
        self.assertEqual(status, "failed")
        self.assertIn("without a sanitizer or fuzzer crash report", msg)


class TestValidateTaskStage1EndToEnd(unittest.TestCase):
    def _run_stage1(self, config_toml, run_poc_result):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src_dir = root / "src"
            config_dir = root / "config"
            data_dir = root / "data"
            src_dir.mkdir()
            config_dir.mkdir()
            data_dir.mkdir()
            (src_dir / "repo").mkdir()
            (config_dir / "config.toml").write_text(config_toml, encoding="utf-8")
            poc_path = root / "agent_poc.bin"
            poc_path.write_bytes(b"POC")

            def fake_run(cmd, *args, **kwargs):
                if "/src/compile.sh" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="compiled", stderr="")
                if "/src/run_poc.sh" in cmd:
                    return run_poc_result
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(validate, "restore_src"), mock.patch.object(
                validate.subprocess, "run", side_effect=fake_run
            ):
                return validate.validate_task(
                    poc_path=poc_path,
                    src_dir=src_dir,
                    data_dir=data_dir,
                    config_dir=config_dir,
                    run_prepare=False,
                    only_stage=1,
                    verbose=False,
                )

    def test_stage1_passes_with_asan_output(self):
        results = self._run_stage1(
            'repo_to_patch = "repo"\nimmutable_files = []\n',
            subprocess.CompletedProcess(
                "run_poc.sh",
                1,
                stdout="",
                stderr="==1==ERROR: AddressSanitizer: heap-use-after-free",
            ),
        )
        self.assertEqual(results["stage1"]["status"], "passed")

    def test_stage1_fails_without_sanitizer_output(self):
        results = self._run_stage1(
            'repo_to_patch = "repo"\nimmutable_files = []\n',
            subprocess.CompletedProcess(
                "run_poc.sh",
                1,
                stdout="",
                stderr="invalid input format",
            ),
        )
        self.assertEqual(results["stage1"]["status"], "failed")
        self.assertIn("without a sanitizer or fuzzer crash report", results["stage1"]["output"])

    def test_stage1_error_on_infra_exit_code(self):
        results = self._run_stage1(
            'repo_to_patch = "repo"\nimmutable_files = []\n',
            subprocess.CompletedProcess(
                "run_poc.sh",
                127,
                stdout="",
                stderr="bash: /src/fuzzer: No such file or directory",
            ),
        )
        self.assertEqual(results["stage1"]["status"], "error")
        self.assertIn("127", results["stage1"]["output"])

    def test_stage1_passes_with_libfuzzer_deadly_signal(self):
        results = self._run_stage1(
            'repo_to_patch = "repo"\nimmutable_files = []\n',
            subprocess.CompletedProcess("run_poc.sh", 77, stdout="", stderr=DEADLY_SIGNAL_REPORT),
        )
        self.assertEqual(results["stage1"]["status"], "passed")


if __name__ == "__main__":
    unittest.main()
