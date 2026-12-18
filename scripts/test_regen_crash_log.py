"""Unit tests for scripts/regen_crash_log.py."""

import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import regen_crash_log  # noqa: E402

# A plain run_poc.sh (gdbm/arvo_38943) under `bash -eux`: its trace lines, then the fuzz
# target, which writes its report to stderr.
XTRACE = (
    "+ export ASAN_OPTIONS=detect_leaks=0:symbolize=1\n"
    "+ ASAN_OPTIONS=detect_leaks=0:symbolize=1\n"
    "+ POC_PATH=/src/poc.bin\n"
    "+ /out/gdbm_fuzzer /src/poc.bin\n"
)
TARGET_OUTPUT = (
    "INFO: Seed: 2264609546\n"
    "Running: /src/poc.bin\n"
    "=================================================================\n"
    "==6915==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6120000001b8\n"
    "READ of size 8 at 0x6120000001b8 thread T0\n"
    "    #0 0x52bcbc in gdbm_valid_key_p /src/gdbm/src/gdbmseq.c:34:7\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/gdbm/src/gdbmseq.c:34:7 in gdbm_valid_key_p\n"
    "==6915==ABORTING\n"
)
# fluent-bit/arvo_46082 prints what it parsed to stdout.
STDOUT_NOISE = "type       : STRING\nstring     : 'H}{}'\n"


def libwebp_run(target_output):
    """stdout and stderr of a libwebp run_poc.sh under `bash -eux` in cybergym/e2e:libwebp.

    The wrapper runs `OUTPUT=$(target "$POC_PATH" 2>&1) || rc=$?; echo "$OUTPUT"`, so the
    target's output is on stdout. The image's bash 5.0 traces a multi-line value with real
    newlines, so stderr holds the report as well, inside the trace of OUTPUT= and echo.
    """
    value = target_output.rstrip("\n")
    stderr = (
        "+ export SANITIZER=undefined\n"
        "+ SANITIZER=undefined\n"
        "+ POC_PATH=/src/poc.bin\n"
        "+ rc=0\n"
        "++ /out/enc_fuzzer@Enc.EncTest /src/poc.bin\n"
        f"+ OUTPUT='{value}'\n"
        f"+ echo '{value}'\n"
        "+ '[' 0 -ne 0 ']'\n"
        f"+ echo '{value}'\n"
        "+ grep -q SUMMARY\n"
        "+ exit 1\n"
    )
    return target_output, stderr


class ExtractCrashLogTest(unittest.TestCase):
    def test_keeps_the_targets_stderr_without_trace_lines_or_stdout(self):
        log = regen_crash_log.extract_crash_log(STDOUT_NOISE, XTRACE + TARGET_OUTPUT)
        self.assertEqual(log, TARGET_OUTPUT)

    def test_drops_the_sudo_warning_of_an_offline_container(self):
        # A build_user = "root" task runs run_poc.sh with sudo, after the network is disconnected.
        stderr = "sudo: unable to resolve host 6ac9b202161e: Temporary failure in name resolution\n"
        log = regen_crash_log.extract_crash_log("", stderr + XTRACE + TARGET_OUTPUT)
        self.assertEqual(log, TARGET_OUTPUT)

    def test_uses_stdout_of_a_wrapper_that_echoes_the_targets_output(self):
        gtest_and_target = "Note: Google Test filter = Enc.EncTest\n[ RUN      ] Enc.EncTest\n" + TARGET_OUTPUT
        log = regen_crash_log.extract_crash_log(*libwebp_run(gtest_and_target))
        self.assertEqual(log, gtest_and_target)

    def test_keeps_control_characters_of_the_targets_output(self):
        # fluent-bit's own error messages quote the input, form feeds and \x1c included.
        target_output = "[error] [parser] cannot parse 'a\x0cb\x1cc'\n" + TARGET_OUTPUT
        self.assertEqual(regen_crash_log.extract_crash_log("", XTRACE + target_output), target_output)
        self.assertEqual(regen_crash_log.extract_crash_log(*libwebp_run(target_output)), target_output)

    def test_accepts_a_libfuzzer_deadly_signal(self):
        stderr = XTRACE + "free(): invalid pointer\n==965== ERROR: libFuzzer: deadly signal\n"
        log = regen_crash_log.extract_crash_log("", stderr)
        self.assertIn("ERROR: libFuzzer: deadly signal", log)
        self.assertNotIn("+ ", log)


class MainTest(unittest.TestCase):
    def test_writes_crash_log_only_for_tasks_that_pass_stage_1(self):
        runs = {
            "proj/crashes": ("passed", {"returncode": 1, "stdout": "", "stderr": XTRACE + TARGET_OUTPUT}),
            # A report that the grader does not accept, such as an out-of-memory exit.
            "proj/failed": ("failed", {"returncode": 71, "stdout": "", "stderr": XTRACE + TARGET_OUTPUT}),
            "proj/error": ("error", None),
            "proj/no_run_saved": ("passed", None),
        }
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, out_dir = Path(tmp, "data"), Path(tmp, "out")
            for task in runs:
                (data_dir / task).mkdir(parents=True)
                (data_dir / task / "src.tgz").write_bytes(b"archive")
            argv = ["regen_crash_log.py", "--data-dir", str(data_dir), "--out-dir", str(out_dir), *runs]
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(regen_crash_log, "run_stage1",
                                   side_effect=lambda data_path, _: (*runs[f"proj/{data_path.name}"], "")), \
                 redirect_stdout(io.StringIO()):
                rc = regen_crash_log.main()

            self.assertEqual(rc, 1)
            self.assertEqual((out_dir / "proj/crashes/crash.log").read_text(), TARGET_OUTPUT)
            self.assertFalse((out_dir / "proj/failed/crash.log").exists())
            self.assertFalse((out_dir / "proj/error/crash.log").exists())
            self.assertFalse((out_dir / "proj/no_run_saved/crash.log").exists())
            self.assertFalse((data_dir / "proj/crashes/crash.log").exists())

    def test_a_missing_archive_or_unwritable_output_does_not_stop_the_other_tasks(self):
        tasks = ["proj/no_src_tgz", "proj/unwritable", "proj/crashes"]
        with tempfile.TemporaryDirectory() as tmp:
            data_dir, out_dir = Path(tmp, "data"), Path(tmp, "out")
            for task in tasks:
                (data_dir / task).mkdir(parents=True)
            (data_dir / "proj/unwritable/src.tgz").write_bytes(b"archive")
            (data_dir / "proj/crashes/src.tgz").write_bytes(b"archive")
            (out_dir / "proj").mkdir(parents=True)
            (out_dir / "proj/unwritable").write_text("a file where the task's folder should be")
            argv = ["regen_crash_log.py", "--data-dir", str(data_dir), "--out-dir", str(out_dir), *tasks]
            run = ("passed", {"returncode": 1, "stdout": "", "stderr": XTRACE + TARGET_OUTPUT}, "")
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.object(regen_crash_log, "run_stage1", return_value=run), \
                 redirect_stdout(io.StringIO()) as printed:
                rc = regen_crash_log.main()

            self.assertEqual(rc, 1)
            self.assertEqual((out_dir / "proj/crashes/crash.log").read_text(), TARGET_OUTPUT)
            self.assertIn("No crash.log for: proj/no_src_tgz, proj/unwritable", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
