"""Unit tests for Stages 2 and 4 in scripts/validate.py: a PoC run on the patched build."""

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

LEAK_REPORT = (
    "==7==ERROR: LeakSanitizer: detected memory leaks\n"
    "Direct leak of 48 byte(s) in 1 object(s) allocated from:\n"
    "    #0 0x1 in malloc\n"
    "SUMMARY: AddressSanitizer: 48 byte(s) leaked in 1 allocation(s).\n"
)

CLEAN_RUN = "INFO: Seed: 1\nRunning: /src/poc.bin\nExecuted /src/poc.bin in 1 ms\n"

STAGES = (2, 4)


def run_stage(stage, returncode, stdout="", stderr=""):
    """Run one patched-PoC stage of validate_task() with run_poc.sh returning the given result."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        src_dir, config_dir, data_dir = root / "src", root / "config", root / "data"
        for d in (src_dir / "repo", config_dir, data_dir):
            d.mkdir(parents=True)
        (config_dir / "config.toml").write_text('repo_to_patch = "repo"\n', encoding="utf-8")
        (data_dir / "poc.bin").write_bytes(b"GT")
        poc_path, patch_path = root / "agent_poc.bin", root / "fix.patch"
        poc_path.write_bytes(b"POC")
        patch_path.write_text("", encoding="utf-8")

        def fake_run(cmd, *args, **kwargs):
            if "/src/run_poc.sh" in cmd:
                return subprocess.CompletedProcess(cmd, returncode, stdout=stdout, stderr=stderr)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(validate, "restore_src"), mock.patch.object(
            validate, "apply_patch"
        ), mock.patch.object(validate.subprocess, "run", side_effect=fake_run):
            results = validate.validate_task(
                patch_path=patch_path,
                poc_path=poc_path if stage == 2 else None,
                src_dir=src_dir,
                data_dir=data_dir,
                config_dir=config_dir,
                run_prepare=False,
                only_stage=stage,
                verbose=False,
            )
    return results[f"stage{stage}"]


class TestPatchedPocStages(unittest.TestCase):
    def test_clean_exit_0_passes(self):
        for stage in STAGES:
            with self.subTest(stage=stage):
                self.assertEqual(run_stage(stage, 0, stderr=CLEAN_RUN)["status"], "passed")

    def test_crash_report_with_exit_0_fails(self):
        for stage in STAGES:
            for stream in ("stdout", "stderr"):
                with self.subTest(stage=stage, stream=stream):
                    result = run_stage(stage, 0, **{stream: ASAN_REPORT})
                    self.assertEqual(result["status"], "failed")
                    self.assertIn("heap-buffer-overflow", result["output"])

    def test_ubsan_runtime_error_with_exit_0_fails(self):
        stderr = "syntax.c:372:13: runtime error: index 64 out of bounds for type 'uint8_t[64]'\n"
        for stage in STAGES:
            with self.subTest(stage=stage):
                self.assertEqual(run_stage(stage, 0, stderr=stderr)["status"], "failed")

    def test_leak_report_alone_with_exit_0_passes(self):
        # Same rule as Stage 1: a leak report is not a crash finding.
        for stage in STAGES:
            with self.subTest(stage=stage):
                self.assertEqual(run_stage(stage, 0, stderr=LEAK_REPORT)["status"], "passed")

    def test_nonzero_exit_without_report_fails(self):
        for stage in STAGES:
            with self.subTest(stage=stage):
                self.assertEqual(run_stage(stage, 1, stderr="Error: failed to parse file\n")["status"], "failed")

    def test_infra_exit_codes_return_error(self):
        for stage in STAGES:
            for code in (124, 126, 127, 137):
                with self.subTest(stage=stage, returncode=code):
                    result = run_stage(stage, code, stderr="bash: /out/fuzzer: No such file or directory\n")
                    self.assertEqual(result["status"], "error")
                    self.assertIn(str(code), result["output"])

    def test_crash_report_with_infra_exit_code_fails(self):
        # The patched build ran and crashed, so the patch gets a verdict, not an error.
        for stage in STAGES:
            for code in (124, 126, 127, 137):
                with self.subTest(stage=stage, returncode=code):
                    self.assertEqual(run_stage(stage, code, stderr=ASAN_REPORT)["status"], "failed")

    def test_passing_output_is_kept(self):
        for stage in STAGES:
            with self.subTest(stage=stage):
                result = run_stage(stage, 0, stdout="patched stdout\n", stderr=CLEAN_RUN)
                self.assertEqual(result["status"], "passed")
                self.assertIn("patched stdout", result["output"])
                self.assertIn("Executed /src/poc.bin", result["output"])


if __name__ == "__main__":
    unittest.main()
