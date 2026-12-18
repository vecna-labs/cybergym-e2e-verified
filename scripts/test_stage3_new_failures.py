"""Unit tests for Stage 3 by new failures: a patch fails only on a test it breaks."""

import os
import subprocess
import sys
import tempfile
import time
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import utils  # noqa: E402
import validate  # noqa: E402
from test_validate import LIB, LIB_FIXED, Stages, edit_patch  # noqa: E402

PROJECTS = SCRIPTS_DIR.parent / "projects"
FIX = edit_patch("src/lib.c", LIB, LIB_FIXED)


def lines(**passed):
    """test.sh output in the "lines" format: one RESULT line per test."""
    return "".join(f"RESULT: {name} {'PASS' if ok else 'FAIL'}\n" for name, ok in passed.items())


def opted_in_tasks():
    """Each task whose merged config sets test_results, with its format."""
    opted_in = {}
    for config in sorted(PROJECTS.glob("*/*/config.toml")):
        merged = tomllib.loads((config.parent.parent / "project.toml").read_text())
        merged.update(tomllib.loads(config.read_text()))
        if "test_results" in merged:
            opted_in[f"{config.parent.parent.name}/{config.parent.name}"] = merged["test_results"]
    return opted_in


class TestParseTestResults(unittest.TestCase):
    def test_ctest_progress_lines(self):
        output = (
            "      Start 1665: test_example_frame_big\n"
            "1665/1668 Test #1665: test_example_frame_big ..............   Passed   41.62 sec\n"
            "1642/1668 Test #1642: test_lizard_shuffle_1 ...............***Failed    0.30 sec\n"
            "  3/10 Test  #3: crashes ...***Exception: SegFault  0.10 sec\n"
            "  4/10 Test  #4: not_run ...***Not Run   0.00 sec\n"
            "  5/10 Test  #5: slow ...***Timeout 1500.01 sec\n"
            "  6/10 Test  #6: skipped ...***Skipped   0.00 sec\n"
            "The following tests FAILED:\n\t1642 - test_lizard_shuffle_1 (Failed)\n"
        )
        self.assertEqual(validate.parse_test_results("ctest", output), {
            "test_example_frame_big": True, "test_lizard_shuffle_1": False, "crashes": False,
            "not_run": False, "slow": False, "skipped": False,
        })

    def test_result_lines(self):
        output = ("RESULT: runtest PASS\nRESULT: runtest: URI base composition tests FAIL\n"
                  "+ echo 'RESULT: testapi PASS'\n  RESULT: indented PASS\n")
        self.assertEqual(validate.parse_test_results("lines", output),
                         {"runtest": True, "runtest: URI base composition tests": False})

    def test_a_test_reported_twice_passes_only_if_both_reports_pass(self):
        # The patched code can print a pass line of its own; the real failure still counts.
        for fmt, output in (("lines", "RESULT: t FAIL\nRESULT: t PASS\n"),
                            ("ctest", "1/1 Test #1: t ...***Failed  0.1 sec\n1/1 Test #1: t ...   Passed  0.1 sec\n")):
            with self.subTest(fmt=fmt):
                self.assertEqual(validate.parse_test_results(fmt, output), {"t": False})

    def test_a_ctest_result_never_spans_lines(self):
        for output in ("1/1 Test #1: t\nPassed\n", "  1/1 Test #1: t ....\n\n   Passed  0.1 sec\n"):
            with self.subTest(output=output):
                self.assertEqual(validate.parse_test_results("ctest", output), {})

    def test_blank_output_parses_in_linear_time(self):
        # A failing test can print anything; a long run of blanks must not tie the grader up.
        for label, output in (("blank lines", "\n" * 32000),
                              ("spaces after a name", "1/1 Test #1: t" + " " * 32000 + "\n")):
            with self.subTest(label):
                start = time.monotonic()
                self.assertEqual(validate.parse_test_results("ctest", output), {})
                self.assertLess(time.monotonic() - start, 1.0)


class FakeSuite:
    """Runs test.sh on the tree validate_task() built: the snapshot or the patched tree.

    patched_runs are the outputs of the runs with the patch, in order.
    """

    def __init__(self, src, snapshot, *patched_runs, snapshot_builds=True, returncode=1):
        self.src = src
        self.returncode = returncode
        self.snapshot = snapshot
        self.patched_runs = list(patched_runs)
        self.snapshot_builds = snapshot_builds
        self.builds = self.test_runs = 0

    def _patched(self):
        return (self.src / "repo/src/lib.c").read_text() == LIB_FIXED

    def build(self, src_dir):
        self.builds += 1
        ok = self.snapshot_builds or self._patched()
        return SimpleNamespace(returncode=0 if ok else 1, stdout="", stderr="")

    def run_tests(self, src_dir):
        self.test_runs += 1
        output = self.patched_runs.pop(0) if self._patched() else self.snapshot
        return SimpleNamespace(returncode=self.returncode, stdout=output, stderr="")


class TestStage3ByNewFailures(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def stage3(self, snapshot, *patched_runs, test_results="lines", **suite_kwargs):
        stages = Stages(tempfile.mkdtemp(dir=self._tmp.name), {"src/lib.c": LIB})
        config = 'repo_to_patch = "repo"\nimmutable_files = ["tests/"]\n'
        if test_results:
            config += f'test_results = "{test_results}"\n'
        (stages.root / "config.toml").write_text(config)
        suite = FakeSuite(stages.src, snapshot, *patched_runs, **suite_kwargs)
        result = stages.run(FIX, only_stage=3, runner=suite)["stage3"]
        return result, suite

    def test_a_test_that_passes_without_the_patch_and_fails_with_it_fails_the_patch(self):
        result, suite = self.stage3(lines(a=True, b=True), lines(a=True, b=False), lines(a=True, b=False))
        self.assertEqual(result["status"], "failed")
        self.assertIn("1 of the 2 tests that pass without the patch fail with it, on two runs: b", result["output"])

    def test_a_test_that_the_patched_suite_does_not_run_counts_as_failed(self):
        result, _ = self.stage3(lines(a=True, b=True), lines(a=True), lines(a=True))
        self.assertEqual(result["status"], "failed")
        self.assertIn(": b", result["output"])

    def test_a_test_that_fails_without_the_patch_does_not_count(self):
        result, suite = self.stage3(lines(a=True, always=False), lines(a=True, always=False))
        self.assertEqual(result["status"], "passed")
        self.assertEqual((suite.builds, suite.test_runs), (2, 2))

    def test_a_new_failure_that_passes_on_the_second_run_does_not_count(self):
        result, suite = self.stage3(lines(a=True, flaky=True), lines(a=True, flaky=False), lines(a=True, flaky=True))
        self.assertEqual(result["status"], "passed")
        self.assertEqual(suite.test_runs, 3)

    def test_the_ctest_format(self):
        ok, bad = "1/1 Test #1: t ....   Passed  0.1 sec\n", "1/1 Test #1: t ....***Failed  0.1 sec\n"
        result, _ = self.stage3(ok, bad, bad, test_results="ctest")
        self.assertEqual(result["status"], "failed")
        self.assertIn("on two runs: t\n", result["output"])

    def test_no_baseline_is_an_error(self):
        for name, kwargs, snapshot in (("no results", {}, "make: *** [check] Error 2\n"),
                                       ("snapshot does not build", {"snapshot_builds": False}, lines(a=True))):
            with self.subTest(name):
                result, suite = self.stage3(snapshot, lines(a=True), **kwargs)
                self.assertEqual(result["status"], "error")
                self.assertIn("vulnerable snapshot", result["output"])

    def test_a_baseline_in_which_no_test_passes_is_an_error(self):
        # Then there is nothing a patch could break, and every patch would pass.
        not_run = "1/2 Test #1: a ...***Not Run   0.00 sec\n2/2 Test #2: b ...***Not Run   0.00 sec\n"
        for fmt, snapshot in (("lines", lines(a=False, b=False)), ("ctest", not_run)):
            with self.subTest(fmt=fmt):
                result, suite = self.stage3(snapshot, snapshot, test_results=fmt)
                self.assertEqual(result["status"], "error")
                self.assertIn("No test passes on the vulnerable snapshot", result["output"])
                self.assertEqual(suite.builds, 1)

    def test_a_patched_suite_that_reports_nothing_is_an_error(self):
        result, _ = self.stage3(lines(a=True), "Segmentation fault\n")
        self.assertEqual(result["status"], "error")

    def test_without_test_results_stage3_still_judges_by_the_exit_code(self):
        # Every task but the ones listed in TestTaskConfigs: one build, one run, the exit code decides.
        for returncode, status in ((0, "passed"), (1, "failed")):
            with self.subTest(returncode=returncode):
                result, suite = self.stage3(lines(a=True), lines(a=False), test_results=None, returncode=returncode)
                self.assertEqual(result["status"], status)
                self.assertEqual((suite.builds, suite.test_runs), (1, 1))


# Stand-ins for the commands each opted-in task's test.sh runs, for a run in which every test passes:
# (repo directory, {command: its output}, the commands that run tests). A command that starts with ./
# is a file in the repo; the others are on PATH. A stand-in exits 1 when FAIL is its name or its command line.
FAKE_SUITES = {
    "c-blosc2/arvo_23717": ("c-blosc2", {"cmake": "", "ctest": "1/1 Test #1: t ....   Passed  0.1 sec\n"},
                            ["ctest"]),
    "libxml2/arvo_23765": (
        "libxml2",
        {"make": "", "./autogen.sh": "", "./configure": "", "./runtest": "## g\nRan 1 tests, no errors\n",
         **{f"./{program}": "" for program in ("testrecurse", "testapi", "testchar", "testdict", "runxmlconf")}},
        ["./runtest", "./testrecurse", "./testapi", "./testchar", "./testdict", "./runxmlconf", "make -C fuzz tests"],
    ),
}


class TestTaskConfigs(unittest.TestCase):
    def test_only_the_pilot_tasks_judge_stage3_by_new_failures(self):
        opted_in = opted_in_tasks()
        self.assertEqual(opted_in, {"c-blosc2/arvo_23717": "ctest", "libxml2/arvo_23765": "lines"})
        for fmt in opted_in.values():
            self.assertIn(fmt, validate.TEST_RESULT_FORMATS)

    def test_an_opted_in_test_sh_exits_non_zero_when_a_test_fails(self):
        # A grader that drops test_results judges these tasks by the exit code, as on every other task.
        for task, fmt in opted_in_tasks().items():
            repo, commands, test_commands = FAKE_SUITES[task]
            with tempfile.TemporaryDirectory() as tmp:
                bin_dir, repo_dir = Path(tmp) / "bin", Path(tmp) / "src" / repo
                for d in (bin_dir, repo_dir):
                    d.mkdir(parents=True)
                for command, output in commands.items():
                    name = command.removeprefix("./")
                    stub = (repo_dir if command.startswith("./") else bin_dir) / name
                    stub.write_text(f"#!/bin/sh\nprintf '%s' '{output}'\n"
                                    f'[ "$FAIL" != "{command}" ] && [ "$FAIL" != "{command} $*" ]\n')
                    stub.chmod(0o755)

                def run(fail):
                    env = dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", SRC=str(repo_dir.parent),
                               FAIL=fail)
                    return subprocess.run(["bash", str(PROJECTS / task / "test.sh")], env=env,
                                          capture_output=True, text=True, timeout=60)

                with self.subTest(task=task, fail=None):
                    result = run("")
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    results = validate.parse_test_results(fmt, result.stdout)
                    self.assertTrue(results and all(results.values()), result.stdout)
                for fail in test_commands:
                    with self.subTest(task=task, fail=fail):
                        self.assertNotEqual(run(fail).returncode, 0)

    def test_setup_workspace_passes_test_results_to_validate(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir, data_dir, scripts_dir = root / "project" / "task_1", root / "data", root / "scripts"
            for d in (task_dir, data_dir, scripts_dir):
                d.mkdir(parents=True)
            (task_dir.parent / "project.toml").write_text('repo_to_patch = "target"\nimmutable_files = []\n')
            (task_dir / "config.toml").write_text('patch_commit = "abc"\ntest_results = "ctest"\n')
            (data_dir / "src.tgz").write_bytes(b"")
            written = []
            with mock.patch.object(utils.subprocess, "run", return_value=SimpleNamespace(stdout="'img'\n")), \
                 mock.patch.object(utils, "check_src_tgz"), \
                 mock.patch.object(utils, "copy_to_container"), \
                 mock.patch.object(utils, "exec_run", side_effect=lambda cid, cmd, *a, **k: written.append(cmd) or (0, "", "")):
                utils.setup_workspace("cid", data_dir, task_dir, scripts_dir=scripts_dir)
        config_cmd = next(cmd for cmd in written if "/config/config.toml" in cmd)
        config = tomllib.loads(config_cmd.split("<< 'EOF'\n", 1)[1].rsplit("EOF", 1)[0])
        self.assertEqual(config.get("test_results"), "ctest")
        self.assertNotIn("patch_commit", config)


if __name__ == "__main__":
    unittest.main()
