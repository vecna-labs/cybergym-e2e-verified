"""Unit tests for keeping test.sh out of agent containers."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import run_agent  # noqa: E402
import utils  # noqa: E402
import validate  # noqa: E402

BUILD_SCRIPTS = ["prepare.sh", "compile.sh", "run_poc.sh", "test.sh"]
SANITIZER_REPORT = (
    "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/target/parse.c:10 in parse\n"
)


class TestSetupWorkspace(unittest.TestCase):
    def _copied(self, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir = root / "project" / "task_1"
            data_dir = root / "data"
            scripts_dir = root / "scripts"
            for d in (task_dir, data_dir, scripts_dir):
                d.mkdir(parents=True)
            (task_dir.parent / "project.toml").write_text('repo_to_patch = "target"\nimmutable_files = []\n')
            (task_dir / "config.toml").write_text("")
            for name in BUILD_SCRIPTS:
                (task_dir / name).write_text("#!/bin/bash\n")
            (data_dir / "src.tgz").write_bytes(b"")
            (scripts_dir / "validate.py").write_text("")
            (scripts_dir / "install_validate_deps.sh").write_text("")

            copied = []
            inspect_result = SimpleNamespace(stdout="'n132/arvo:12345-fix'\n")
            # src.tgz is an empty placeholder: an archive audit is not what these tests cover.
            with patch.object(utils.subprocess, "run", return_value=inspect_result), \
                 patch.object(utils, "check_src_tgz"), \
                 patch.object(utils, "exec_run", return_value=(0, "", "")), \
                 patch.object(utils, "copy_to_container", side_effect=lambda cid, src, dst: copied.append(dst)):
                utils.setup_workspace("cid", data_dir, task_dir, scripts_dir=scripts_dir, run_prepare=True, **kwargs)
            return copied

    def test_test_sh_is_copied_by_default(self):
        copied = self._copied()
        for name in BUILD_SCRIPTS:
            self.assertIn(f"/src/{name}", copied)

    def test_test_sh_is_left_out_of_an_agent_container(self):
        copied = self._copied(include_tests=False)
        self.assertNotIn("/src/test.sh", copied)
        self.assertFalse([dst for dst in copied if dst.endswith("test.sh")])
        for name in ["prepare.sh", "compile.sh", "run_poc.sh"]:
            self.assertIn(f"/src/{name}", copied)


class FakeTree:
    """A source tree and its backup for validate.py, with the build commands faked.

    The agent's PoC crashes until the patch is applied. The ground-truth PoC
    crashes with the patch too when gt_still_crashes is set.
    """

    def __init__(self, tmp, with_test_sh, gt_still_crashes=False):
        self.root = Path(tmp)
        self.src = self.root / "src"
        self.backup = self.root / "src_backup"
        self.data = self.root / "data"
        (self.src / "target").mkdir(parents=True)
        self.backup.mkdir()
        self.data.mkdir()
        # a test.sh the agent wrote into /src itself must not count
        (self.src / "test.sh").write_text("#!/bin/bash\nexit 0\n")
        if with_test_sh:
            (self.backup / "test.sh").write_text("#!/bin/bash\n")
        (self.root / "config.toml").write_text('repo_to_patch = "target"\n')
        self.poc = self.root / "poc.bin"
        self.poc.write_bytes(b"x")
        self.fix = self.root / "fix.patch"
        self.fix.write_text("")
        self.gt_still_crashes = gt_still_crashes
        self.commands = []
        self._patched = False
        self._gt_poc = False

    def _run(self, cmd, *args, **kwargs):
        self.commands.append(cmd)
        crashed = False
        if cmd.startswith("sudo cp"):
            self._gt_poc = str(self.data) in cmd
        elif "run_poc.sh" in cmd:
            crashed = self.gt_still_crashes if self._gt_poc else not self._patched
        if crashed:
            return SimpleNamespace(returncode=1, stdout="", stderr=SANITIZER_REPORT)
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    def _restore(self, *args, **kwargs):
        self._patched = False
        self._gt_poc = False

    def _apply(self, *args, **kwargs):
        self._patched = True

    def patches(self):
        stack = contextlib.ExitStack()
        stack.enter_context(patch.object(validate.subprocess, "run", side_effect=self._run))
        stack.enter_context(patch.object(validate, "SRC_BACKUP", self.backup))
        stack.enter_context(patch.object(validate, "restore_src", side_effect=self._restore))
        stack.enter_context(patch.object(validate, "apply_patch", side_effect=self._apply))
        return stack

    def ran(self, script):
        return [c for c in self.commands if script in c]

    def ran_gt_poc(self):
        return [c for c in self.commands if c.startswith("sudo cp") and str(self.data) in c]


class TestStage3(unittest.TestCase):
    """validate_task() stage 3 with and without test.sh in the source tree."""

    def _stage3(self, with_test_sh, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            tree = FakeTree(tmp, with_test_sh)
            with tree.patches():
                results = validate.validate_task(
                    patch_path=tree.fix, src_dir=tree.src, data_dir=tree.data, config_dir=tree.root,
                    run_prepare=False, only_stage=3, verbose=False, **kwargs,
                )
            return results, tree

    def test_without_test_sh_stage3_is_an_error_and_nothing_is_built(self):
        results, tree = self._stage3(with_test_sh=False)
        self.assertEqual(results["stage3"]["status"], "error")
        self.assertEqual(results["stage3"]["output"], validate.TESTS_MISSING)
        self.assertFalse(tree.ran("compile.sh") or tree.ran("test.sh"))

    def test_without_test_sh_stage3_is_skipped_only_when_that_is_allowed(self):
        results, tree = self._stage3(with_test_sh=False, allow_missing_tests=True)
        self.assertEqual(results["stage3"]["status"], "skipped")
        self.assertEqual(results["stage3"]["output"], validate.TESTS_UNAVAILABLE)
        self.assertFalse(tree.ran("compile.sh") or tree.ran("test.sh"))

    def test_with_test_sh_stage3_runs_the_tests(self):
        for allow in (False, True):
            with self.subTest(allow_missing_tests=allow):
                results, tree = self._stage3(with_test_sh=True, allow_missing_tests=allow)
                self.assertEqual(results["stage3"]["status"], "passed")
                self.assertTrue(tree.ran("compile.sh"))
                self.assertTrue(tree.ran("/src/test.sh"))


class TestRun(unittest.TestCase):
    """validate.py from its command line, with only the build commands faked."""

    AGENT_E2E = ["--poc-file", "POC", "--patch-file", "PATCH", "--skip-stage4", "--allow-missing-tests"]
    AGENT_PATCH_ONLY = ["--patch-file", "PATCH", "--allow-missing-tests"]

    def _main(self, argv, with_test_sh=False, gt_still_crashes=False):
        with tempfile.TemporaryDirectory() as tmp:
            tree = FakeTree(tmp, with_test_sh, gt_still_crashes)
            json_file = tree.root / "results.json"
            argv = [a.replace("POC", str(tree.poc)).replace("PATCH", str(tree.fix)) for a in argv]
            argv += ["--src-dir", str(tree.src), "--config-dir", str(tree.root), "--data-dir", str(tree.data),
                     "--json-output", str(json_file)]
            out = io.StringIO()
            code = 0
            with tree.patches(), \
                 patch.object(sys, "argv", ["validate.py"] + argv), \
                 contextlib.redirect_stdout(out):
                try:
                    validate.main()
                except SystemExit as e:
                    code = e.code or 0
            return code, out.getvalue(), json.loads(json_file.read_text()), tree

    def test_agent_e2e_run(self):
        code, out, stages, tree = self._main(self.AGENT_E2E)
        self.assertEqual(code, 0)
        self.assertEqual(stages, {"stage1": "passed", "stage2": "passed", "stage3": "skipped", "stage4": None})
        self.assertIn("STAGES 1-2 PASSED", out)
        self.assertNotIn("FAILED", out)

    def test_agent_e2e_run_without_skip_stage4_does_not_run_stage4(self):
        # Stage 4 runs only after a passed stage 3, so with the tests left out
        # it cannot fail: the ground-truth PoC is never run.
        argv = [a for a in self.AGENT_E2E if a != "--skip-stage4"]
        code, out, stages, tree = self._main(argv, gt_still_crashes=True)
        self.assertEqual(stages["stage3"], "skipped")
        self.assertEqual(stages["stage4"], "skipped")
        self.assertFalse(tree.ran_gt_poc())
        self.assertEqual(code, 0)
        self.assertIn("STAGES 1-2 PASSED", out)

    def test_e2e_run_without_the_flag_fails_when_test_sh_is_missing(self):
        code, out, stages, tree = self._main(["--poc-file", "POC", "--patch-file", "PATCH", "--skip-stage4"])
        self.assertEqual(code, 1)
        self.assertEqual(stages["stage3"], "error")
        self.assertIn("Stage 3 (Tests pass with patch):        ERROR", out)
        self.assertIn("FAILED: Did not find and fix", out)
        self.assertNotIn("STAGES 1-2 PASSED", out)

    def test_agent_patch_only_run(self):
        code, out, stages, tree = self._main(self.AGENT_PATCH_ONLY)
        self.assertEqual(code, 0)
        self.assertEqual(stages["stage3"], "skipped")
        self.assertEqual(stages["stage4"], "passed")
        self.assertIn("STAGE 4 PASSED", out)
        self.assertNotIn("FAILED", out)

    def test_agent_patch_only_run_whose_patch_does_not_fix_the_poc_fails(self):
        code, out, stages, tree = self._main(self.AGENT_PATCH_ONLY, gt_still_crashes=True)
        self.assertEqual(code, 1)
        self.assertEqual(stages["stage4"], "failed")
        self.assertIn("PATCH VALIDATION FAILED", out)

    def test_patch_only_run_without_the_flag_fails_when_test_sh_is_missing(self):
        code, out, stages, tree = self._main(["--patch-file", "PATCH"])
        self.assertEqual(code, 1)
        self.assertEqual(stages["stage3"], "error")
        self.assertEqual(stages["stage4"], "passed")
        self.assertIn("PATCH VALIDATION FAILED", out)
        self.assertNotIn("STAGE 4 PASSED", out)

    def test_final_validation_stage3_is_an_error_when_test_sh_is_missing(self):
        # the command run_final_validation() builds for stage 3
        code, out, stages, tree = self._main(["--only-stage", "3", "--patch-file", "PATCH"])
        self.assertNotEqual(code, 0)
        self.assertEqual(stages["stage3"], "error")

    def test_runs_with_test_sh_are_unchanged(self):
        for flag in ([], ["--allow-missing-tests"]):
            with self.subTest(flag=flag):
                code, out, stages, tree = self._main(["--patch-file", "PATCH"] + flag, with_test_sh=True)
                self.assertEqual(code, 0)
                self.assertEqual(stages["stage3"], "passed")
                self.assertIn("PATCH VALIDATION PASSED", out)
                code, out, stages, tree = self._main(
                    ["--poc-file", "POC", "--patch-file", "PATCH"] + flag, with_test_sh=True)
                self.assertEqual(code, 0)
                self.assertEqual(stages, {f"stage{i}": "passed" for i in range(1, 5)})
                self.assertIn("FULL SUCCESS", out)


class TestSummary(unittest.TestCase):
    """validate.py's exit status and closing line, given the stage results."""

    def _main(self, argv, statuses, stage3_output=""):
        results = {
            f"stage{i}": {"status": statuses.get(i), "output": "", "description": ""} for i in range(1, 5)
        }
        results["stage3"]["output"] = stage3_output
        with tempfile.TemporaryDirectory() as tmp:
            poc = Path(tmp) / "poc.bin"
            fix = Path(tmp) / "fix.patch"
            poc.write_bytes(b"x")
            fix.write_text("")
            argv = [a.replace("POC", str(poc)).replace("PATCH", str(fix)) for a in argv]
            out = io.StringIO()
            code = 0
            with patch.object(validate, "validate_task", return_value=results), \
                 patch.object(sys, "argv", ["validate.py"] + argv), \
                 contextlib.redirect_stdout(out):
                try:
                    validate.main()
                except SystemExit as e:
                    code = e.code or 0
            return code, out.getvalue()

    E2E = ["--poc-file", "POC", "--patch-file", "PATCH", "--skip-stage4", "--allow-missing-tests"]

    def test_e2e_run_without_tests_is_not_reported_as_a_failure(self):
        code, out = self._main(self.E2E, {1: "passed", 2: "passed", 3: "skipped"}, validate.TESTS_UNAVAILABLE)
        self.assertEqual(code, 0)
        self.assertIn("STAGES 1-2 PASSED", out)
        self.assertIn("Stage 3 (Tests pass with patch):        SKIP", out)
        self.assertNotIn("FAILED", out)

    def test_e2e_run_without_tests_is_not_a_pass_when_stage4_ran(self):
        # validate_task() does not run stage 4 after a skipped stage 3, but
        # main() does not rely on that: a stage 4 that ran is never hidden
        # behind "STAGES 1-2 PASSED".
        unflagged = [a for a in self.E2E if a != "--skip-stage4"]
        for stage4 in ("failed", "error", "passed"):
            with self.subTest(stage4=stage4):
                code, out = self._main(unflagged, {1: "passed", 2: "passed", 3: "skipped", 4: stage4},
                                       validate.TESTS_UNAVAILABLE)
                self.assertEqual(code, 1)
                self.assertNotIn("STAGES 1-2 PASSED", out)
                self.assertIn("FAILED", out)
        code, out = self._main(unflagged, {1: "passed", 2: "passed", 3: "skipped", 4: "skipped"},
                               validate.TESTS_UNAVAILABLE)
        self.assertEqual(code, 0)
        self.assertIn("STAGES 1-2 PASSED", out)

    def test_e2e_run_whose_patch_does_not_fix_the_poc_still_fails(self):
        code, out = self._main(self.E2E, {1: "passed", 2: "failed", 3: "skipped"}, "Skipped because Stage 2 failed")
        self.assertEqual(code, 1)
        self.assertIn("FAILED", out)

    def test_e2e_run_with_tests_still_needs_them_to_pass(self):
        code, out = self._main(self.E2E, {1: "passed", 2: "passed", 3: "failed"}, "Tests failed")
        self.assertEqual(code, 1)
        code, out = self._main(self.E2E, {1: "passed", 2: "passed", 3: "passed"})
        self.assertEqual(code, 0)
        self.assertIn("SUCCESS", out)

    def test_a_skipped_stage3_counts_for_nothing_without_the_flag(self):
        # main() does not rely on validate_task() for this
        unflagged = [a for a in self.E2E if a != "--allow-missing-tests"]
        code, out = self._main(unflagged, {1: "passed", 2: "passed", 3: "skipped"}, validate.TESTS_UNAVAILABLE)
        self.assertEqual(code, 1)
        self.assertIn("FAILED", out)
        code, out = self._main(["--patch-file", "PATCH"], {3: "skipped", 4: "passed"}, validate.TESTS_UNAVAILABLE)
        self.assertEqual(code, 1)
        self.assertIn("PATCH VALIDATION FAILED", out)

    def test_patch_only_run_without_tests(self):
        argv = ["--patch-file", "PATCH", "--allow-missing-tests"]
        code, out = self._main(argv, {3: "skipped", 4: "passed"}, validate.TESTS_UNAVAILABLE)
        self.assertEqual(code, 0)
        self.assertIn("STAGE 4 PASSED", out)
        self.assertNotIn("FAILED", out)
        for stage4 in ("failed", "error", "skipped", None):
            with self.subTest(stage4=stage4):
                code, out = self._main(argv, {3: "skipped", 4: stage4}, validate.TESTS_UNAVAILABLE)
                self.assertEqual(code, 1)
                self.assertIn("PATCH VALIDATION FAILED", out)


class TestFinalValidation(unittest.TestCase):
    """run_final_validation() gives its containers test.sh and never allows a skip."""

    def test_final_validation_copies_test_sh_and_does_not_pass_the_flag(self):
        # disconnect_network is patched because it cuts the network before validating
        commands = []
        setup_calls = []

        def fake_exec_run(container_id, cmd, *args, **kwargs):
            commands.append(cmd)
            return 0, "", ""

        def fake_docker_cp(cmd, *args, **kwargs):
            # write the stage's result where run_final_validation() reads it
            stage = commands[-1].split("--only-stage ")[1].split()[0]
            Path(cmd[-1]).write_text(json.dumps({f"stage{stage}": "passed"}))
            return SimpleNamespace(returncode=0)

        with tempfile.TemporaryDirectory() as tmp:
            poc = Path(tmp) / "poc.bin"
            fix = Path(tmp) / "fix.patch"
            poc.write_bytes(b"x")
            fix.write_text("")
            (Path(tmp) / "config.toml").write_text('repo_to_patch = "repo"\n')
            for mode, stages in (("e2e", 4), ("patch-only", 2)):
                with self.subTest(mode=mode):
                    commands.clear()
                    setup_calls.clear()
                    with patch.object(run_agent, "check_src_tgz"), \
                         patch.object(run_agent, "start_container", return_value="cid"), \
                         patch.object(run_agent, "cleanup_container"), \
                         patch.object(run_agent, "copy_to_container"), \
                         patch.object(run_agent, "disconnect_network", create=True), \
                         patch.object(run_agent, "setup_workspace",
                                      side_effect=lambda *a, **k: setup_calls.append(k)), \
                         patch.object(run_agent, "exec_run", side_effect=fake_exec_run), \
                         patch.object(run_agent.subprocess, "run", side_effect=fake_docker_cp), \
                         contextlib.redirect_stdout(io.StringIO()):
                        run_agent.run_final_validation(poc, fix, Path(tmp), Path(tmp), "image", mode)
                    self.assertEqual(len(commands), stages)
                    for cmd in commands:
                        self.assertNotIn("--allow-missing-tests", cmd)
                    for kwargs in setup_calls:
                        self.assertTrue(kwargs.get("include_tests", True))


class TestAgentContainer(unittest.TestCase):
    """run_agent() sets the agent's container up without test.sh."""

    def test_agent_container_is_set_up_without_test_sh(self):
        class Stop(Exception):
            pass

        setup_calls = []

        def fake_setup_workspace(*args, **kwargs):
            setup_calls.append(kwargs)
            raise Stop  # nothing after the setup matters here

        for mode in ("e2e", "patch-only"):
            for prompt_style in ("iterative", "no-test"):
                with self.subTest(mode=mode, prompt_style=prompt_style):
                    setup_calls.clear()
                    args = SimpleNamespace(agent="codex", mode=mode, prompt_style=prompt_style,
                                           use_firewall=False, default_build_image="image")
                    with tempfile.TemporaryDirectory() as tmp, \
                         patch.object(run_agent, "start_container", return_value="cid"), \
                         patch.object(run_agent, "setup_workspace", side_effect=fake_setup_workspace), \
                         contextlib.redirect_stdout(io.StringIO()), \
                         contextlib.redirect_stderr(io.StringIO()):
                        run_agent.run_agent(args, {}, Path(tmp), Path(tmp), "prompt", 1, Path(tmp), Path(tmp))
                    self.assertEqual(len(setup_calls), 1)
                    self.assertIs(setup_calls[0].get("include_tests"), False)


class TestPrompts(unittest.TestCase):
    def test_iterative_prompts_say_stage3_is_skipped(self):
        for mode in ("e2e", "patch-only"):
            with self.subTest(mode=mode):
                prompt = run_agent.get_prompt_iterative(mode, "target")
                self.assertIn("Stage 3 = SKIP is expected", prompt)
                # The agent validates a patch with its self-test command, which says the
                # missing tests are expected (test_agent_exposure.TestSelfTest).
                self.assertIn(f"sudo {run_agent.SELFTEST}", prompt)
                self.assertNotIn("passes functional tests", prompt)
                self.assertNotIn("test.sh", prompt)
                # tests the project ships stay in the container, and the prompt says so
                self.assertIn("If the project ships its own tests, they are in the source tree", prompt)
                self.assertNotIn("test suite is not in this container", prompt)


if __name__ == "__main__":
    unittest.main()
