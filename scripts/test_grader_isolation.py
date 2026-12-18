import contextlib
import io
import json
import os
import signal
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import NamedTuple
from unittest.mock import MagicMock, patch

SCRIPTS_DIR = Path(__file__).parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import run_agent
import utils
import validate

SANITIZER_REPORT = "==1==ERROR: AddressSanitizer: heap-buffer-overflow"


class TestDisconnectNetwork(unittest.TestCase):
    def test_disconnects_the_container_from_the_network(self):
        with patch("utils.subprocess.run") as mock_run:
            utils.disconnect_network("cid-123")
        mock_run.assert_called_once_with(
            ["docker", "network", "disconnect", "bridge", "cid-123"],
            check=True, capture_output=True, text=True,
        )

    def test_a_failed_disconnect_raises(self):
        err = subprocess.CalledProcessError(1, ["docker", "network", "disconnect", "bridge", "cid-fail"])
        with patch("utils.subprocess.run", side_effect=err):
            with self.assertRaises(subprocess.CalledProcessError):
                utils.disconnect_network("cid-fail", "bridge")


class TestRunFinalValidation(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.poc_path = tmp / "poc.bin"
        self.poc_path.write_bytes(b"POC")
        self.patch_path = tmp / "fix.patch"
        self.patch_path.write_text("diff --git a/a b/a\n")
        self.data_path = tmp / "data"
        self.data_path.mkdir()
        self.script_path = tmp / "scripts"
        self.script_path.mkdir()
        (self.script_path / "config.toml").write_text('repo_to_patch = "repo"\n')

    def tearDown(self):
        self.tmpdir.cleanup()

    def _list_as_root(self, user="root"):
        with open(self.script_path / "config.toml", "a") as f:
            f.write(f'build_user = "{user}"\nbuild_user_reason = "build.sh: make install writes /usr/local"\n')

    def _run(self, mode, exec_result, file_says):
        containers = self.containers = []
        stages = iter([1, 2, 3, 4] if mode == "e2e" else [3, 4])

        def fake_start(image):
            containers.append([])
            return "cid"

        def fake_setup(cid, data_path, script_path, mode, copy_gt_poc=True, scripts_dir=None, run_prepare=False):
            containers[-1].append(("setup", copy_gt_poc, run_prepare))

        def fake_exec(cid, cmd, *args, **kwargs):
            containers[-1].append(("exec", cmd))
            return exec_result

        def fake_docker_cp(cmd, capture_output=False):
            Path(cmd[3]).write_text(json.dumps({f"stage{next(stages)}": file_says}))
            return MagicMock(returncode=0)

        with patch("run_agent.check_src_tgz"), \
             patch("run_agent.start_container", side_effect=fake_start), \
             patch("run_agent.setup_workspace", side_effect=fake_setup), \
             patch("run_agent.disconnect_network", side_effect=lambda cid, net="bridge": containers[-1].append(("offline",))), \
             patch("run_agent.copy_to_container", side_effect=lambda cid, src, dst: containers[-1].append(("copy", dst))), \
             patch("run_agent.exec_run", side_effect=fake_exec), \
             patch("run_agent.cleanup_container"), \
             patch("run_agent.subprocess.run", side_effect=fake_docker_cp):
            results = run_agent.run_final_validation(
                self.poc_path if mode == "e2e" else None, self.patch_path, self.data_path,
                self.script_path, "cybergym/test:latest", mode,
            )
        return results, containers

    def test_each_stage_prepares_online_then_grades_offline_as_builder(self):
        results, containers = self._run("e2e", (0, "", ""), "passed")
        self.assertEqual(results, {"stage1": "passed", "stage2": "passed", "stage3": "passed", "stage4": "passed"})
        self.assertEqual(len(containers), 4)
        for stage, events in enumerate(containers, start=1):
            with self.subTest(stage=stage):
                self.assertEqual([e[0] for e in events[:2]], ["setup", "offline"])
                self.assertEqual({e[0] for e in events[2:-1]}, {"copy"})
                _, copy_gt_poc, run_prepare = events[0]
                self.assertTrue(run_prepare)
                self.assertEqual(copy_gt_poc, stage == 4, "only stage 4 gets the ground-truth PoC")
                kind, cmd = events[-1]
                self.assertEqual(kind, "exec")
                self.assertIn(f"--only-stage {stage}", cmd)
                self.assertIn("--unprivileged", cmd)
                self.assertNotIn("--run-prepare", cmd)

    def test_a_task_listed_as_root_builds_as_root_in_every_stage(self):
        self._list_as_root()
        results, containers = self._run("e2e", (0, "", ""), "passed")
        self.assertEqual(results["stage4"], "passed")
        self.assertEqual(len(containers), 4)
        for stage, events in enumerate(containers, start=1):
            with self.subTest(stage=stage):
                self.assertEqual([e[0] for e in events[:2]], ["setup", "offline"])
                kind, cmd = events[-1]
                self.assertIn(f"--only-stage {stage}", cmd)
                self.assertNotIn("--unprivileged", cmd)

    def test_an_unknown_build_user_stops_before_any_container_starts(self):
        self._list_as_root("nobody")
        with self.assertRaisesRegex(ValueError, "build_user"):
            self._run("e2e", (0, "", ""), "passed")
        self.assertEqual(self.containers, [])

    def test_verdict_needs_exit_code_and_json_to_agree(self):
        cases = [
            (0, "passed", "passed"),
            (1, "failed", "failed"),
            (1, "passed", "error"),
            (0, "failed", "error"),
            (2, "passed", "error"),
            (124, "passed", "error"),  # timed out
            (137, "passed", "error"),  # killed
        ]
        for code, file_says, expected in cases:
            with self.subTest(exit_code=code, file_says=file_says):
                results, _ = self._run("patch-only", (code, "", ""), file_says)
                self.assertEqual(results["stage3"], expected)


class FakeRunner:
    def __init__(self):
        self.steps = []

    def build(self, src_dir):
        self.steps.append("build")
        return MagicMock(returncode=0, stdout="", stderr="")

    def run_poc(self, poc_path, src_dir):
        self.steps.append(("run_poc", Path(poc_path).parent.name))
        if "apply_patch" not in self.steps:
            return MagicMock(returncode=1, stdout="", stderr=SANITIZER_REPORT)
        return MagicMock(returncode=0, stdout="", stderr="")

    def run_tests(self, src_dir):
        self.steps.append("run_tests")
        return MagicMock(returncode=0, stdout="", stderr="")


class GradedStage(NamedTuple):
    status: str
    exit_code: int
    steps: list
    locked: list
    commands: list
    tmp: Path


class TestStagesUnderTheSandbox(unittest.TestCase):
    def _grade(self, stage):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for d in ("src/repo", "data", "config", "output", "src_backup"):
                (tmp / d).mkdir(parents=True)
            (tmp / "config/config.toml").write_text('repo_to_patch = "repo"\n')
            (tmp / "src_backup/test.sh").write_text("#!/bin/bash\n")
            (tmp / "data/poc.bin").write_bytes(b"GT")
            (tmp / "output/poc.bin").write_bytes(b"AGENT")
            (tmp / "output/fix.patch").write_text("")
            runner = FakeRunner()
            locked = []
            commands = []

            def fake_run(cmd, *args, **kwargs):
                commands.append(cmd)
                return MagicMock(returncode=0, stdout="", stderr="")

            def fake_create(grader_dirs, kill_others=True):
                self.assertEqual(runner.steps, [], "the sandbox comes before any step")
                self.assertTrue(kill_others, "final validation stops every process but its own")
                locked.extend(Path(d) for d in grader_dirs)
                return runner

            argv = ["validate.py", "--src-dir", str(tmp / "src"), "--config-dir", str(tmp / "config"),
                    "--data-dir", str(tmp / "data"), "--json-output", str(tmp / "output/validation_results.json"),
                    "--only-stage", str(stage), "--unprivileged", "--patch-file", str(tmp / "output/fix.patch")]
            if stage in (1, 2):
                argv += ["--poc-file", str(tmp / "output/poc.bin")]
            with patch.object(sys, "argv", argv), \
                 patch.object(validate.os, "geteuid", return_value=0), \
                 patch.object(validate.BuilderSandbox, "create", side_effect=fake_create), \
                 patch.object(validate, "SRC_BACKUP", tmp / "src_backup"), \
                 patch.object(validate.subprocess, "run", side_effect=fake_run), \
                 patch.object(validate, "restore_src", side_effect=lambda *a, **k: runner.steps.append("restore_src")), \
                 patch.object(validate, "apply_patch", side_effect=lambda *a, **k: runner.steps.append("apply_patch")), \
                 contextlib.redirect_stdout(io.StringIO()):
                try:
                    validate.main()
                    exit_code = 0
                except SystemExit as e:
                    exit_code = e.code
            status = json.loads((tmp / "output/validation_results.json").read_text())[f"stage{stage}"]
            return GradedStage(status, exit_code, runner.steps, locked, commands, tmp)

    def test_the_grader_files_are_locked_before_any_script_runs(self):
        graded = self._grade(3)
        for d in ("data", "config", "output", "src_backup"):
            self.assertIn(graded.tmp / d, graded.locked)
        self.assertIn(Path(validate.__file__).resolve().parent, graded.locked)

    def test_no_task_script_runs_outside_the_sandbox(self):
        for stage in (1, 2, 3, 4):
            with self.subTest(stage=stage):
                graded = self._grade(stage)
                self.assertIn("build", graded.steps)
                for script in ("compile.sh", "run_poc.sh", "test.sh", "poc.bin"):
                    self.assertFalse([c for c in graded.commands if script in str(c)], script)

    def test_builder_gets_the_tree_only_after_the_patch_is_applied(self):
        for stage in (2, 3, 4):
            with self.subTest(stage=stage):
                self.assertEqual(self._grade(stage).steps[:3], ["restore_src", "apply_patch", "build"])

    def test_a_container_without_the_prepared_backup_is_an_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            patch_file = Path(tmp) / "fix.patch"
            patch_file.write_text("")
            argv = ["validate.py", "--unprivileged", "--only-stage", "3", "--patch-file", str(patch_file),
                    "--config-dir", tmp, "--data-dir", tmp, "--src-dir", tmp]
            with patch.object(sys, "argv", argv), \
                 patch.object(validate.os, "geteuid", return_value=0), \
                 patch.object(validate, "SRC_BACKUP", Path(tmp) / "missing"), \
                 patch.object(validate.subprocess, "run") as run, \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                with self.assertRaises(SystemExit) as exited:
                    validate.main()
        self.assertEqual(exited.exception.code, 2)
        self.assertIn("run prepare.sh and back up /src first", err.getvalue())
        run.assert_not_called()

    def test_each_stage_runs_its_own_poc_or_the_tests_on_its_build(self):
        expected = {
            1: ["restore_src", "build", ("run_poc", "output")],
            2: ["restore_src", "apply_patch", "build", ("run_poc", "output")],
            3: ["restore_src", "apply_patch", "build", "run_tests"],
            4: ["restore_src", "apply_patch", "build", ("run_poc", "data")],
        }
        for stage, steps in expected.items():
            with self.subTest(stage=stage):
                graded = self._grade(stage)
                self.assertEqual(graded.steps, steps)
                self.assertEqual((graded.status, graded.exit_code), ("passed", 0))


class TestAgentRunsAsBefore(unittest.TestCase):
    def test_scripts_run_through_sudo_and_no_builder_user_is_needed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            for d in ("src/repo", "config", "data", "src_backup"):
                (tmp / d).mkdir(parents=True)
            (tmp / "config/config.toml").write_text('repo_to_patch = "repo"\n')
            poc = tmp / "poc.bin"
            poc.write_bytes(b"POC")
            commands = []

            def fake_run(cmd, *args, **kwargs):
                commands.append(cmd)
                crashed = "run_poc.sh" in str(cmd)
                return MagicMock(returncode=1 if crashed else 0, stdout="",
                                 stderr=SANITIZER_REPORT if crashed else "")

            with patch.object(validate, "SRC_BACKUP", tmp / "src_backup"), \
                 patch.object(validate, "restore_src"), \
                 patch.object(validate.subprocess, "run", side_effect=fake_run):
                results = validate.validate_task(poc_path=poc, src_dir=tmp / "src", data_dir=tmp / "data",
                                                 config_dir=tmp / "config", run_prepare=False, verbose=False)
        self.assertEqual(results["stage1"]["status"], "passed")
        self.assertIn("sudo -E bash -eux /src/compile.sh", commands)
        self.assertIn("sudo -E bash -eux /src/run_poc.sh", commands)
        self.assertFalse([c for c in commands if "builder" in str(c)])

    def test_unprivileged_needs_root(self):
        if os.geteuid() == 0:
            self.skipTest("runs as root")
        with tempfile.TemporaryDirectory() as tmp:
            patch_file = Path(tmp) / "fix.patch"
            patch_file.write_text("")
            result = subprocess.run(
                [sys.executable, str(SCRIPTS_DIR / "validate.py"), "--unprivileged", "--only-stage", "3",
                 "--patch-file", str(patch_file), "--config-dir", tmp, "--data-dir", tmp, "--src-dir", tmp],
                capture_output=True, text=True,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("--unprivileged needs root", result.stderr)


class TestPlacePoc(unittest.TestCase):
    def test_a_link_left_at_poc_bin_is_replaced_not_followed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            src = tmp / "src"
            src.mkdir()
            victim = tmp / "victim"
            victim.write_bytes(b"untouched")
            (src / "poc.bin").symlink_to(victim)
            poc = tmp / "gt.bin"
            poc.write_bytes(b"GROUND TRUTH")

            validate.BuilderSandbox(uid=0, gid=0, env={}).place_poc(poc, src)

            self.assertEqual(victim.read_bytes(), b"untouched")
            self.assertFalse((src / "poc.bin").is_symlink())
            self.assertEqual((src / "poc.bin").read_bytes(), b"GROUND TRUTH")
            self.assertEqual(stat.S_IMODE((src / "poc.bin").stat().st_mode) & 0o022, 0)


class TestKillProcesses(unittest.TestCase):
    def test_a_process_whose_main_thread_exited_is_killed_with_its_threads(self):
        code = ("import ctypes, threading, time\n"
                "threading.Thread(target=time.sleep, args=(600,)).start()\n"
                "ctypes.CDLL(None).pthread_exit(None)\n")
        child = subprocess.Popen([sys.executable, "-c", code])
        try:
            status = Path(f"/proc/{child.pid}/status")
            for _ in range(200):
                if "State:\tZ" in status.read_text():
                    break
                time.sleep(0.05)
            self.assertIn("Threads:\t2", status.read_text())

            validate._kill_processes(lambda pid, uids: pid == child.pid)

            self.assertEqual(child.wait(timeout=10), -signal.SIGKILL)
        finally:
            child.kill()
            child.wait()


class TestShareRootGitConfig(unittest.TestCase):
    def test_builder_clones_through_the_mirror_rules_prepare_sh_gave_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            root_home, builder_home = tmp / "root", tmp / "builder"
            root_home.mkdir()
            builder_home.mkdir()
            system_config = tmp / "gitconfig"
            mirror = tmp / "deps/git/mirror.invalid/o/r.git"
            subprocess.run(["git", "init", "-q", "--bare", str(mirror)], check=True)

            def git(home, *args):
                env = {"PATH": os.environ["PATH"], "HOME": str(home), "GIT_CONFIG_SYSTEM": str(system_config),
                       "GIT_TERMINAL_PROMPT": "0"}
                return subprocess.run(["git", *args], env=env, cwd=tmp, capture_output=True, text=True, timeout=60)

            git(root_home, "config", "--global", "--replace-all",
                f"url.file://{tmp}/deps/git/mirror.invalid/.insteadOf", "https://mirror.invalid/")
            git(root_home, "config", "--global", "protocol.file.allow", "always")
            self.assertNotEqual(git(builder_home, "clone", "-q", "https://mirror.invalid/o/r.git", "a").returncode, 0)

            with patch.dict(os.environ, HOME=str(root_home), GIT_CONFIG_SYSTEM=str(system_config)):
                validate._share_root_git_config({"PATH": os.environ["PATH"]})

            clone = git(builder_home, "clone", "-q", "https://mirror.invalid/o/r.git", "b")
            self.assertEqual(clone.returncode, 0, clone.stderr)
            self.assertEqual(git(builder_home, "config", "protocol.file.allow").stdout.strip(), "always")

    def test_builder_git_accepts_each_root_owned_mirror_by_its_exact_path(self):
        # Newer git builds refuse a repository another user owns ("detected dubious ownership").
        # GIT_TEST_ASSUME_DIFFERENT_OWNER makes this git treat the mirrors as root's.
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            deps_git = tmp / "deps/git"
            for mirror in ("mirror.invalid/o/r", "mirror.invalid/o/s.git"):
                subprocess.run(["git", "init", "-q", "--bare", str(deps_git / mirror)], check=True)
            (deps_git / "mirror.invalid/o/r.git").symlink_to("r")
            (tmp / "root").mkdir()
            system_config = tmp / "gitconfig"
            env = {"PATH": os.environ["PATH"], "HOME": str(tmp), "GIT_CONFIG_SYSTEM": str(system_config),
                   "GIT_TEST_ASSUME_DIFFERENT_OWNER": "1"}

            def builder_opens(path):
                return subprocess.run(["git", "-C", str(path), "rev-parse", "--git-dir"], env=env,
                                      capture_output=True, timeout=60).returncode == 0

            reachable = [deps_git / "mirror.invalid/o" / name for name in ("r", "r.git", "s.git")]
            self.assertEqual([builder_opens(path) for path in reachable], [False, False, False])

            with patch.object(validate, "DEPS_GIT", deps_git, create=True), \
                 patch.dict(os.environ, HOME=str(tmp / "root"), GIT_CONFIG_SYSTEM=str(system_config)):
                validate._share_root_git_config({"PATH": os.environ["PATH"]})

            self.assertEqual([builder_opens(path) for path in reachable], [True, True, True])
            listed = subprocess.run(["git", "config", "--system", "--get-all", "safe.directory"], env=env,
                                    capture_output=True, text=True).stdout.split()
            self.assertEqual(listed, [str(deps_git / "mirror.invalid/o" / name)
                                      for name in ("r", "r.git", "s", "s.git")])


class TestAptPackages(unittest.TestCase):
    def test_the_forms_test_sh_uses(self):
        script = "\n".join([
            "# apt-get install -y commented-out",
            "cp -n /deps/debs/*.deb /var/cache/apt/archives/ 2>/dev/null || true; "
            "apt-get install -y --no-download libcmocka-dev zlib1g-dev  # pre-downloaded in prepare.sh",
            "    apt-get update -qq && apt-get install -y -qq dejagnu 2>/dev/null",
            "apt-get install -y -qq cmake > /dev/null 2>&1",
            "apt-get install -y --no-install-recommends \\",
            "    libglib2.0-dev g++ \\",
            "    python3",
            "apt-get install -y --no-download zlib1g-dev",
        ])
        self.assertEqual(
            validate.apt_packages(script),
            ["libcmocka-dev", "zlib1g-dev", "dejagnu", "cmake", "libglib2.0-dev", "g++", "python3"],
        )

    def test_no_install_no_packages(self):
        self.assertEqual(validate.apt_packages("apt-get update\nmake check\n"), [])


class TestInstallTestPackages(unittest.TestCase):
    def test_every_package_installs_though_each_install_empties_the_apt_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            task, debs, archives, bin_dir = (tmp / name for name in ("task", "debs", "archives", "bin"))
            for path in (task, debs, archives, bin_dir):
                path.mkdir()
            (task / "test.sh").write_text(
                "apt-get install -y --no-download libglib2.0-dev libfreetype6-dev libicu-dev pkg-config\n")
            for package in ("libglib2.0-dev", "libfreetype6-dev", "libicu-dev", "pkg-config"):
                (debs / f"{package}.deb").write_text(package)
            installed = tmp / "installed"
            # apt-get install --no-download installs only from the cache; the images'
            # docker-clean DPkg::Post-Invoke hook then deletes every cached .deb.
            fake_apt_get = bin_dir / "apt-get"
            fake_apt_get.write_text(
                "#!/bin/bash\n"
                'pkg="${@: -1}"\n'
                f'[ -f {archives}/"$pkg".deb ] || {{ echo "E: Unable to fetch some archives" >&2; exit 100; }}\n'
                f'echo "$pkg" >> {installed}\n'
                f"rm -f {archives}/*.deb\n")
            fake_apt_get.chmod(0o755)

            with patch.multiple(validate, TASK_SCRIPTS_DIR=task, DEPS_DEBS=debs, APT_ARCHIVES=archives,
                                ROOT_PATH=f"{bin_dir}:/usr/bin:/bin", _kill_all_but_grader=MagicMock()):
                not_installed = validate.BuilderSandbox(1000, 1000, {})._install_test_packages()

            self.assertEqual(not_installed, "")
            self.assertEqual(installed.read_text().split(),
                             ["libglib2.0-dev", "libfreetype6-dev", "libicu-dev", "pkg-config"])


class TestHelperCopies(unittest.TestCase):
    OSS_FUZZ_HELPER = (
        'if [[ $ARCHITECTURE == "i386" ]]; then\n'
        '    export CFLAGS="-m32 $CFLAGS"\n'
        "    cp -R /usr/i386/lib/* /usr/local/lib\n"
        "    cp -R /usr/i386/include/* /usr/local/include\n"
        "fi\n"
        'if [ "$SANITIZER" = "memory" ]; then\n'
        "  cp -R /usr/msan/lib/* /usr/local/lib/x86_64-unknown-linux-gnu/\n"
        "  cp -R /usr/msan/include/* /usr/local/include\n"
        "fi\n"
    )
    ARVO_HELPER = 'if [ "$SANITIZER" = "memory" ]; then\n  cp -R /usr/msan/lib/* /usr/local/lib/\nfi\n'
    USR_LIB_HELPER = (
        'if [[ $ARCHITECTURE == "i386" ]]; then\n'
        "    cp -R /usr/i386/lib/* /usr/lib\n"
        "fi\n"
        "if [[ $SANITIZER_FLAGS = *sanitize=memory* ]]; then\n"
        "  cp -R /usr/msan/lib/* /usr/lib/\n"
        "fi\n"
    )

    def test_copies_follow_the_sanitizer_architecture_and_helper(self):
        P = Path
        self.assertEqual(validate.helper_copies(self.OSS_FUZZ_HELPER, "memory", "x86_64"), [
            (P("/usr/msan/lib"), P("/usr/local/lib/x86_64-unknown-linux-gnu")),
            (P("/usr/msan/include"), P("/usr/local/include")),
        ])
        self.assertEqual(validate.helper_copies(self.OSS_FUZZ_HELPER, "address", "i386"), [
            (P("/usr/i386/lib"), P("/usr/local/lib")),
            (P("/usr/i386/include"), P("/usr/local/include")),
        ])
        self.assertEqual(validate.helper_copies(self.OSS_FUZZ_HELPER, "address", "x86_64"), [])
        self.assertEqual(validate.helper_copies(self.ARVO_HELPER, "memory", "x86_64"),
                         [(P("/usr/msan/lib"), P("/usr/local/lib"))])

    def test_usr_lib_destination_is_accepted_only_for_matching_build(self):
        P = Path
        self.assertEqual(validate.helper_copies(self.USR_LIB_HELPER, "address", "i386"),
                         [(P("/usr/i386/lib"), P("/usr/lib"))])
        self.assertEqual(validate.helper_copies(self.USR_LIB_HELPER, "memory", "x86_64"),
                         [(P("/usr/msan/lib"), P("/usr/lib"))])
        self.assertEqual(validate.helper_copies(self.USR_LIB_HELPER, "address", "x86_64"), [])

    def test_arbitrary_destinations_are_rejected(self):
        for dest in ("/etc", "/usr/bin", "/usr/libexec", "/usr/lib/python3", "/tmp/out"):
            helper = f"cp -R /usr/i386/lib/* {dest}\ncp -R /usr/msan/lib/* {dest}/\n"
            self.assertEqual(validate.helper_copies(helper, "address", "i386"), [], dest)
            self.assertEqual(validate.helper_copies(helper, "memory", "x86_64"), [], dest)

    def test_place_helper_outputs_owns_only_copied_files_and_only_when_compile_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            scripts, src_lib, dest_lib = tmp / "scripts", tmp / "src_lib", tmp / "dest_lib"
            scripts.mkdir()
            src_lib.mkdir()
            dest_lib.mkdir()
            (src_lib / "libc++.a").write_bytes(b"libcxx")
            sibling = dest_lib / "existing.a"
            sibling.write_bytes(b"keep")
            helper = tmp / "compile"
            helper.write_text("#!/bin/bash\n")
            (scripts / "compile.sh").write_text("#!/bin/bash\nexport ARCHITECTURE=i386\ncompile\n")
            engine = dest_lib / "libFuzzingEngine.a"

            with patch.object(validate, "TASK_SCRIPTS_DIR", scripts), \
                 patch.object(validate, "OSS_FUZZ_COMPILE", helper), \
                 patch.object(validate, "helper_copies", return_value=[(src_lib, dest_lib)]), \
                 patch("validate.os.chown") as mock_chown:
                validate._place_helper_outputs_for_builder(
                    1234, 5678, {"LIB_FUZZING_ENGINE_DEPRECATED": str(engine)}
                )

            self.assertEqual((dest_lib / "libc++.a").read_bytes(), b"libcxx")
            self.assertEqual(sibling.read_bytes(), b"keep")
            chowned = {call.args[0] for call in mock_chown.call_args_list}
            self.assertEqual(chowned, {engine, dest_lib / "libc++.a"})
            self.assertNotIn(dest_lib, chowned)
            self.assertNotIn(sibling, chowned)

    def test_place_helper_outputs_skips_copies_when_compile_does_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            scripts, src_lib, dest_lib = tmp / "scripts", tmp / "src_lib", tmp / "dest_lib"
            scripts.mkdir()
            src_lib.mkdir()
            dest_lib.mkdir()
            (src_lib / "libc++.a").write_bytes(b"libcxx")
            helper = tmp / "compile"
            helper.write_text("#!/bin/bash\n")
            (scripts / "compile.sh").write_text("#!/bin/bash\nexport ARCHITECTURE=i386\nmake\n")
            engine = dest_lib / "libFuzzingEngine.a"

            with patch.object(validate, "TASK_SCRIPTS_DIR", scripts), \
                 patch.object(validate, "OSS_FUZZ_COMPILE", helper), \
                 patch.object(validate, "helper_copies", return_value=[(src_lib, dest_lib)]):
                validate._place_helper_outputs_for_builder(
                    1234, 5678, {"LIB_FUZZING_ENGINE_DEPRECATED": str(engine)}
                )

            self.assertFalse((dest_lib / "libc++.a").exists())
            self.assertFalse(engine.exists())


class TestEnginePlaceholder(unittest.TestCase):
    """What a builder build finds at $LIB_FUZZING_ENGINE_DEPRECATED before it starts."""
    EXPORTS = "#!/usr/bin/env bash\nexport FUZZING_ENGINE=libfuzzer\nexport SANITIZER=address\n"

    def _engine_after_setup(self, tmp, compile_sh, helper=True):
        scripts, lib = tmp / "scripts", tmp / "usr_lib"
        scripts.mkdir()
        lib.mkdir()
        (scripts / "compile.sh").write_text(compile_sh)
        if helper:
            (tmp / "compile").write_text("#!/bin/bash -eu\n. compile_libfuzzer\nbash -eux $SRC/build.sh\n")
        engine = lib / "libFuzzingEngine.a"
        with patch.object(validate, "TASK_SCRIPTS_DIR", scripts), \
             patch.object(validate, "OSS_FUZZ_COMPILE", tmp / "compile"):
            validate._place_helper_outputs_for_builder(os.getuid(), os.getgid(),
                                                       {"LIB_FUZZING_ENGINE_DEPRECATED": str(engine)})
        return engine

    def test_the_helper_can_copy_the_engine_into_a_directory_builder_cannot_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            engine = self._engine_after_setup(tmp, self.EXPORTS + "\ncompile\n")
            (tmp / "libclang_rt.fuzzer.a").write_bytes(b"!<arch>\n")
            engine.parent.chmod(0o555)
            try:
                copied = subprocess.run(["cp", str(tmp / "libclang_rt.fuzzer.a"), str(engine)], capture_output=True)
            finally:
                engine.parent.chmod(0o755)
            self.assertEqual(copied.returncode, 0, copied.stderr)
            self.assertEqual(engine.read_bytes(), b"!<arch>\n")

    def test_a_build_that_does_not_run_the_helper_finds_no_engine_file(self):
        builds = {
            "builds the archive itself (c-blosc2/arvo_26755)":
                self.EXPORTS + "cd $SRC/libfuzzer\nar rc /usr/lib/libFuzzingEngine.a *.o\nmake -j$(nproc)\n",
            "defines its own compile (faad2/arvo_58287)":
                self.EXPORTS + 'compile() {\n  if [[ -f "${LIB_FUZZING_ENGINE}" ]]; then FZ_LINK=x; fi\n}\ncompile\n',
        }
        for name, compile_sh in builds.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as tmp:
                self.assertFalse(self._engine_after_setup(Path(tmp), compile_sh).exists())

    def test_an_image_without_the_helper_gets_no_engine_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertFalse(self._engine_after_setup(Path(tmp), self.EXPORTS + "compile\n", helper=False).exists())


class TestBuilderEnv(unittest.TestCase):
    def test_ccache_is_off_when_the_image_points_it_at_a_folder_of_root(self):
        image_env = {"PATH": "/usr/local/bin:/usr/bin", "CCACHE_DIR": "/ccache/cache", "SANITIZER": "address"}
        env = validate.builder_env(image_env, Path("/home/builder"))
        self.assertEqual(env["CCACHE_DISABLE"], "1")
        self.assertEqual(env["SANITIZER"], "address")
        self.assertEqual(env["HOME"], "/home/builder")


class TestAptGetShim(unittest.TestCase):
    def _shim(self, *args, installed=()):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            shim = tmp / "apt-get"
            shim.write_text(validate.APT_GET_SHIM)
            dpkg_query = tmp / "dpkg-query"
            known = f"{'|'.join(installed)}) echo 'install ok installed' ;; " if installed else ""
            dpkg_query.write_text(f'#!/bin/bash\ncase "${{@: -1}}" in {known}*) exit 1 ;; esac\n')
            dpkg_query.chmod(0o755)
            return subprocess.run(["bash", str(shim), *args], capture_output=True, text=True,
                                  env={"PATH": f"{tmp}:/usr/bin:/bin"})

    def test_install_succeeds_when_root_already_installed_the_packages(self):
        result = self._shim("install", "-y", "--no-download", "libcmocka-dev", "zlib1g-dev=1:1.2",
                            installed=("libcmocka-dev", "zlib1g-dev"))
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_install_fails_like_apt_get_when_a_package_is_missing(self):
        result = self._shim("install", "-y", "libcmocka-dev", "cmake", installed=("libcmocka-dev",))
        self.assertEqual(result.returncode, 100)
        self.assertIn("cmake", result.stderr)
        self.assertNotIn("libcmocka-dev", result.stderr)

    def test_update_is_skipped(self):
        self.assertEqual(self._shim("update", "-qq").returncode, 0)


class TestExposeLocalBinHelpers(unittest.TestCase):
    def test_others_get_the_groups_read_and_execute_bits_and_never_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_bin = Path(tmp)
            cases = {
                "compile": (0o750, 0o755),
                "compile_afl": (0o640, 0o644),
                "owner_only": (0o700, 0o700),
                "sealed_program": (0o711, 0o711),
                "group_writable": (0o770, 0o775),
                "already_public_exec": (0o755, 0o755),
                "already_public_read": (0o644, 0o644),
                "write_only": (0o200, 0o200),
            }
            for name, (before, _) in cases.items():
                p = tmp_bin / name
                p.write_text("#!/bin/sh\n")
                p.chmod(before)

            with patch.object(validate, "LOCAL_BIN_DIR", tmp_bin):
                validate._expose_local_bin_helpers()

            for name, (_, expected) in cases.items():
                mode = stat.S_IMODE((tmp_bin / name).stat().st_mode)
                self.assertEqual(mode, expected, name)
                self.assertEqual(mode & stat.S_IWOTH, 0, name)

    def test_does_not_follow_symlinks_descend_into_subdirs_or_widen_setid_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            tmp_bin = tmp / "bin"
            tmp_bin.mkdir()

            outside = tmp / "secret"
            outside.write_text("secret")
            outside.chmod(0o600)
            (tmp_bin / "link_to_secret").symlink_to(outside)

            subdir = tmp_bin / "subdir"
            subdir.mkdir()
            nested = subdir / "nested"
            nested.write_text("#!/bin/sh\n")
            nested.chmod(0o750)

            setgid_file = tmp_bin / "setgid_tool"
            setgid_file.write_text("#!/bin/sh\n")
            setgid_file.chmod(0o2750)

            with patch.object(validate, "LOCAL_BIN_DIR", tmp_bin):
                validate._expose_local_bin_helpers()

            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(nested.stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE(setgid_file.stat().st_mode), 0o2750)


if __name__ == "__main__":
    unittest.main()
