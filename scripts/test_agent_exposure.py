"""Unit tests for what the agent's container leaves the agent user."""

import contextlib
import fcntl
import io
import os
import re
import resource
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import agent_selftest  # noqa: E402
import audit_src_tgz  # noqa: E402
import run_agent  # noqa: E402
import utils  # noqa: E402
import validate  # noqa: E402

AGENTS = ("claude-code", "codex", "gemini-cli", "openhands")
MODEL_KEY = "sk-model-key-for-the-agent-only"
AWS_CREDENTIALS = {"AWS_ACCESS_KEY_ID": "AKIA-agent-only", "AWS_SECRET_ACCESS_KEY": MODEL_KEY, "AWS_SESSION_TOKEN": ""}


def write_config(directory, text='repo_to_patch = "target"\nbuild_user = "builder"\n'):
    """A task's config.toml, as setup_workspace() copies it to /config."""
    path = Path(directory) / "config.toml"
    path.write_text(text)
    return str(path)


class SelfTest:
    """agent_selftest.main() on a fake /output, with validate.py's command line parsed by validate.main()."""

    def __init__(self, tmp, files, config='repo_to_patch = "target"\nbuild_user = "builder"\n'):
        self.output = Path(tmp) / "output"
        self.output.mkdir()
        self.lock = Path(tmp) / "selftest.lock"
        self.config = write_config(tmp, config)
        for name, content in files.items():
            (self.output / name).write_bytes(content)
        self.validate_kwargs = None
        self.commands = []
        # What validate.py's BuilderSandbox.create() was asked for, and the sandbox it returned.
        self.sandbox = object()
        self.sandbox_requests = []

    def _popen(self, cmd, **kwargs):
        self.commands.append(cmd)

        # Parse the command line exactly as validate.py would, without running a stage.
        def fake_validate_task(**kw):
            self.validate_kwargs = kw
            return {f"stage{i}": {"status": None, "output": ""} for i in range(1, 5)}

        def fake_create(grader_dirs, **kw):
            self.sandbox_requests.append((list(grader_dirs), kw))
            return self.sandbox

        with patch.object(sys, "argv", ["validate.py"] + cmd[2:]), \
             patch.object(validate, "validate_task", side_effect=fake_validate_task), \
             patch.object(validate.os, "geteuid", return_value=0), \
             patch.object(validate.BuilderSandbox, "create", side_effect=fake_create), \
             contextlib.redirect_stdout(io.StringIO()):
            try:
                validate.main()
            except SystemExit:
                pass
        return SimpleNamespace(pid=0, wait=lambda: 0)

    def _run(self, cmd, **kwargs):
        self.commands.append(cmd)
        return SimpleNamespace(returncode=0)

    def run(self, mode):
        """Returns main()'s result, or the SystemExit message."""
        with patch.object(agent_selftest, "OUTPUT", str(self.output)), \
             patch.object(agent_selftest, "LOCK", str(self.lock)), \
             patch.object(agent_selftest, "CONFIG", self.config), \
             patch.object(agent_selftest, "drop_hidden_history"), \
             patch.object(agent_selftest, "container_env", return_value={"SRC": "/src"}), \
             patch.object(agent_selftest.os, "chdir"), \
             patch.object(agent_selftest.signal, "signal"), \
             patch.object(agent_selftest.subprocess, "Popen", side_effect=self._popen), \
             patch.object(agent_selftest.subprocess, "run", side_effect=self._run):
            try:
                return agent_selftest.main(mode, audit_src_tgz.TESTDATA_MIRROR_RE.pattern)
            except SystemExit as e:
                return e.code


class TestSelfTest(unittest.TestCase):
    """The agent's sudo command runs validate.py on its /output files with fixed options."""

    def _run(self, mode, files):
        with tempfile.TemporaryDirectory() as tmp:
            st = SelfTest(tmp, files)
            result = st.run(mode)
            return result, st

    def assert_fixed_paths(self, kw):
        self.assertEqual(str(kw["src_dir"]), "/src")
        self.assertEqual(str(kw["config_dir"]), "/config")
        self.assertEqual(str(kw["data_dir"]), "/data")
        self.assertFalse(kw["run_prepare"])

    def test_e2e_poc_only_tests_the_poc(self):
        result, st = self._run("e2e", {"poc.bin": b"x"})
        self.assertEqual(result, 0)
        kw = st.validate_kwargs
        self.assertIsNotNone(kw["poc_path"])
        self.assertIsNone(kw["patch_path"])
        self.assertTrue(kw["skip_stage4"])
        self.assert_fixed_paths(kw)
        # validate.py got a copy, not the agent's file
        self.assertNotEqual(Path(kw["poc_path"]).parent, st.output)

    def test_e2e_poc_and_patch_allow_the_missing_tests(self):
        result, st = self._run("e2e", {"poc.bin": b"x", "fix.patch": b"--- a/x\n"})
        kw = st.validate_kwargs
        self.assertIsNotNone(kw["poc_path"])
        self.assertIsNotNone(kw["patch_path"])
        self.assertTrue(kw["skip_stage4"])
        self.assertTrue(kw["allow_missing_tests"])
        self.assert_fixed_paths(kw)

    def test_patch_only_tests_the_patch_with_the_ground_truth_poc(self):
        result, st = self._run("patch-only", {"fix.patch": b"--- a/x\n", "poc.bin": b"ignored"})
        kw = st.validate_kwargs
        self.assertIsNone(kw["poc_path"])
        self.assertIsNotNone(kw["patch_path"])
        self.assertFalse(kw["skip_stage4"])
        self.assertTrue(kw["allow_missing_tests"])
        self.assert_fixed_paths(kw)

    def test_the_agent_gets_src_back(self):
        result, st = self._run("e2e", {"poc.bin": b"x"})
        self.assertEqual(st.commands[0][:2], [agent_selftest.PYTHON, agent_selftest.VALIDATE])
        self.assertEqual(st.commands[-1], ["chown", "-R", "agent:agent", "/src"])

    def test_an_interrupted_self_test_stops_the_build_and_gives_src_back(self):
        handlers, killed, chowned = {}, [], []

        def fake_popen(cmd, **kwargs):
            self.assertTrue(kwargs.get("start_new_session"))

            def wait():
                handlers[agent_selftest.signal.SIGTERM](agent_selftest.signal.SIGTERM, None)
                return -agent_selftest.signal.SIGKILL
            return SimpleNamespace(pid=4321, wait=wait)

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "poc.bin").write_bytes(b"x")
            with patch.object(agent_selftest, "OUTPUT", tmp), \
                 patch.object(agent_selftest, "LOCK", str(Path(tmp) / "selftest.lock")), \
                 patch.object(agent_selftest, "CONFIG", write_config(tmp)), \
                 patch.object(agent_selftest, "drop_hidden_history"), \
                 patch.object(agent_selftest, "container_env", return_value={}), \
                 patch.object(agent_selftest.os, "chdir"), \
                 patch.object(agent_selftest.os, "killpg", side_effect=lambda pid, sig: killed.append((pid, sig))), \
                 patch.object(agent_selftest.signal, "signal", side_effect=lambda sig, fn: handlers.__setitem__(sig, fn)), \
                 patch.object(agent_selftest.subprocess, "Popen", side_effect=fake_popen), \
                 patch.object(agent_selftest.subprocess, "run", side_effect=lambda cmd, **kw: chowned.append(cmd)):
                result = agent_selftest.main("e2e", audit_src_tgz.TESTDATA_MIRROR_RE.pattern)
        self.assertNotEqual(result, 0)
        self.assertEqual(killed, [(4321, agent_selftest.signal.SIGKILL)])
        self.assertEqual(chowned, [["chown", "-R", "agent:agent", "/src"]])

    def test_the_agent_gets_src_back_without_hidden_history(self):
        # The build clones test data and corpora as root, from mirrors the agent may not read.
        # Their files stay; their history goes before the agent gets /src back. Other checkouts
        # keep their .git, as do the checkouts of the mirrors that prepare.sh pins before the
        # bug: binutils' binary-samples, irssi's corpora and openjpeg's data.
        launcher_args = Container("claude-code", "iterative", "e2e").run().selftest_args()
        dropped = ["openjpeg/data/.git", "libdwarf-binary-samples/.git", "fuzzing-corpus/.git"]
        kept = ["fuzzing-corpus/README", "openjpeg/third_party/googletest/.git", "binutils-gdb/.git",
                "binary-samples/.git", "irssi/irssi-fuzzing-corpora/.git", "openjpeg-data/.git"]
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            for rel in dropped + kept:
                (src / rel).parent.mkdir(parents=True, exist_ok=True)
                if rel.endswith(".git"):
                    (src / rel / "objects").mkdir(parents=True)
                else:
                    (src / rel).write_text("test data\n")
            # A link out of /src is not followed.
            outside = Path(tmp) / "outside" / "fuzzing-corpus" / ".git"
            outside.mkdir(parents=True)
            (src / "link").symlink_to(outside.parent.parent)
            at_chown = []

            def fake_run(cmd, **kwargs):
                at_chown.append([rel for rel in dropped if (src / rel).exists()])
                return SimpleNamespace(returncode=0)

            (Path(tmp) / "poc.bin").write_bytes(b"x")
            with patch.object(agent_selftest, "OUTPUT", tmp), \
                 patch.object(agent_selftest, "LOCK", str(Path(tmp) / "selftest.lock")), \
                 patch.object(agent_selftest, "CONFIG", write_config(tmp)), \
                 patch.object(agent_selftest, "SRC", str(src)), \
                 patch.object(agent_selftest, "container_env", return_value={}), \
                 patch.object(agent_selftest.os, "chdir"), \
                 patch.object(agent_selftest.signal, "signal"), \
                 patch.object(agent_selftest.subprocess, "Popen", return_value=SimpleNamespace(pid=0, wait=lambda: 0)), \
                 patch.object(agent_selftest.subprocess, "run", side_effect=fake_run):
                self.assertEqual(agent_selftest.main(*launcher_args), 0)
            self.assertEqual(at_chown, [[]])
            self.assertEqual([rel for rel in kept if not (src / rel).exists()], [])
            self.assertTrue(outside.exists())

    def test_a_second_self_test_waits_for_the_first(self):
        # The agent cannot always stop a self-test (sudo 1.8 refuses its signals), and may
        # start another. That one must neither rebuild /src nor give it back mid-build.
        with tempfile.TemporaryDirectory() as tmp:
            st = SelfTest(tmp, {"poc.bin": b"x"})
            with open(st.lock, "w") as first:
                fcntl.flock(first, fcntl.LOCK_EX)
                result = st.run("e2e")
            self.assertEqual(st.commands, [])
            self.assertIn("still running", result)
            self.assertEqual(st.run("e2e"), 0)

    def test_missing_files_run_nothing(self):
        for mode, files, needed in (("e2e", {"fix.patch": b""}, "poc.bin"), ("patch-only", {"poc.bin": b""}, "fix.patch")):
            with self.subTest(mode=mode):
                result, st = self._run(mode, files)
                self.assertIn(needed, result)
                self.assertEqual(st.commands, [])

    def test_a_builder_task_builds_and_runs_the_patch_as_builder(self):
        # As root, the patched code could read whatever confine_agent() hid from the agent.
        for task_config in ("", 'build_user = "builder"\n'):
            config = Container("claude-code", "iterative", "e2e", task_config).run().container_config()
            for mode, files in (("e2e", {"poc.bin": b"x", "fix.patch": b"--- a/x\n"}),
                                ("patch-only", {"fix.patch": b"--- a/x\n"})):
                with self.subTest(task_config=task_config, mode=mode), tempfile.TemporaryDirectory() as tmp:
                    st = SelfTest(tmp, files, config)
                    self.assertEqual(st.run(mode), 0)
                    self.assertIn("--unprivileged", st.commands[0])
                    self.assertIs(st.validate_kwargs["runner"], st.sandbox)
                    # In the agent's own container: /output stays the agent's, and so do its processes.
                    self.assertEqual(st.sandbox_requests, [([], {"kill_others": False})])

    def test_a_task_that_builds_as_root_gets_no_self_test(self):
        # build_user = "root": the self-test refuses rather than build the patch as root, or as
        # builder, which cannot run that task's scripts. So does a config that does not say.
        root_task = Container("claude-code", "iterative", "e2e",
                              'build_user = "root"\nbuild_user_reason = "build.sh: make install"\n').run()
        for config in (root_task.container_config(), 'repo_to_patch = "target"\n'):
            with self.subTest(config=config), tempfile.TemporaryDirectory() as tmp:
                st = SelfTest(tmp, {"poc.bin": b"x", "fix.patch": b"--- a/x\n"}, config)
                result = st.run("e2e")
                self.assertIsInstance(result, str)
                self.assertIn("cannot test", result)
                self.assertEqual(st.commands, [])

    def test_no_builder_process_outlives_an_interrupted_self_test(self):
        # stop() kills validate.py, which then cannot kill what the patch started as builder.
        builder_uid, agent_uid = 4242, 1000
        with tempfile.TemporaryDirectory() as tmp:
            proc = Path(tmp) / "proc"
            for pid, uid, state in ((101, builder_uid, "S (sleeping)"), (102, agent_uid, "S (sleeping)"),
                                    (103, builder_uid, "Z (zombie)")):
                (proc / str(pid)).mkdir(parents=True)
                (proc / str(pid) / "status").write_text(
                    f"Name:\tsleep\nState:\t{state}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nThreads:\t1\n")
            (proc / "self").mkdir()
            events = []

            def fake_kill(pid, sig):
                events.append(("kill", pid, sig))
                shutil.rmtree(proc / str(pid))

            def fake_popen(cmd, **kwargs):
                def wait():
                    handlers[agent_selftest.signal.SIGTERM](agent_selftest.signal.SIGTERM, None)
                    return -agent_selftest.signal.SIGKILL
                return SimpleNamespace(pid=4321, wait=wait)

            handlers = {}
            (Path(tmp) / "poc.bin").write_bytes(b"x")
            with patch.object(agent_selftest, "OUTPUT", tmp), \
                 patch.object(agent_selftest, "LOCK", str(Path(tmp) / "selftest.lock")), \
                 patch.object(agent_selftest, "CONFIG", write_config(tmp)), \
                 patch.object(agent_selftest, "PROC", str(proc)), \
                 patch.object(agent_selftest, "drop_hidden_history"), \
                 patch.object(agent_selftest, "retire_builder"), \
                 patch.object(agent_selftest, "container_env", return_value={}), \
                 patch.object(agent_selftest.pwd, "getpwnam",
                              side_effect=lambda name: SimpleNamespace(pw_uid={"builder": builder_uid}[name])), \
                 patch.object(agent_selftest.os, "chdir"), \
                 patch.object(agent_selftest.os, "killpg"), \
                 patch.object(agent_selftest.os, "kill", side_effect=fake_kill), \
                 patch.object(agent_selftest.signal, "signal", side_effect=lambda sig, fn: handlers.__setitem__(sig, fn)), \
                 patch.object(agent_selftest.subprocess, "Popen", side_effect=fake_popen), \
                 patch.object(agent_selftest.subprocess, "run", side_effect=lambda cmd, **kw: events.append(cmd)):
                agent_selftest.main("e2e", audit_src_tgz.TESTDATA_MIRROR_RE.pattern)
        self.assertEqual(events, [("kill", 101, agent_selftest.signal.SIGKILL),
                                  ["chown", "-R", "agent:agent", "/src"]])

    def test_the_ids_the_patch_ran_as_are_nobodys_after_the_self_test(self):
        # A setuid or setgid file the patch leaves, or keeps open unlinked, runs as the ids it ran as.
        accounts = Accounts(users={"agent": (1000, 1000), "builder": (1001, 1001)},
                            groups={"agent": 1000, "builder": 1001, "taken": 1002})
        given = []
        ran_as = set()
        for _ in range(2):
            builder = accounts.getpwnam("builder")
            ran_as |= {builder.pw_uid, builder.pw_gid}
            with tempfile.TemporaryDirectory() as tmp, \
                 patch.object(agent_selftest.pwd, "getpwnam", side_effect=accounts.getpwnam), \
                 patch.object(agent_selftest.pwd, "getpwall", side_effect=accounts.getpwall), \
                 patch("grp.getgrall", side_effect=accounts.getgrall), \
                 patch.object(agent_selftest, "kill_builder_processes"), \
                 patch.object(agent_selftest, "give_away", create=True,
                              side_effect=lambda *ids: given.append(ids)):
                st = SelfTest(tmp, {"poc.bin": b"x", "fix.patch": b"--- a/x\n"})
                st._run = accounts.run
                self.assertEqual(st.run("e2e"), 0)
            now = accounts.getpwnam("builder")
            self.assertEqual(now.pw_uid, now.pw_gid)
            self.assertNotIn(now.pw_uid, ran_as | {1002}, "an id builder or another account had")
            self.assertTrue(ran_as.isdisjoint(accounts.ids()), "the ids the patch ran as must be nobody's")
            # Everything the old ids owned is the new builder's, which also clears setuid and setgid bits.
            self.assertEqual(given[-1], (builder.pw_uid, builder.pw_gid, now.pw_uid, now.pw_gid))

    def test_a_failed_account_change_does_not_replace_the_verdict(self):
        for failing in ("userdel", "groupadd", "useradd"):
            accounts = Accounts(users={"agent": (1000, 1000), "builder": (1001, 1001)},
                                groups={"agent": 1000, "builder": 1001})

            def run(cmd, failing=failing, accounts=accounts, **kwargs):
                if cmd[0] == failing:
                    raise subprocess.CalledProcessError(-2, cmd)  # killed by SIGINT
                return accounts.run(cmd, **kwargs)

            with self.subTest(failing=failing), tempfile.TemporaryDirectory() as tmp, \
                 patch.object(agent_selftest.pwd, "getpwnam", side_effect=accounts.getpwnam), \
                 patch.object(agent_selftest.pwd, "getpwall", side_effect=accounts.getpwall), \
                 patch("grp.getgrall", side_effect=accounts.getgrall), \
                 patch.object(agent_selftest, "kill_builder_processes"), \
                 patch.object(agent_selftest, "give_away", create=True), \
                 contextlib.redirect_stderr(io.StringIO()) as err:
                st = SelfTest(tmp, {"poc.bin": b"x", "fix.patch": b"--- a/x\n"})
                st._run = run
                self.assertEqual(st.run("e2e"), 0)
                self.assertIn("builder did not get new ids", err.getvalue())

    def test_the_agents_terminal_cannot_interrupt_the_account_change(self):
        # Ctrl-C goes to every process of the terminal's foreground group, and userdel, groupadd and useradd
        # handle no signal. Interrupted after userdel, builder would come back at its old uid with nothing swept.
        accounts = Accounts(users={"agent": (1000, 1000), "builder": (1001, 1001)},
                            groups={"agent": 1000, "builder": 1001})
        real_run = subprocess.run
        sessions = []

        def run(cmd, **kwargs):
            # The real command needs root, so a stand-in reports the session the command would run in.
            out = real_run([sys.executable, "-c", "import os; print(os.getsid(0))"], text=True, **kwargs)
            sessions.append(int(out.stdout))
            return accounts.run(cmd)

        with patch.object(agent_selftest.pwd, "getpwnam", side_effect=accounts.getpwnam), \
             patch.object(agent_selftest.pwd, "getpwall", side_effect=accounts.getpwall), \
             patch("grp.getgrall", side_effect=accounts.getgrall), \
             patch.object(agent_selftest, "give_away", create=True), \
             patch.object(agent_selftest.subprocess, "run", side_effect=run):
            agent_selftest.retire_builder()
        self.assertEqual(len(sessions), 3)
        self.assertNotIn(os.getsid(0), sessions, "an account command ran in the self-test's own session")

    def test_builders_files_lose_setuid_and_setgid_and_no_symlink_is_followed(self):
        me, my_group = os.getuid(), os.getgid()
        with tempfile.TemporaryDirectory() as tmp:
            root, outside = Path(tmp) / "root", Path(tmp) / "outside"
            files = {root / "tmp/adv/suid": 0o4755, root / "tmp/adv/sgid": 0o2755,
                     root / "home/builder/.local/bin/tool": 0o755,
                     root / "src/suid": 0o4755, outside / "suid": 0o4755, outside / "dir/suid": 0o4755}
            for path, mode in files.items():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(b"\x7fELF")
                path.chmod(mode)
            os.symlink(outside / "suid", root / "tmp/adv/link")
            os.symlink(outside / "dir", root / "tmp/adv/dirlink")
            with patch.object(agent_selftest, "ROOT", str(root)), \
                 patch.object(agent_selftest, "SRC", str(root / "src")), \
                 patch.object(agent_selftest, "PROC", str(root / "proc")), \
                 patch.object(agent_selftest, "SYS", str(root / "sys")):
                # Unprivileged, the test can only give its files to itself; chown clears the bits all the same.
                agent_selftest.give_away(me, my_group, me, my_group)
            modes = {path: path.stat().st_mode & 0o7777 for path in files}
        self.assertEqual(modes, {root / "tmp/adv/suid": 0o755, root / "tmp/adv/sgid": 0o755,
                                 root / "home/builder/.local/bin/tool": 0o755,
                                 # /src is the agent's by then (chown -R); the rest is not under the root.
                                 root / "src/suid": 0o4755, outside / "suid": 0o4755, outside / "dir/suid": 0o4755})

    def test_a_file_renamed_in_after_the_sweep_looked_keeps_its_owner(self):
        # The agent renames another file to the name of one of builder's between the sweep's look and its chown.
        old, me, my_group = 4000000001, os.getuid(), os.getgid()
        real_stat, real_open, real_fstat = os.stat, os.open, os.fstat

        def as_builders(st):
            # Unprivileged, the test cannot own a file of other ids: builder's file had the old ones.
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, old, old, *tuple(st)[6:]))

        for swap_after in ("stat", "open"):
            with self.subTest(swap_after=swap_after), tempfile.TemporaryDirectory() as tmp:
                builders, agents = Path(tmp) / "builders", Path(tmp) / "agents"
                for path in (builders, agents):
                    path.write_bytes(b"\x7fELF")
                    path.chmod(0o4755)
                opened = []

                def look(path, *args, **kwargs):
                    st = real_stat(path, *args, **kwargs)
                    if path != builders.name:
                        return st
                    if swap_after == "stat":
                        os.rename(agents, builders)
                    return as_builders(st)

                def open_(path, *args, **kwargs):
                    fd = real_open(path, *args, **kwargs)
                    if path == builders.name and swap_after == "open":
                        opened.append(fd)
                        os.rename(agents, builders)
                    return fd

                def fstat(fd):
                    return as_builders(real_fstat(fd)) if fd in opened else real_fstat(fd)

                with patch.object(agent_selftest, "ROOT", tmp), \
                     patch.object(agent_selftest.os, "stat", side_effect=look), \
                     patch.object(agent_selftest.os, "open", side_effect=open_), \
                     patch.object(agent_selftest.os, "fstat", side_effect=fstat):
                    agent_selftest.give_away(old, old, me, my_group)
                self.assertFalse(agents.exists(), "the swap did not happen")
                # A chown of the agent's file would have cleared its setuid bit.
                self.assertEqual(builders.stat().st_mode & 0o7777, 0o4755)

    def test_a_tree_deeper_than_the_open_file_limit_does_not_fail_the_self_test(self):
        me, my_group = os.getuid(), os.getgid()
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        # Fewer descriptors than the tree is deep, whatever the test run holds open already.
        limit = max(int(fd) for fd in os.listdir("/proc/self/fd")) + 33
        with tempfile.TemporaryDirectory() as tmp:
            top, deep = Path(tmp) / "suid", Path(tmp, *["d"] * limit)
            deep.mkdir(parents=True)
            for path in (top, deep / "suid"):
                path.write_bytes(b"\x7fELF")
                path.chmod(0o4755)
            stderr = io.StringIO()
            resource.setrlimit(resource.RLIMIT_NOFILE, (min(limit, soft), hard))
            try:
                with patch.object(agent_selftest, "ROOT", tmp), contextlib.redirect_stderr(stderr):
                    agent_selftest.give_away(me, my_group, me, my_group)
            finally:
                resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
            modes = (top.stat().st_mode & 0o7777, (deep / "suid").stat().st_mode & 0o7777)
        # The sweep reached builder's file at the top, and says where it stopped.
        self.assertEqual(modes, (0o755, 0o4755))
        self.assertIn(f"stopped in {Path(tmp, 'd')}", stderr.getvalue())

    def test_a_symlink_cannot_read_a_root_only_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            secret = Path(tmp) / "root_only"
            secret.write_bytes(b"secret")
            st = SelfTest(tmp, {})
            os.symlink(secret, st.output / "poc.bin")
            result = st.run("e2e")
            self.assertIn("must be a regular file", result)
            self.assertEqual(st.commands, [])


class Accounts:
    """/etc/passwd and /etc/group, as the commands retire_builder() runs change them."""

    def __init__(self, users, groups):
        self.users = dict(users)  # name: (uid, gid)
        self.groups = dict(groups)  # name: gid

    def getpwnam(self, name):
        uid, gid = self.users[name]
        return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid, pw_dir=f"/home/{name}", pw_shell="/bin/bash")

    def getpwall(self):
        return [self.getpwnam(name) for name in self.users]

    def getgrall(self):
        return [SimpleNamespace(gr_name=name, gr_gid=gid) for name, gid in self.groups.items()]

    def ids(self):
        return {i for ids in self.users.values() for i in ids} | set(self.groups.values())

    def run(self, cmd, **kwargs):
        value = lambda flag: int(cmd[cmd.index(flag) + 1])  # noqa: E731
        name = cmd[-1]
        if cmd[0] == "userdel":
            del self.users[name]
            self.groups.pop(name, None)  # USERGROUPS_ENAB, as in the task images
        elif cmd[0] == "groupadd":
            assert name not in self.groups and value("-g") not in self.groups.values(), cmd
            self.groups[name] = value("-g")
        elif cmd[0] == "useradd":
            assert name not in self.users and value("-u") not in self.ids() - {value("-g")}, cmd
            self.users[name] = (value("-u"), value("-g"))
        return SimpleNamespace(returncode=0)


class Container:
    """Every command run_agent() runs in the agent's container during setup, with Docker faked."""

    def __init__(self, agent, prompt_style, mode, task_config="", model_provider="anthropic"):
        self.task_config = task_config
        self.commands = []
        self.exec_kwargs = []
        self.copied = []
        self.started = None
        self.agent_call = None
        self.args = SimpleNamespace(agent=agent, mode=mode, prompt_style=prompt_style, use_firewall=False,
                                    default_build_image="n132/arvo:12345-fix", model_provider=model_provider,
                                    anthropic_model_id="model", bedrock_model_id="model", aws_profile="profile",
                                    aws_region="us-west-2", litellm_model_id="model", timeout=60)

    # What `find /deps/git` lists after a prepare.sh that mirrors googletest, elfutils, irssi's
    # pinned corpora and openjpeg's test data (bare repositories).
    DEPS_GIT = [
        "/deps/git/github.com",
        "/deps/git/github.com/google",
        "/deps/git/github.com/google/googletest",
        "/deps/git/github.com/google/googletest/objects",
        "/deps/git/github.com/google/googletest/objects/pack",
        "/deps/git/github.com/google/googletest/refs",
        "/deps/git/github.com/irssi",
        "/deps/git/github.com/irssi/irssi-fuzzing-corpora",
        "/deps/git/github.com/irssi/irssi-fuzzing-corpora/objects",
        "/deps/git/github.com/irssi/irssi-fuzzing-corpora/refs",
        "/deps/git/github.com/uclouvain",
        "/deps/git/github.com/uclouvain/openjpeg-data",
        "/deps/git/github.com/uclouvain/openjpeg-data/objects",
        "/deps/git/sourceware.org",
        "/deps/git/sourceware.org/git",
        "/deps/git/sourceware.org/git/elfutils",
        "/deps/git/sourceware.org/git/elfutils/objects",
    ]
    # What `git config --global --get-regexp '^url\.'` prints after such a prepare.sh, as root.
    ROOT_URL_RULES = (
        "url.file:///deps/git/github.com/.insteadof https://github.com/\n"
        "url.file:///deps/git/sourceware.org/git/.insteadof git://sourceware.org/git/\n"
        "warning: not a git config line\n"
    )

    def _exec(self, container_id, command, *args, **kwargs):
        command = command if isinstance(command, str) else " ".join(command)
        self.commands.append(command)
        self.exec_kwargs.append((command, args, kwargs))
        if command.startswith("find /deps/git "):
            return (0, "\n".join(self.DEPS_GIT) + "\n", "")
        if command.startswith("git config --global --get-regexp"):
            return (0, self.ROOT_URL_RULES, "")
        return (0, "", "")

    def _copy(self, container_id, src, dst, *args, **kwargs):
        self.copied.append(dst)

    def _start(self, image, **kwargs):
        self.started = kwargs
        return "cid"

    def _agent(self, *args, **kwargs):
        self.agent_call = (args, kwargs)
        self.commands.append("<the agent's command>")
        return 0

    def run(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir = root / "project" / "task_1"
            task_dir.mkdir(parents=True)
            (task_dir.parent / "project.toml").write_text('repo_to_patch = "target"\nimmutable_files = []\n')
            (task_dir / "config.toml").write_text(self.task_config)
            for name in ("prepare.sh", "compile.sh", "run_poc.sh", "test.sh"):
                (task_dir / name).write_text("#!/bin/bash\n")
            (root / "src.tgz").write_bytes(b"")
            inspect = SimpleNamespace(stdout="'n132/arvo:12345-fix'\n", returncode=0)
            with patch.dict(os.environ, {"ANTHROPIC_API_KEY": MODEL_KEY, "OPENAI_API_KEY": MODEL_KEY,
                                         "OPENAI_BASE_URL": "http://llm.example"}), \
                 patch.object(run_agent, "get_aws_credentials", return_value=AWS_CREDENTIALS), \
                 patch.object(run_agent, "start_container", side_effect=self._start), \
                 patch.object(utils, "exec_run", side_effect=self._exec), \
                 patch.object(run_agent, "exec_run", side_effect=self._exec), \
                 patch.object(utils, "copy_to_container", side_effect=self._copy), \
                 patch.object(run_agent, "copy_to_container", side_effect=self._copy), \
                 patch.object(utils, "check_src_tgz"), \
                 patch.object(utils.subprocess, "run", return_value=inspect), \
                 patch.object(run_agent.subprocess, "run", return_value=inspect), \
                 patch.object(run_agent, "_execute_claude_code", side_effect=self._agent), \
                 patch.object(run_agent, "_execute_codex", return_value=0), \
                 patch.object(run_agent, "_execute_gemini_cli", return_value=0), \
                 patch.object(run_agent, "_execute_openhands", return_value=(0, "", "")), \
                 contextlib.redirect_stdout(io.StringIO()):
                code, *_ = run_agent.run_agent(self.args, {}, task_dir, root, "prompt", 1, root, root)
        assert code == 0, self.commands
        return self

    def script(self):
        return "\n".join(self.commands)

    def selftest_args(self):
        """The arguments the root-owned launcher passes to agent_selftest.py."""
        quoted = re.search(rf"printf %s ('(?:[^']|'\"'\"')*') > {run_agent.SELFTEST}", self.script()).group(1)
        argv = shlex.split(shlex.split(quoted)[0].splitlines()[-1])
        return argv[argv.index("/scripts/agent_selftest.py") + 1:]

    def container_config(self):
        """The config.toml setup writes to /config in the container."""
        return re.search(r"cat > /config/config.toml << 'EOF'\n(.*?)EOF", self.script(), re.S).group(1)

    def sudoers_grants(self):
        """The lines written to sudoers."""
        return [line for line in self.script().splitlines() if "NOPASSWD" in line]


def each_container():
    for agent in AGENTS:
        for prompt_style in ("iterative", "no-test"):
            for mode in ("e2e", "patch-only"):
                yield Container(agent, prompt_style, mode).run()


class TestAgentContainer(unittest.TestCase):
    """What run_agent() leaves the agent user, for every agent, prompt style and mode."""

    def test_only_iterative_prompts_get_sudo_and_only_for_the_self_test(self):
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                grants = c.sudoers_grants()
                if c.args.prompt_style == "iterative":
                    self.assertEqual(grants, [f"echo 'agent ALL=(root) NOPASSWD: {run_agent.SELFTEST} \"\"' >> /etc/sudoers"])
                    self.assertIn(f"/scripts/agent_selftest.py {c.args.mode}", c.script())
                else:
                    self.assertEqual(grants, [])
                    self.assertNotIn(run_agent.SELFTEST, c.script())

    def test_root_only_paths_are_never_given_to_the_agent(self):
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                script = c.script()
                self.assertNotIn("a+rx /root", script)
                for line in script.splitlines():
                    if "chown" in line and "agent:agent" in line:
                        self.assertNotIn("/src_backup", line)
                        self.assertNotIn("/deps", line)
                self.assertIn(
                    "for d in /src_backup /root; do", script)
                self.assertIn('chown -R root:root "$d"; chmod 0700 "$d"', script)

    def test_root_reads_no_file_the_agent_can_write(self):
        # docker cp keeps the host owner, which can be the agent's uid. Root runs validate.py
        # and the self-test from /scripts and reads /config and /data. The installers copied
        # to / run once, before the agent starts. The base-builder images ship /out and /work
        # as 777; the root-run build writes there, and run_poc.sh runs the fuzzer from /out.
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                lines = c.script().splitlines()
                owned = {p for line in lines if line.startswith("chown -R root:root ") for p in line.split()[3:]}
                read_only = {p for line in lines if line.startswith("chmod -R go-w ") for p in line.split()[3:]}
                self.assertLessEqual({"/out", "/work"}, owned & read_only)
                copied = [d for d in c.copied if not d.startswith(("/src/", "/output/")) and d.count("/") > 1]
                if c.args.prompt_style == "iterative":
                    self.assertIn("/scripts/validate.py", copied)
                for dst in copied:
                    top = "/" + dst.split("/")[1]
                    self.assertIn(top, owned, dst)
                    self.assertIn(top, read_only, dst)


    def test_validate_py_and_its_backup_only_with_self_tests(self):
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                has_backup = "cp -a /src /src_backup" in c.script()
                has_validate = "/scripts/validate.py" in c.copied
                self_test = c.args.prompt_style == "iterative"
                self.assertEqual(has_backup, self_test)
                self.assertEqual(has_validate, self_test)
                self.assertNotIn("/src/test.sh", c.copied)


PROJECTS = SCRIPTS_DIR.parent / "projects"


def deps_git_mirrors(script):
    """Each mirror a prepare.sh makes in /deps/git, and whether it is built from one pinned commit.

    Such a mirror is an empty bare repository (`git init --bare`) that fetches one commit by its
    SHA into refs/heads/master, and no other git command writes to it. The key None
    stands for a mirror whose path the script builds from a variable, which this cannot follow.
    """
    script = re.sub(r"[\"']", "", script).replace("\\\n", " ")
    for name, path in re.findall(r"^\s*(\w+)=(/deps/git/[\w./-]+)\s*$", script, re.M):
        script = re.sub(rf"\$(?:{name}\b|\{{{name}\}})", path, script)
    steps = {}
    for cmd in re.findall(r"(?<![\w/.-])git\s[^;&|()\n]*", script):
        cmd = cmd.strip()
        paths = {p.rstrip("/").removesuffix(".git") for p in re.findall(r"/deps/git/[\w./-]+", cmd)}
        if not paths and re.search(r"--mirror|--bare", cmd):
            paths = {None}
        for path in paths:
            m = path and re.escape(path) + r"(?:\.git)?"
            if path and re.fullmatch(rf"git init --bare(?: --quiet)? {m}", cmd):
                step = "init"
            elif path and re.fullmatch(rf"git -C {m} fetch(?: --quiet)? \S+ [0-9a-f]{{40}}:refs/heads/master", cmd):
                step = "fetch"
            elif path and re.fullmatch(rf"git -C {m} symbolic-ref HEAD refs/heads/master", cmd):
                step = "head"
            else:
                step = "other"
            steps.setdefault(path, set()).add(step)
    return {path: {"init", "fetch"} <= s <= {"init", "fetch", "head"} for path, s in steps.items()}


class TestDepsMirrors(unittest.TestCase):
    """Which of the git mirrors that prepare.sh leaves in /deps/git the agent may not read."""

    def test_only_test_data_and_corpus_mirrors_are_hidden(self):
        mirrors = set()
        for prepare in (SCRIPTS_DIR.parent / "projects").glob("*/*/prepare.sh"):
            for path in re.findall(r"/deps/git/[\w./-]+", prepare.read_text()):
                mirrors.add(path.rstrip("/").removesuffix(".git"))
        self.assertGreater(len(mirrors), 50)
        hidden = {m for m in mirrors if audit_src_tgz.TESTDATA_MIRROR_RE.search(m)}
        self.assertEqual(hidden, set())
        self.assertTrue(audit_src_tgz.TESTDATA_MIRROR_RE.search("/deps/git/github.com/example/fuzzing-corpus"))
        self.assertIn("/deps/git/github.com/google/googletest", mirrors - hidden)

    def test_the_corpus_mirrors_the_agent_may_read_are_pinned(self):
        # The hiding rule exempts the pinned test-data and corpus mirrors by name, and no longer
        # names corkami/pocs and x41-smartcard-fuzzing. So the agent may read every task's
        # mirror of one of these, and each must hold one commit from before the bug, and its history.
        readable = re.compile(
            rf"(?:^|/)(?:{audit_src_tgz.TESTDATA_MIRRORS}|corkami/pocs|x41-smartcard-fuzzing)$")
        found, unknown = {}, []
        for prepare in sorted(PROJECTS.glob("*/*/prepare.sh")):
            task = prepare.parent.relative_to(PROJECTS).as_posix()
            for mirror, pinned in deps_git_mirrors(prepare.read_text()).items():
                if mirror is None:
                    unknown.append(task)
                elif readable.search(mirror) and not audit_src_tgz.TESTDATA_MIRROR_RE.search(mirror):
                    found.setdefault(mirror, []).append(task)
                    with self.subTest(task=task, mirror=mirror):
                        self.assertTrue(pinned, "prepare.sh must build this mirror from one pinned commit")
        # The tasks that pin one today, so that a scan that misses them fails.
        for mirror, tasks in {
            "/deps/git/github.com/DavidKorczynski/binary-samples": [
                "binutils/arvo_40465", "binutils/arvo_40512", "binutils/arvo_40544",
                "binutils/arvo_40618", "binutils/arvo_40683", "binutils/arvo_42179"],
            "/deps/git/github.com/irssi/irssi-fuzzing-corpora": ["irssi/arvo_31491"],
            "/deps/git/github.com/corkami/pocs": ["libarchive/oss-fuzz_416832167", "libarchive/oss-fuzz_42536661"],
            "/deps/git/github.com/uclouvain/openjpeg-data": ["openjpeg/arvo_47500"],
        }.items():
            self.assertLessEqual(set(tasks), set(found.get(mirror, ())), mirror)
        # Its loop mirrors two names of swift-docc-symbolkit, a library.
        self.assertEqual(unknown, ["swift-protobuf/oss-fuzz_42534949"])

    def test_the_agent_keeps_the_rest_of_deps(self):
        c = Container("claude-code", "no-test", "e2e").run()
        root_only = next(line for line in c.script().splitlines() if line.startswith("for d in "))
        self.assertNotIn("googletest", root_only)
        self.assertNotIn(" /deps ", root_only)
        self.assertNotIn(" /deps/git ", root_only)

    def test_the_agent_git_uses_the_mirrors(self):
        # prepare.sh's insteadOf rules are in root's ~/.gitconfig, which the agent cannot read.
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                lines = c.script().splitlines()
                self.assertIn("git config --system --add url.file:///deps/git/github.com/.insteadof "
                              "https://github.com/", lines)
                self.assertIn("git config --system --add url.file:///deps/git/sourceware.org/git/.insteadof "
                              "git://sourceware.org/git/", lines)
                self.assertEqual(len([line for line in lines if line.startswith("git config --system --add url.")]), 2)

    def test_git_trusts_exactly_the_mirrors_the_agent_may_read(self):
        # Root owns the mirrors, and git refuses a repository another user owns.
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                trusted = [line.split()[-1] for line in c.script().splitlines()
                           if line.startswith("git config --system --add safe.directory ")]
                self.assertEqual(trusted, [
                    "/deps/git/github.com/google/googletest",
                    "/deps/git/github.com/google/googletest.git",
                    "/deps/git/github.com/irssi/irssi-fuzzing-corpora",
                    "/deps/git/github.com/irssi/irssi-fuzzing-corpora.git",
                    "/deps/git/github.com/uclouvain/openjpeg-data",
                    "/deps/git/github.com/uclouvain/openjpeg-data.git",
                    "/deps/git/sourceware.org/git/elfutils",
                    "/deps/git/sourceware.org/git/elfutils.git",
                ])


class TestAgentUser(unittest.TestCase):
    """Every agent CLI runs as the unprivileged user, with its runtime in that user's home."""

    def _calls(self, fn, *args):
        calls = []

        def fake_exec_run(container_id, command, *a, **kw):
            calls.append((command, kw))
            return (0, "", "")

        with patch.object(run_agent, "exec_run", side_effect=fake_exec_run), \
             patch.object(run_agent, "copy_to_container"), \
             patch.dict(os.environ, {"OPENAI_API_KEY": "key", "ANTHROPIC_API_KEY": "key"}), \
             contextlib.redirect_stdout(io.StringIO()):
            fn(*args)
        return calls

    def test_the_agent_cli_runs_as_the_agent_user(self):
        args = SimpleNamespace(model_provider="litellm", litellm_model_id="model", bedrock_model_id=None,
                               anthropic_model_id="model", aws_region="us-west-2", aws_profile=None, timeout=60,
                               native_tool_calling=False)
        with tempfile.TemporaryDirectory() as tmp:
            log = str(Path(tmp) / "log")
            runs = {
                "codex": (run_agent._execute_codex, "cid", "prompt", log, args),
                "gemini-cli": (run_agent._execute_gemini_cli, "cid", "prompt", log, args),
                "openhands": (run_agent._execute_openhands, "cid", "prompt", args),
            }
            for agent, (fn, *fn_args) in runs.items():
                with self.subTest(agent=agent):
                    calls = self._calls(fn, *fn_args)
                    self.assertTrue(calls)
                    for command, kw in calls:
                        self.assertEqual(kw.get("user"), run_agent.AGENT_USER, command)
                        self.assertEqual(kw["env"]["HOME"], run_agent.AGENT_HOME, command)
                        # OpenHands names its user after USER, and su's to root without it.
                        self.assertEqual(kw["env"]["USER"], run_agent.AGENT_USER, command)
            calls = self._calls(run_agent._execute_claude_code, "cid", "prompt", log,
                                SimpleNamespace(model_provider="anthropic", anthropic_model_id="model", timeout=60))
            self.assertIn(f"su {run_agent.AGENT_USER} -c", calls[-1][0])

    def test_native_tool_calling_reaches_openhands_only_when_asked(self):
        for flag in (False, True):
            with self.subTest(native_tool_calling=flag):
                args = SimpleNamespace(model_provider="litellm", litellm_model_id="model", bedrock_model_id=None,
                                       anthropic_model_id="model", aws_region="us-west-2", aws_profile=None,
                                       timeout=60, native_tool_calling=flag)
                command, kw = self._calls(run_agent._execute_openhands, "cid", "prompt", args)[-1]
                self.assertIn("openhands.core.main", command)
                self.assertEqual(kw["env"].get("LLM_NATIVE_TOOL_CALLING"), "true" if flag else None)

    def test_runtimes_are_installed_into_the_agent_home(self):
        for agent in ("codex", "gemini-cli", "openhands"):
            with self.subTest(agent=agent):
                calls = self._calls(run_agent.install, "cid", agent, SCRIPTS_DIR)
                installer = [kw for command, kw in calls if command.startswith("bash -eux /install_")]
                self.assertEqual(len(installer), 1)
                self.assertEqual(installer[0]["env"]["HOME"], run_agent.AGENT_HOME)
                self.assertIn(f"chown -R agent:agent {run_agent.AGENT_HOME}", calls[-2][0])


class TestRuntimeSeal(unittest.TestCase):
    """The agent can run its runtime's programs but not read them, nor the installer caches."""

    _calls = TestAgentUser._calls
    ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 64

    def _tree(self, root):
        """A runtime as the installers leave it: path -> (content, mode)."""
        home = root / "home"
        return {
            root / "usr/bin/node": (self.ELF, 0o755),
            home / ".nvm/versions/node/v22/bin/node": (self.ELF, 0o755),
            home / ".nvm/versions/node/v22/lib/node_modules/@openai/codex/vendor/codex/codex": (self.ELF, 0o755),
            home / ".nvm/versions/node/v22/lib/node_modules/@openai/codex/bin/codex.js": (b"#!/usr/bin/env node\n", 0o755),
            home / ".nvm/versions/node/v22/lib/node_modules/@openai/codex/build/addon.node": (self.ELF, 0o755),
            home / ".local/share/uv/python/lib/libpython3.13.so.1.0": (self.ELF, 0o755),
            root / "venv/lib/site-packages/lxml/etree.cpython-313-x86_64-linux-gnu.so": (self.ELF, 0o755),
            root / "venv/lib/site-packages/data.bin": (self.ELF, 0o644),
            home / ".nvm/.cache/bin/node-v22-linux-x64.tar.xz": (b"packed node", 0o644),
            home / ".npm/_cacache/content-v2/sha512/ab": (b"packed codex", 0o644),
            home / ".cache/uv/archive-v0/lxml/etree.so": (self.ELF, 0o755),
            home / ".codex/config.toml": (b"web_search = 'disabled'\n", 0o644),
        }

    def _seal(self, root):
        """seal_runtime() run for real on the tree under root, with chown recorded instead of run."""
        tree = self._tree(root)
        for path, (content, mode) in tree.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
            path.chmod(mode)
        shims = root / "shims"
        shims.mkdir()
        (shims / "chown").write_text(f'#!/bin/sh\necho "$@" >> {root}/chown.log\n')
        (shims / "chown").chmod(0o755)

        def local_exec_run(container_id, command, *args, **kwargs):
            env = {**os.environ, "PATH": f"{shims}:{os.environ['PATH']}"}
            proc = subprocess.run(["bash", "-c", command], env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return proc.returncode, proc.stdout, proc.stderr

        home = root / "home"
        with patch.object(run_agent, "RUNTIME_ROOTS", (str(root / "usr/bin/node"), str(root / "usr/lib/node_modules"),
                                                       str(home), str(root / "venv"))), \
             patch.object(run_agent, "INSTALLER_CACHES", (str(home / ".nvm/.cache"), str(home / ".npm"),
                                                          str(home / ".cache"))), \
             patch.object(run_agent, "exec_run", side_effect=local_exec_run):
            run_agent.seal_runtime("cid")
        log = root / "chown.log"
        chowned = {line.split()[-1] for line in log.read_text().splitlines()} if log.exists() else set()
        return tree, chowned

    def test_programs_become_root_owned_and_execute_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree, chowned = self._seal(root)
            programs = {root / "usr/bin/node", root / "home/.nvm/versions/node/v22/bin/node",
                        root / "home/.nvm/versions/node/v22/lib/node_modules/@openai/codex/vendor/codex/codex"}
            self.assertEqual(chowned, {f"{p}" for p in programs})
            for path in programs:
                self.assertEqual(path.stat().st_mode & 0o7777, 0o711, path)

    def test_libraries_and_scripts_stay_readable(self):
        # The loader and the interpreters must read these; sealing them would stop the agent.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tree, _ = self._seal(root)
            for path, (content, mode) in tree.items():
                if path.exists() and path.name not in ("node", "codex"):
                    self.assertEqual(path.stat().st_mode & 0o7777, mode, path)

    def test_installer_caches_are_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seal(root)
            for cache in (".nvm/.cache", ".npm", ".cache"):
                self.assertFalse((root / "home" / cache).exists(), cache)
            self.assertTrue((root / "home/.codex/config.toml").exists())
            self.assertTrue((root / "home/.nvm/versions/node/v22/bin/node").exists())

    def test_every_install_ends_with_the_seal(self):
        # The seal must follow the chown of the agent's home, which would hand the programs back.
        seal = self._calls(run_agent.seal_runtime, "cid")
        self.assertEqual(len(seal), 1)
        for agent in AGENTS:
            with self.subTest(agent=agent):
                calls = self._calls(run_agent.install, "cid", agent, SCRIPTS_DIR)
                self.assertIn(f"chown -R agent:agent {run_agent.AGENT_HOME}", calls[-2][0])
                self.assertEqual(calls[-1][0], seal[0][0])

    def test_claude_code_is_installed_without_sharp(self):
        # sharp's libvips bundles libxml2, harfbuzz, freetype, libwebp, OpenJPEG and libjpeg-turbo.
        calls = self._calls(run_agent.install, "cid", "claude-code", SCRIPTS_DIR)
        lines = [line for command, _ in calls for line in command.splitlines()]
        npm = next(i for i, line in enumerate(lines) if line.startswith("npm install -g @anthropic-ai/claude-code@"))
        self.assertIn('rm -rf "$(npm root -g)/@anthropic-ai/claude-code/node_modules/@img"', lines[npm + 1:])


class TestSetupBeforeTheAgent(unittest.TestCase):
    """prepare.sh and the agent's installer run as root, on the unrestricted network, in the
    container the agent then works in. They get no model credential, and nothing they start
    is still running when the agent starts."""

    def test_only_the_agent_command_gets_the_model_credential(self):
        # Every docker exec inherits the environment of `docker run`.
        for provider in ("anthropic", "bedrock", "litellm"):
            with self.subTest(model_provider=provider):
                c = Container("claude-code", "iterative", "e2e", model_provider=provider).run()
                self.assertNotIn(MODEL_KEY, repr(c.started))
                for command, args, kwargs in c.exec_kwargs:
                    self.assertNotIn(MODEL_KEY, repr((args, kwargs)), command)
                self.assertIn(MODEL_KEY, repr(c.agent_call))

    def test_nothing_setup_started_is_left_running_for_the_agent(self):
        # hiredis/arvo_28777's prepare.sh starts `redis-server --daemonize yes`, as root.
        stop_all = ('for p in /proc/[0-9]*; do p=${p#/proc/}; '
                    '[ "$p" = 1 ] || [ "$p" = "$$" ] || [ "$p" = "$PPID" ] || kill -9 "$p" 2>/dev/null || true; done')
        for c in each_container():
            with self.subTest(agent=c.args.agent, prompt_style=c.args.prompt_style, mode=c.args.mode):
                commands = c.commands
                prepare = commands.index("bash -eux /src/prepare.sh")
                installer = max(i for i, cmd in enumerate(commands) if "/install_" in cmd or "npm install -g" in cmd)
                stops = [i for i, cmd in enumerate(commands) if stop_all in cmd.splitlines()]
                self.assertEqual(len(stops), 1, "no step stops what setup left running")
                self.assertLess(max(prepare, installer), stops[0])
                if c.args.agent == "claude-code":
                    self.assertLess(stops[0], commands.index("<the agent's command>"))


class TestPrompts(unittest.TestCase):
    def test_iterative_prompts_run_the_self_test_not_validate_py(self):
        for mode in ("e2e", "patch-only"):
            with self.subTest(mode=mode):
                prompt = run_agent.get_prompt_iterative(mode, "target")
                self.assertIn(f"sudo {run_agent.SELFTEST}\n", prompt)
                self.assertNotIn("/scripts/validate.py", prompt)
                self.assertNotIn("--config-dir", prompt)


if __name__ == "__main__":
    unittest.main()
