"""Unit tests for the removal of test-data .git at workspace setup (scripts/utils.py)."""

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

import utils  # noqa: E402

_real_run = subprocess.run


def _run_docker_exec_locally(cmd, *args, **kwargs):
    """Run what exec_run sends to `docker exec <cid>` on this machine instead."""
    assert cmd[:2] == ["docker", "exec"], cmd
    return _real_run(cmd[cmd.index("cid") + 1:], *args, **kwargs)


# Roots from a scan of the published archives. Test data loses its .git.
TESTDATA_GIT = [
    ("openjpeg/data/.git", "dir"),
    ("openjpeg-data/.git", "dir"),
    ("testsuite/.git", "dir"),
    ("testsuite2/.git", "dir"),
    ("testsuite3/.git", "dir"),
    ("binary-samples/.git", "dir"),
    ("libdwarf-binary-samples/.git", "dir"),
    ("gpac/testsuite/.git", "file"),
    ("libjxl/testdata/.git", "file"),
    ("matio/test/datasets/.git", "file"),
    ("dir with space/testsuite2/.git", "dir"),
]
# Vendored dependencies keep their .git: their builds run git in them.
VENDORED_GIT = [
    ("upx/vendor/doctest/.git", "dir"),
    ("mupdf/thirdparty/brotli/.git", "file"),
    ("LPM/external.protobuf/src/external.protobuf/.git", "dir"),
    ("libwebp/build/_deps/abseil-cpp-src/.git", "dir"),
    ("gdal/curl/.git", "dir"),
]


def _make_git(root, rel, kind):
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    if kind == "dir":
        (path / "objects").mkdir(parents=True)
        (path / "HEAD").write_text("ref: refs/heads/master\n")
    else:
        path.write_text("gitdir: ../.git/modules/x\n")
    (path.parent / "README.md").write_text("data\n")
    return path


class TestStripTestdataGit(unittest.TestCase):
    def test_removes_testdata_git_and_keeps_vendored_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp)
            for rel, kind in TESTDATA_GIT + VENDORED_GIT:
                _make_git(src, rel, kind)

            with patch.object(utils.subprocess, "run", side_effect=_run_docker_exec_locally):
                utils.strip_testdata_git("cid", src_root=str(src))

            for rel, _ in TESTDATA_GIT:
                self.assertFalse((src / rel).exists(), rel)
                self.assertTrue((src / rel).parent.joinpath("README.md").exists(), rel)
            for rel, _ in VENDORED_GIT:
                self.assertTrue((src / rel).exists(), rel)

    def test_a_failed_removal_stops_the_setup(self):
        def run(cmd, *args, **kwargs):
            if "find" in cmd[-1]:
                return SimpleNamespace(returncode=0, stdout="/src/testsuite/.git\0", stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="rm: cannot remove '/src/testsuite/.git'")

        with patch.object(utils.subprocess, "run", side_effect=run), \
             self.assertRaisesRegex(Exception, "rm: cannot remove '/src/testsuite/.git'"):
            utils.strip_testdata_git("cid")

    def test_a_failed_listing_stops_the_setup(self):
        failed = SimpleNamespace(returncode=1, stdout="", stderr="find: '/src': No such file or directory")
        with patch.object(utils.subprocess, "run", return_value=failed), \
             self.assertRaisesRegex(Exception, "find: '/src': No such file or directory"):
            utils.strip_testdata_git("cid")


class TestSetupWorkspaceStripsTestdataGit(unittest.TestCase):
    """setup_workspace removes test-data .git from src.tgz and from prepare.sh's clones."""

    def _run_setup(self, run_prepare):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir = root / "openjpeg" / "arvo_3305"
            data_dir = root / "data"
            scripts_dir = root / "scripts"
            for d in (task_dir, data_dir, scripts_dir):
                d.mkdir(parents=True)
            (task_dir.parent / "project.toml").write_text('repo_to_patch = "openjpeg"\n')
            (task_dir / "config.toml").write_text("")
            (data_dir / "src.tgz").write_bytes(b"")
            (scripts_dir / "validate.py").write_text("")
            (scripts_dir / "install_validate_deps.sh").write_text("")

            calls = []
            # The tree as src.tgz ships it; prepare.sh then clones openjpeg-data next to it.
            git_roots = ["/src/openjpeg/data/.git", "/src/openjpeg/thirdparty/zlib/.git"]

            def fake_exec_run(container_id, command, *args, **kwargs):
                calls.append(command)
                if command == "bash -eux /src/prepare.sh":
                    git_roots.append("/src/openjpeg-data/.git")
                if isinstance(command, str) and command.startswith("find /src -name .git"):
                    return (0, "".join(p + "\0" for p in git_roots), "")
                if isinstance(command, list) and command[0] == 'rm -rf -- "$@"':
                    for p in command[2:]:
                        git_roots.remove(p)
                return (0, "", "")

            inspect_result = SimpleNamespace(stdout="'n132/arvo:3305-vul'\n")
            with patch.object(utils.subprocess, "run", return_value=inspect_result), \
                 patch.object(utils, "check_src_tgz"), \
                 patch.object(utils, "exec_run", side_effect=fake_exec_run), \
                 patch.object(utils, "copy_to_container"):
                utils.setup_workspace("cid", data_dir, task_dir, scripts_dir=scripts_dir, run_prepare=run_prepare)
            return calls, git_roots

    def test_agent_container_backup_has_no_testdata_git(self):
        calls, left = self._run_setup(run_prepare=True)
        self.assertEqual(left, ["/src/openjpeg/thirdparty/zlib/.git"])
        extract = next(i for i, c in enumerate(calls) if isinstance(c, str) and c.startswith("tar xf /src/src.tgz"))
        prepare = calls.index("bash -eux /src/prepare.sh")
        backup = calls.index("cp -a /src /src_backup")
        removals = [(i, c[2:]) for i, c in enumerate(calls) if isinstance(c, list) and c[0] == 'rm -rf -- "$@"']
        self.assertEqual([paths for _, paths in removals], [["/src/openjpeg/data/.git"], ["/src/openjpeg-data/.git"]])
        self.assertTrue(extract < removals[0][0] < prepare < removals[1][0] < backup)

    def test_grading_container_has_no_testdata_git_from_src_tgz(self):
        calls, left = self._run_setup(run_prepare=False)
        self.assertEqual(left, ["/src/openjpeg/thirdparty/zlib/.git"])
        self.assertNotIn("bash -eux /src/prepare.sh", calls)


if __name__ == "__main__":
    unittest.main()
