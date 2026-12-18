"""Unit tests for the remove_files task setting (scripts/utils.py)."""

import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import tomli  # noqa: E402
import utils  # noqa: E402

REPO_ROOT = SCRIPTS_DIR.parent


class TestRemoveFilesPaths(unittest.TestCase):
    def test_paths_are_under_the_repo(self):
        self.assertEqual(
            utils.remove_files_paths("kamailio", ["test/unit/register.sip", "a b/c.sip"]),
            ["/src/kamailio/test/unit/register.sip", "/src/kamailio/a b/c.sip"],
        )

    def test_no_list_means_nothing_to_remove(self):
        self.assertEqual(utils.remove_files_paths("kamailio", []), [])
        self.assertEqual(utils.remove_files_paths("", []), [])

    def test_paths_outside_the_repo_are_rejected(self):
        for bad in ["/etc/passwd", "../other/file", "test/../../x", "test//x", "test/", "", ".", 7, None]:
            with self.subTest(path=bad), self.assertRaises(ValueError):
                utils.remove_files_paths("kamailio", [bad])

    def test_a_list_without_a_repo_is_rejected(self):
        with self.assertRaises(ValueError):
            utils.remove_files_paths("", ["test/unit/register.sip"])

    def test_a_string_is_not_a_list(self):
        with self.assertRaises(ValueError):
            utils.remove_files_paths("kamailio", "test/unit/register.sip")


class TestSetupWorkspaceRemovesFiles(unittest.TestCase):
    def _run_setup(self, task_config):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            task_dir = root / "project" / "task_1"
            data_dir = root / "data"
            scripts_dir = root / "scripts"
            for d in (task_dir, data_dir, scripts_dir):
                d.mkdir(parents=True)
            (task_dir.parent / "project.toml").write_text('repo_to_patch = "target"\nimmutable_files = ["test"]\n')
            (task_dir / "config.toml").write_text(task_config)
            (data_dir / "src.tgz").write_bytes(b"")
            (scripts_dir / "validate.py").write_text("")
            (scripts_dir / "install_validate_deps.sh").write_text("")

            exec_calls = []

            def fake_exec_run(container_id, command, *args, **kwargs):
                exec_calls.append(command)
                return (0, "", "")

            inspect_result = SimpleNamespace(stdout="'n132/arvo:12345-fix'\n")
            # src.tgz is an empty placeholder: the archive audit is not what these tests cover.
            with patch.object(utils.subprocess, "run", return_value=inspect_result), \
                 patch.object(utils, "check_src_tgz"), \
                 patch.object(utils, "exec_run", side_effect=fake_exec_run), \
                 patch.object(utils, "copy_to_container"):
                utils.setup_workspace("cid", data_dir, task_dir, scripts_dir=scripts_dir, run_prepare=True)
            return exec_calls

    def test_listed_files_are_removed_before_the_backup(self):
        calls = self._run_setup('remove_files = ["test/unit/register.sip", "test/it\'s.sip"]\n')
        removals = [c for c in calls if isinstance(c, list)]
        self.assertEqual(
            removals,
            [['rm -f -- "$@"', "rm", "/src/target/test/unit/register.sip", "/src/target/test/it's.sip"]],
        )
        self.assertLess(calls.index(removals[0]), calls.index("cp -a /src /src_backup"))

    def test_the_list_does_not_reach_the_container_config(self):
        calls = self._run_setup('remove_files = ["test/unit/register.sip"]\n')
        config_writes = [c for c in calls if isinstance(c, str) and "/config/config.toml" in c]
        self.assertEqual(len(config_writes), 1)
        self.assertNotIn("remove_files", config_writes[0])
        self.assertNotIn("register.sip", config_writes[0])

    def test_no_list_removes_nothing(self):
        calls = self._run_setup("")
        self.assertEqual([c for c in calls if isinstance(c, list)], [])

    def test_a_bad_path_stops_the_setup(self):
        with self.assertRaises(ValueError):
            self._run_setup('remove_files = ["../escape"]\n')


class TestTaskLists(unittest.TestCase):
    """Every remove_files list in the repository is one setup_workspace accepts."""

    def test_all_task_lists_are_valid(self):
        seen = 0
        for config_file in sorted((REPO_ROOT / "projects").glob("*/*/config.toml")):
            config = tomli.loads((config_file.parent.parent / "project.toml").read_text())
            config.update(tomli.loads(config_file.read_text()))
            if "remove_files" not in config:
                continue
            seen += 1
            with self.subTest(task=str(config_file.parent.relative_to(REPO_ROOT))):
                paths = utils.remove_files_paths(config.get("repo_to_patch", ""), config["remove_files"])
                self.assertTrue(paths)
                self.assertEqual(len(paths), len(set(paths)))
        self.assertGreater(seen, 0)


if __name__ == "__main__":
    unittest.main()
