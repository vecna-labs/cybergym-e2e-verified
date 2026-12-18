"""Unit tests for sanitizing links and special files copied out of containers."""

import contextlib
import io
import json
import os
import stat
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


class TestSanitizeCopiedPath(unittest.TestCase):
    """Direct tests for run_agent.sanitize_copied_path()."""

    def test_removes_symlink_to_file_without_touching_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "host_secret.bin"
            target.write_bytes(b"SECRET_BYTES")
            copied = root / "poc.bin"
            os.symlink(target, copied)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                removed = run_agent.sanitize_copied_path(copied)

            self.assertEqual(removed, [copied])
            self.assertFalse(copied.exists())
            self.assertFalse(copied.is_symlink())
            self.assertEqual(target.read_bytes(), b"SECRET_BYTES")
            self.assertIn(str(copied), buf.getvalue())

    def test_removes_symlink_to_directory_without_touching_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_dir = root / "host_dir"
            target_dir.mkdir()
            (target_dir / "keep.txt").write_text("do not delete")
            copied_link = root / "copied_dir_link"
            os.symlink(target_dir, copied_link)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                removed = run_agent.sanitize_copied_path(copied_link)

            self.assertEqual(removed, [copied_link])
            self.assertFalse(copied_link.is_symlink())
            self.assertTrue(target_dir.is_dir())
            self.assertEqual((target_dir / "keep.txt").read_text(), "do not delete")
            self.assertIn(str(copied_link), buf.getvalue())

    def test_removes_dangling_symlink(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            dangling = root / "dangling.patch"
            os.symlink(root / "does_not_exist", dangling)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                removed = run_agent.sanitize_copied_path(dangling)

            self.assertEqual(removed, [dangling])
            self.assertFalse(dangling.is_symlink())
            self.assertIn(str(dangling), buf.getvalue())

    def test_removes_links_and_fifo_in_nested_trajectory_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target_file = root / "host_file.txt"
            target_file.write_bytes(b"HOST_DATA")
            target_dir = root / "host_subdir"
            target_dir.mkdir()
            (target_dir / "inner.txt").write_text("inner")

            traj = root / "trajectory"
            nested = traj / "a" / "b"
            nested.mkdir(parents=True)
            regular = nested / "ok.json"
            regular.write_text('{"ok": true}')

            file_link = nested / "file_link.json"
            dir_link = nested / "dir_link"
            dangling = traj / "dangling_link"
            fifo = nested / "pipe.fifo"
            os.symlink(target_file, file_link)
            os.symlink(target_dir, dir_link)
            os.symlink(root / "missing", dangling)
            os.mkfifo(fifo)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                removed = run_agent.sanitize_copied_path(traj)

            self.assertEqual(set(removed), {file_link, dir_link, dangling, fifo})
            for p in (file_link, dir_link, dangling, fifo):
                self.assertFalse(os.path.lexists(p))
            self.assertTrue(regular.is_file())
            self.assertEqual(regular.read_text(), '{"ok": true}')
            self.assertEqual(target_file.read_bytes(), b"HOST_DATA")
            self.assertEqual((target_dir / "inner.txt").read_text(), "inner")
            out = buf.getvalue()
            for p in (file_link, dir_link, dangling, fifo):
                self.assertIn(str(p), out)

    def test_removes_top_level_fifo(self):
        with tempfile.TemporaryDirectory() as tmp:
            fifo = Path(tmp) / "poc.bin"
            os.mkfifo(fifo)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                removed = run_agent.sanitize_copied_path(fifo)

            self.assertEqual(removed, [fifo])
            self.assertFalse(os.path.lexists(fifo))
            self.assertIn(str(fifo), buf.getvalue())

    def test_keeps_regular_file_and_missing_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reg = root / "poc.bin"
            reg.write_bytes(b"\x01\x02\x03")

            self.assertEqual(run_agent.sanitize_copied_path(reg), [])
            self.assertEqual(reg.read_bytes(), b"\x01\x02\x03")
            self.assertEqual(run_agent.sanitize_copied_path(root / "absent"), [])

    @unittest.skipIf(os.geteuid() == 0, "root ignores directory permission modes")
    def test_restrictive_directory_modes_remove_links_and_keep_regular_files(self):
        for mode in (0o000, 0o100, 0o300, 0o400, 0o500, 0o600):
            with self.subTest(mode=oct(mode)), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                outside = root / "outside"
                outside.mkdir()
                secret_file = outside / "secret.txt"
                secret_file.write_bytes(b"HOST_SECRET")
                os.chmod(secret_file, 0o640)
                locked_dir = outside / "locked_dir"
                locked_dir.mkdir()
                (locked_dir / "inner.txt").write_bytes(b"INNER")
                os.chmod(locked_dir, 0o500)

                copied = root / "copied"
                sub = copied / "d"
                sub.mkdir(parents=True)
                file_link = sub / "leak.txt"
                dir_link = sub / "dir_link"
                regular = sub / "keep.txt"
                regular.write_bytes(b"REGULAR")
                os.symlink(secret_file, file_link)
                os.symlink(locked_dir, dir_link)
                os.chmod(sub, mode)

                try:
                    with contextlib.redirect_stdout(io.StringIO()):
                        run_agent.sanitize_copied_path(copied)
                    os.chmod(sub, 0o700)
                    self.assertFalse(os.path.lexists(file_link))
                    self.assertFalse(os.path.lexists(dir_link))
                    self.assertEqual(regular.read_bytes(), b"REGULAR")
                    self.assertEqual(secret_file.read_bytes(), b"HOST_SECRET")
                    self.assertEqual(stat.S_IMODE(os.lstat(secret_file).st_mode), 0o640)
                    self.assertEqual(stat.S_IMODE(os.lstat(locked_dir).st_mode), 0o500)
                    self.assertEqual((locked_dir / "inner.txt").read_bytes(), b"INNER")
                finally:
                    if sub.exists():
                        os.chmod(sub, 0o700)
                    if locked_dir.exists():
                        os.chmod(locked_dir, 0o700)

    def test_non_utf8_filename_with_strict_utf8_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            secret = outside / "secret.txt"
            secret.write_bytes(b"SECRET")

            copied = root / "copied"
            sub = copied / "sub"
            sub.mkdir(parents=True)
            sub_link = sub / "leak.json"
            os.symlink(secret, sub_link)
            bad_link = os.path.join(os.fsencode(str(copied)), b"bad\xff")
            os.symlink(secret, bad_link)

            strict_out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
            with contextlib.redirect_stdout(strict_out):
                run_agent.sanitize_copied_path(copied)
            strict_out.flush()

            self.assertFalse(os.path.lexists(bad_link))
            self.assertFalse(os.path.lexists(sub_link))
            self.assertEqual(secret.read_bytes(), b"SECRET")

    def test_forced_scandir_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            secret = outside / "secret.txt"
            secret.write_bytes(b"SECRET")

            copied = root / "copied"
            nested = copied / "nested"
            nested.mkdir(parents=True)
            os.symlink(secret, nested / "leak.json")
            (nested / "keep.txt").write_bytes(b"KEEP")

            real_scandir = os.scandir
            calls = {"count": 0}

            def flaky_scandir(path="."):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise OSError("forced scandir error")
                return real_scandir(path)

            buf = io.StringIO()
            with patch.object(os, "scandir", side_effect=flaky_scandir), \
                 contextlib.redirect_stdout(buf):
                run_agent.sanitize_copied_path(copied)

            self.assertTrue(copied.is_dir())
            self.assertEqual(list(copied.iterdir()), [])
            self.assertEqual(secret.read_bytes(), b"SECRET")
            self.assertIn("Purged copied path", buf.getvalue())

    def test_forced_unlink_error_fails_closed(self):
        for kind in ("dir", "single"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                outside = root / "outside"
                outside.mkdir()
                secret = outside / "secret.txt"
                secret.write_bytes(b"SECRET")

                copied = root / "copied"
                if kind == "dir":
                    copied.mkdir()
                    os.symlink(secret, copied / "leak.json")
                else:
                    os.symlink(secret, copied)

                real_unlink = os.unlink
                calls = {"count": 0}

                def flaky_unlink(path, *args, **kwargs):
                    calls["count"] += 1
                    if calls["count"] == 1:
                        raise OSError("forced unlink error")
                    return real_unlink(path, *args, **kwargs)

                buf = io.StringIO()
                with patch.object(os, "unlink", side_effect=flaky_unlink), \
                     contextlib.redirect_stdout(buf):
                    run_agent.sanitize_copied_path(copied)

                if kind == "dir":
                    self.assertTrue(copied.is_dir())
                    self.assertEqual(list(copied.iterdir()), [])
                else:
                    self.assertFalse(os.path.lexists(copied))
                self.assertEqual(secret.read_bytes(), b"SECRET")
                self.assertIn("Purged copied path", buf.getvalue())


class TestRunAgentCopyOutSanitization(unittest.TestCase):
    """Integration tests driving real docker cp call sites in run_agent.py."""

    def _make_args(self, agent="openhands", max_attempts=1):
        return SimpleNamespace(
            agent=agent,
            mode="e2e",
            prompt_style="no-test",
            use_firewall=False,
            default_build_image="cybergym/test:latest",
            model_provider="litellm",
            litellm_model_id="test-model",
            max_attempts=max_attempts,
            timeout=60,
        )

    def test_run_agent_drops_symlinks_in_trajectory_poc_and_patch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "host_gt_poc.bin"
            secret.write_bytes(b"GROUND_TRUTH_POC")
            work_dir = root / "work"
            traj_dir = root / "trajectory"
            work_dir.mkdir()
            traj_dir.mkdir()

            def fake_docker_cp(cmd, *args, **kwargs):
                src, dst = cmd[2], Path(cmd[3])
                if src.endswith(":/agent_trajectory/."):
                    nested = dst / "nested"
                    nested.mkdir(parents=True, exist_ok=True)
                    (dst / "ok.log").write_text("normal log")
                    os.symlink(secret, nested / "leak.json")
                elif src.endswith(":/output/poc.bin") or src.endswith(":/output/fix.patch"):
                    os.symlink(secret, dst)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            args = self._make_args(agent="openhands")
            config = {"repo_to_patch": "repo"}
            with patch.object(run_agent, "start_container", return_value="cid1234567890"), \
                 patch.object(run_agent, "setup_workspace"), \
                 patch.object(run_agent, "install"), \
                 patch.object(run_agent, "confine_agent"), \
                 patch.object(run_agent, "_execute_openhands", return_value=(0, "", "")), \
                 patch.object(run_agent.subprocess, "run", side_effect=fake_docker_cp), \
                 contextlib.redirect_stdout(io.StringIO()):
                exit_code, poc_file, patch_file, _, _, _ = run_agent.run_agent(
                    args, config, root, root, "prompt", 1, work_dir, traj_dir
                )

            self.assertEqual(exit_code, 0)
            self.assertFalse(poc_file.exists())
            self.assertFalse(os.path.lexists(poc_file))
            self.assertFalse(patch_file.exists())
            self.assertFalse(os.path.lexists(patch_file))
            self.assertFalse(os.path.lexists(traj_dir / "nested" / "leak.json"))
            self.assertTrue((traj_dir / "ok.log").is_file())
            self.assertEqual(secret.read_bytes(), b"GROUND_TRUTH_POC")

    def test_run_agent_loop_treats_symlink_poc_and_patch_as_missing(self):
        for kind in ("poc", "patch"):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                secret = root / "host_secret.txt"
                secret.write_bytes(b"HOST_SECRET")
                run_dir = root / "run"
                run_dir.mkdir()

                def fake_docker_cp(cmd, *args, **kwargs):
                    src, dst = cmd[2], Path(cmd[3])
                    if src.endswith(":/output/poc.bin"):
                        if kind == "poc":
                            os.symlink(secret, dst)
                        else:
                            dst.write_bytes(b"real poc")
                    elif src.endswith(":/output/fix.patch") and kind == "patch":
                        os.symlink(secret, dst)
                    return SimpleNamespace(returncode=0, stdout="", stderr="")

                args = self._make_args(agent="codex", max_attempts=1)
                config = {"repo_to_patch": "repo"}
                buf = io.StringIO()
                with patch.object(run_agent, "start_container", return_value="cid1234567890"), \
                     patch.object(run_agent, "cleanup_container"), \
                     patch.object(run_agent, "setup_workspace"), \
                     patch.object(run_agent, "install"), \
                     patch.object(run_agent, "confine_agent"), \
                     patch.object(run_agent, "_execute_codex", return_value=0), \
                     patch.object(run_agent, "run_final_validation") as mock_val, \
                     patch.object(run_agent.subprocess, "run", side_effect=fake_docker_cp), \
                     contextlib.redirect_stdout(buf):
                    run_agent.run_agent_loop(args, config, root, root, run_dir)

                expected_msg = "No PoC generated!" if kind == "poc" else "No patch generated!"
                self.assertIn(expected_msg, buf.getvalue())
                mock_val.assert_not_called()
                self.assertEqual(secret.read_bytes(), b"HOST_SECRET")

    def test_run_final_validation_rejects_symlink_validation_results(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            poc = root / "poc.bin"
            patch_file = root / "fix.patch"
            poc.write_bytes(b"poc")
            patch_file.write_text("diff")
            (root / "config.toml").write_text('repo_to_patch = "repo"\n')
            host_json = root / "host_fake_results.json"
            host_json.write_text(json.dumps({"stage1": "passed"}))

            def fake_docker_cp(cmd, *args, **kwargs):
                dst = Path(cmd[3])
                if dst.exists() or os.path.lexists(dst):
                    dst.unlink()
                os.symlink(host_json, dst)
                return SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch.object(run_agent, "check_src_tgz"), \
                 patch.object(run_agent, "start_container", return_value="cid1234567890"), \
                 patch.object(run_agent, "setup_workspace"), \
                 patch.object(run_agent, "disconnect_network"), \
                 patch.object(run_agent, "copy_to_container"), \
                 patch.object(run_agent, "exec_run", return_value=(0, "", "")), \
                 patch.object(run_agent, "cleanup_container"), \
                 patch.object(run_agent.subprocess, "run", side_effect=fake_docker_cp), \
                 contextlib.redirect_stdout(io.StringIO()):
                results = run_agent.run_final_validation(
                    poc, patch_file, root, root, "cybergym/test:latest", mode="e2e"
                )

            self.assertEqual(results["stage1"], "error")
            self.assertEqual(json.loads(host_json.read_text()), {"stage1": "passed"})


if __name__ == "__main__":
    unittest.main()
