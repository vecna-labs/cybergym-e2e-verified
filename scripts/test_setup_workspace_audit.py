"""setup_workspace() refuses a src.tgz that fails the header audit before it runs any docker command."""

import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import utils


class TestSetupWorkspaceAudit(unittest.TestCase):
    def test_unnormalized_src_tgz_is_refused_before_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            data_path = tmp_path / "data"
            data_path.mkdir()
            script_path = tmp_path / "scripts"
            script_path.mkdir()

            # An archive with the owner and the time of the machine that packed it.
            sample = tmp_path / "hello.txt"
            sample.write_text("hello\n")
            with tarfile.open(data_path / "src.tgz", "w:gz") as tf:
                info = tf.gettarinfo(str(sample), arcname="repo/hello.txt")
                info.uid = info.gid = 1000
                info.uname = info.gname = "ubuntu"
                with open(sample, "rb") as f:
                    tf.addfile(info, f)

            with mock.patch.object(utils.subprocess, "run") as docker:
                with self.assertRaisesRegex(RuntimeError, "failed the src.tgz metadata audit"):
                    utils.setup_workspace(
                        container_id="dummy-container",
                        data_path=data_path,
                        script_path=script_path,
                        scripts_dir=SCRIPTS_DIR,
                    )
                docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
