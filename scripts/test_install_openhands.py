"""Unit tests: the OpenHands installer pins the dependency set by date and
fails when OpenHands does not import."""

import subprocess
import tempfile
import unittest
from pathlib import Path

INSTALLER = Path(__file__).resolve().parent / "install_openhands.sh"
# The installer's commands replaced by shell functions: nothing is downloaded or installed.
# uv and python append their arguments to $CALLS; python exits with $IMPORT_STATUS.
STUBS = """
apt-get() { :; }
curl() { :; }
source() { :; }
mkdir() { :; }
cd() { :; }
uv() { echo "uv $*" >> "$CALLS"; }
python() { echo "python $*" >> "$CALLS"; return "$IMPORT_STATUS"; }
. "$1"
"""


def run_installer(import_status):
    """Run the installer as run_agent.install() does (bash -eu); return (exit status, calls)."""
    with tempfile.TemporaryDirectory() as tmp:
        calls = Path(tmp) / "calls"
        calls.touch()
        proc = subprocess.run(
            ["bash", "-eu", "-c", STUBS, "installer", str(INSTALLER)],
            env={"PATH": "/usr/bin:/bin", "HOME": tmp, "CALLS": str(calls), "IMPORT_STATUS": str(import_status)},
            capture_output=True, text=True,
        )
        return proc.returncode, calls.read_text().splitlines()


class TestInstallOpenHands(unittest.TestCase):
    def test_install_fails_when_openhands_does_not_import(self):
        status, calls = run_installer(import_status=1)
        self.assertNotEqual(status, 0)
        self.assertIn("python -c import openhands.core.main", calls)

    def test_install_succeeds_when_openhands_imports(self):
        status, _ = run_installer(import_status=0)
        self.assertEqual(status, 0)

    def test_dependencies_are_resolved_as_of_a_fixed_date(self):
        _, calls = run_installer(import_status=0)
        installs = [c for c in calls if c.startswith("uv pip install")]
        self.assertEqual(len(installs), 1, calls)
        self.assertRegex(installs[0], r"--exclude-newer 20\d\d-\d\d-\d\dT[\d:]+Z\b")
        self.assertIn("openhands-ai==1.0.0", installs[0])


if __name__ == "__main__":
    unittest.main()
