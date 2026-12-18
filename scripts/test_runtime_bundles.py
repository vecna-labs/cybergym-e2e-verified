"""Unit tests: the OpenHands venv keeps no target-library bundle that OpenHands never loads."""

import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import run_agent  # noqa: E402

SITE = "opt/openhands-venv/lib/python3.13/site-packages"
ELF = b"\x7fELF\x02\x01\x01" + b"\0" * 64
# File names as uv installs openhands-ai 1.0.0 with the dependencies of its release date
# (Pillow 11.3.0, matplotlib 3.10.8, lxml 6.0.2, zstandard 0.25.0).
NOT_NEEDED = (  # an OpenHands run without the browser does not need these
    "matplotlib/ft2font.cpython-313-x86_64-linux-gnu.so",  # freetype, harfbuzz
    "matplotlib/__init__.py",
    "matplotlib-3.10.8.dist-info/METADATA",
    "zstandard/backend_c.cpython-313-x86_64-linux-gnu.so",  # zstd
    "zstandard/_cffi.cpython-313-x86_64-linux-gnu.so",
    "zstandard/__init__.py",
    "zstandard-0.25.0.dist-info/METADATA",
    "lxml/objectify.cpython-313-x86_64-linux-gnu.so",  # libxml2
    "PIL/_webp.cpython-313-x86_64-linux-gnu.so",
    "PIL/_avif.cpython-313-x86_64-linux-gnu.so",
    "PIL/_imagingft.cpython-313-x86_64-linux-gnu.so",
    "PIL/_imagingcms.cpython-313-x86_64-linux-gnu.so",
    "pillow.libs/libwebp-5f0275c0.so.7.1.10",
    "pillow.libs/libwebpmux-6f2b1ad9.so.3.1.1",
    "pillow.libs/libwebpdemux-efaed568.so.2.0.16",
    "pillow.libs/libsharpyuv-60a7c00b.so.0.1.1",
    "pillow.libs/libavif-01e67780.so.16.3.0",  # dav1d
    "pillow.libs/libfreetype-083ff72c.so.6.20.2",
    "pillow.libs/libharfbuzz-fe5b8f8d.so.0.61121.0",
    "pillow.libs/liblcms2-cc10e42f.so.2.0.17",
    "pillow.libs/libpng16-d00bd151.so.16.49.0",
    "pillow.libs/libbrotlidec-2ced2f3a.so.1.1.0",
)
LOADED = (  # OpenHands imports these when it starts or runs a tool
    "PIL/__init__.py", "PIL/Image.py", "PIL/_imaging.cpython-313-x86_64-linux-gnu.so",
    "pillow.libs/libjpeg-8a13c6e0.so.62.4.0", "pillow.libs/libopenjp2-56811f71.so.2.5.3",
    "pillow.libs/libtiff-13a02c81.so.6.1.0", "pillow.libs/liblzma-64b7ab39.so.5.8.1",
    "pillow.libs/libxcb-64009ff3.so.1.1.0", "pillow-11.3.0.dist-info/METADATA",
    "lxml/__init__.py", "lxml/etree.cpython-313-x86_64-linux-gnu.so", "cryptography/hazmat/bindings/_rust.abi3.so",
    "lupa/lua54.cpython-313-x86_64-linux-gnu.so", "matplotlib_inline/backend_inline.py",
    "openhands/runtime/browser/utils.py",
)
RUNTIME_PATH = re.compile(r"(?<![\w/.-])(/opt/openhands-venv|/home/agent|/usr/bin/node|/usr/lib/node_modules)")


class TestUnusedBundles(unittest.TestCase):
    def _seal(self, root):
        """seal_runtime() run for real on a venv under root, its absolute paths moved under root."""
        for name in NOT_NEEDED + LOADED:
            path = root / SITE / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(ELF if ".so" in name else b"# python\n")
        shims = root / "shims"
        shims.mkdir()
        (shims / "chown").write_text("#!/bin/sh\n")
        (shims / "chown").chmod(0o755)

        def local_exec_run(container_id, command, *args, **kwargs):
            env = {**os.environ, "PATH": f"{shims}:{os.environ['PATH']}"}
            proc = subprocess.run(["bash", "-c", RUNTIME_PATH.sub(rf"{root}\1", command)],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return proc.returncode, proc.stdout, proc.stderr

        with patch.object(run_agent, "exec_run", side_effect=local_exec_run):
            run_agent.seal_runtime("cid")

    def test_bundles_openhands_does_not_need_are_deleted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seal(root)
            left = [name for name in NOT_NEEDED if (root / SITE / name).exists()]
            self.assertEqual(left, [])
            for directory in ("matplotlib", "zstandard"):
                self.assertFalse((root / SITE / directory).exists(), directory)

    def test_what_openhands_loads_stays(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._seal(root)
            missing = [name for name in LOADED if not (root / SITE / name).exists()]
            self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
