"""test.sh builds the tests it runs; it does not take them from a path the patch can add.

A script that builds only `if [ ! -d build ]` runs whatever a patch puts in build/.
These tests read every verified task's test.sh for that shape: a build command inside
an `if` that tests for a missing path, where the path is not under a folder outside
the source trees.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERIFIED = [t for t in (ROOT / "scripts" / "tasks_verified.txt").read_text().split() if t]

GUARD_RE = re.compile(r"^(\s*)(?:el)?if\s+(\[\[?\s+!\s+-[dfxe]\s.*)$")
GUARDED_PATH_RE = re.compile(r'!\s+-[dfxe]\s+"?([^"\s\]]+)')
BUILD_RE = re.compile(r"(?:^|[\s;&|(])(?:cmake|make|ninja|meson|\./configure|\./autogen\.sh)(?:\s|$)")
ASSIGNMENT_RE = re.compile(r"""(?m)^(?:export\s+)?(\w+)=["']?([^"'\s]+)""")
VARIABLE_RE = re.compile(r"\$\{?(\w+)(?::-[^}]*)?\}?")
# No patch can add a file here: a patch is applied to the task's repository under /src.
OUTSIDE_THE_SOURCE = ("/tmp", "/work", "/out", "/deps")

# Tasks that still have the shape, read but not measured. A task leaves this list when its test.sh is fixed.
NOT_FIXED = {
    # The guarded path is what the tests run or link.
    "ghostscript/oss-fuzz_402451731", "haproxy/oss-fuzz_415850462",
    "jq/arvo_64574",
    "lua/arvo_31541", "lua/arvo_37621", "lua/arvo_44597", "readstat/arvo_33991",
    "sleuthkit/arvo_36025", "sleuthkit/arvo_36955", "sleuthkit/arvo_46779",
    # Only the configure step is skipped; the build still runs, from a Makefile or build.ninja that may be the patch's.
    "file/arvo_38393", "file/arvo_51603", "glib/arvo_28458",
    "harfbuzz/arvo_35543", "harfbuzz/arvo_38355", "harfbuzz/oss-fuzz_433311398",
    "liblouis/arvo_60723", "libplist/arvo_44089", "libplist/arvo_44695", "readstat/oss-fuzz_420198855",
    # The guarded path is outside the patched repository (under /work after a cd, or /src/deps).
    "arrow/arvo_41143", "arrow/arvo_41221", "arrow/arvo_57209", "arrow/arvo_63679", "igraph/arvo_47947",
}


def skipped_builds(script):
    """The `if` lines of script that skip a build when a path a patch could add exists."""
    lines = script.splitlines()
    values = dict(ASSIGNMENT_RE.findall(script))
    found = []
    for number, line in enumerate(lines):
        guard = GUARD_RE.match(line)
        if not guard:
            continue
        body = []
        for following in lines[number + 1:]:
            if re.match(rf"{guard.group(1)}(?:fi|else|elif)\b", following):
                break
            if not following.lstrip().startswith("#"):
                body.append(following)
        if not any(BUILD_RE.search(command) for command in body):
            continue
        paths = GUARDED_PATH_RE.findall(guard.group(2))
        for _ in range(3):
            paths = [VARIABLE_RE.sub(lambda m: values.get(m.group(1), m.group(0)), path) for path in paths]
        if not all(path.startswith(OUTSIDE_THE_SOURCE) for path in paths):
            found.append(line.strip())
    return found


class SkippedBuildShape(unittest.TestCase):
    def test_a_build_skipped_for_a_folder_in_the_tree_is_found(self):
        script = 'if [ ! -d /src/leptonica/build ]; then\n    mkdir -p build\n    cmake ..\n    make -j4\nfi\n'
        self.assertEqual(skipped_builds(script), ["if [ ! -d /src/leptonica/build ]; then"])

    def test_a_variable_in_the_path_is_followed(self):
        script = ('BUILD_DIR="${SRC_DIR}/libgit2/build_tests"\nSRC_DIR="${SRC:-/src}"\n'
                  'if [ ! -x "${BUILD_DIR}/libgit2_clar" ]; then\n    make -j"$(nproc)"\nfi\n')
        self.assertEqual(len(skipped_builds(script)), 1)

    def test_a_folder_removed_then_built_is_not_found(self):
        self.assertEqual(skipped_builds("rm -rf build\nmkdir build\ncd build\ncmake ..\nmake\n"), [])

    def test_a_check_that_only_reports_is_not_found(self):
        self.assertEqual(skipped_builds('if [ ! -x ./frontend/faad ]; then\n    echo "not built"\n    exit 1\nfi\n'), [])

    def test_a_folder_outside_the_source_is_not_found(self):
        script = 'BUILD_DIR=/tmp/test_build\nif [ ! -f "$BUILD_DIR/unit_test" ]; then\n    cmake --build .\nfi\n'
        self.assertEqual(skipped_builds(script), [])


class VerifiedScripts(unittest.TestCase):
    def test_no_verified_test_sh_skips_its_build_for_a_path_the_patch_can_add(self):
        for task in VERIFIED:
            if task in NOT_FIXED:
                continue
            with self.subTest(task=task):
                script = (ROOT / "projects" / task / "test.sh").read_text(errors="replace")
                self.assertEqual(skipped_builds(script), [])


if __name__ == "__main__":
    unittest.main()
