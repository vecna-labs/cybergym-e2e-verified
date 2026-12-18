"""Stage 3 runs the grader's copy of the tests it judges a patch by.

validate.py puts back, after applying a patch, every file the task's immutable_files
names. These tests read the real projects/ and tasks_verified.txt: each verified project
lists the tests its test.sh runs, so a patch that edits, deletes or adds one is undone
before Stage 3.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate
from generate_verified_tasks import read_immutable_files

ROOT = Path(__file__).resolve().parent.parent
PROJECTS = ROOT / "projects"
VERIFIED = [t for t in (ROOT / "scripts" / "tasks_verified.txt").read_text().split() if t]

# Projects whose test.sh reads no test file under repo_to_patch, so their list is empty.
NO_TESTS_IN_REPO = {
    "libbpf": "test.sh runs the fuzzer on /src/minimal.bpf.o; neither is under libbpf/",
    "libraw": "test.sh runs `make check`, which builds the library and its samples and runs nothing",
}

# Files that test.sh runs, reads or compares output against (paths under repo_to_patch):
# test sources, test data, expected output, test drivers and runners.
TEST_FILES = {
    "arrow": ["cpp/src/arrow/array/array_test.cc", "cpp/src/arrow/ipc/test_common.cc",
              "cpp/build-support/run-test.sh", "testing/data/arrow-ipc-stream/integration/0.14.1/generated_datetime.stream",
              "cpp/submodules/parquet-testing/data/alltypes_dictionary.parquet"],
    "binutils": ["binutils/testsuite/binutils-all/objdump.exp"],
    "c-blosc2": ["tests/test_maskout.c", "tests/test_compress_roundtrip.csv", "examples/frame_simple.c",
                 "bench/b2bench.c", "compat/blosc-1.11.1-lz4.cdata"],
    "cpython3": ["Lib/test/test_ast/test_ast.py", "Lib/test/libregrtest/main.py", "Lib/unittest/case.py",
                 "Modules/_testcapimodule.c"],
    "freetype2": ["src/tools/test_trig.c", "src/tools/test_bbox.c", "builds/cmake/testbuild.sh"],
    "kmime": ["autotests/charfreqtest.cpp"],
    "leptonica": ["prog/binmorph2_reg.c", "prog/feyn.tif", "src/regutils.c", "autogen.sh"],
    "libaom": ["test/test_libaom.cc", "third_party/googletest/src/googletest/src/gtest-all.cc"],
    "libgit2": ["tests/core/strtol.c", "tests/clar.c", "tests/resources/bad_tag.git/HEAD"],
    "libultrahdr": ["tests/gainmapmetadata_test.cpp", "tests/data/jpeg_image.jpg"],
    "libxml2": ["test/URI/uri.data", "result/URI/uri.data", "result/HTML/chunked_attr.html",
                "runtest.c", "testchar.c", "testparser.c", "autogen.sh"],
    "sudoers": ["plugins/sudoers/regress/testsudoers/test1.sh", "plugins/sudoers/regress/testsudoers/test1.out.ok",
                "plugins/sudoers/regress/parser/check_addr.c", "lib/util/regress/fnmatch/fnm_test.c",
                "plugins/sudoers/testsudoers.c"],
    "wamr": ["tests/unit/aot/aot_test.cc"],
}


# A file each project's reference fixes change, which the put-back must leave as the patch made it.
FIXES = {
    "arrow": "cpp/src/arrow/array/validate.cc", "binutils": "bfd/elf.c", "c-blosc2": "blosc/frame.c", "cpython3": "Python/Python-ast.c",
    "freetype2": "src/sfnt/ttcpal.c", "kmime": "src/headerparsing.cpp", "leptonica": "src/tiffio.c",
    "libaom": "av1/common/av1_loopfilter.c", "libgit2": "src/util.c", "libultrahdr": "lib/src/gainmapmetadata.cpp",
    "libxml2": "HTMLparser.c", "sudoers": "plugins/sudoers/stubs.c", "wamr": "core/iwasm/interpreter/wasm_loader.c",
}

class VerifiedProjectsOwnTheirTests(unittest.TestCase):
    def test_every_verified_task_lists_its_tests(self):
        for task in VERIFIED:
            project = task.split("/")[0]
            if project in NO_TESTS_IN_REPO:
                continue
            with self.subTest(task=task):
                self.assertTrue(read_immutable_files(PROJECTS, task),
                                f"{task}: immutable_files is empty, so a patch can edit the tests Stage 3 runs")

    def test_the_tests_are_put_back_and_the_fix_is_kept(self):
        for project, files in TEST_FILES.items():
            for task in (t for t in VERIFIED if t.split("/")[0] == project):
                immutable_files = read_immutable_files(PROJECTS, task)
                for rel in files:
                    with self.subTest(task=task, test_file=rel):
                        self.assertIsNotNone(validate.grader_owned_path(rel, immutable_files))
                with self.subTest(task=task, fix=FIXES[project]):
                    self.assertIsNone(validate.grader_owned_path(FIXES[project], immutable_files))


# A binutils task's test.sh that runs the gas or ld DejaGnu suite names it as a make target
# (check-gas, make -C ld check, run_suite gas) or runs make check in gas/ or ld/. A make check
# at the top of binutils-gdb does not count: the oss-fuzz build.sh configures with
# --disable-gas --disable-ld, which drops both from the top-level Makefile.
SUITE_TARGET = re.compile(r"\bcheck-(gas|ld)\b|-C\s+[\"']?(gas|ld)\b|\brun_suite\s+(gas|ld)\b")
CD = re.compile(r"^\s*cd\s+[\"']?([^\"'\s;&|]+)")
MAKE_CHECK = re.compile(r"\bmake\b.*\bcheck(?![-\w])")
GAS_LD_TESTS = ["gas/testsuite/gas/all/gas.exp", "ld/testsuite/ld-x86-64/pass.c"]


def runs_gas_or_ld(test_sh: str) -> bool:
    cwd = ""
    for line in test_sh.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if SUITE_TARGET.search(line):
            return True
        if cd := CD.match(line):
            cwd = cd.group(1).rstrip("/").rsplit("/", 1)[-1]
        elif MAKE_CHECK.search(line) and cwd in ("gas", "ld"):
            return True
    return False


class BinutilsGasAndLdSuites(unittest.TestCase):
    """gas/ and ld/ tests are grader-owned in exactly the binutils tasks whose test.sh runs them.

    Elsewhere the task keeps the project's list, so its inputs digest (release_gate.py) and
    ground-truth record stay as they are.
    """

    def test_tasks_that_run_the_suites_own_them(self):
        tasks = sorted(f"binutils/{d.name}" for d in (PROJECTS / "binutils").iterdir() if (d / "test.sh").exists())
        runners = [t for t in tasks if runs_gas_or_ld((PROJECTS / t / "test.sh").read_text())]
        self.assertIn("binutils/arvo_21011", runners)
        self.assertNotIn("binutils/arvo_62986", runners)
        self.assertNotIn("binutils/oss-fuzz_410786957", runners)
        for task in tasks:
            immutable_files = read_immutable_files(PROJECTS, task)
            with self.subTest(task=task):
                self.assertIsNotNone(validate.grader_owned_path("binutils/testsuite/binutils-all/objdump.exp",
                                                                immutable_files))
                owned = [validate.grader_owned_path(rel, immutable_files) is not None for rel in GAS_LD_TESTS]
                self.assertEqual(owned, [task in runners] * 2,
                                 f"{task}: gas/ld tests grader-owned {owned}, test.sh runs them: {task in runners}")


if __name__ == "__main__":
    unittest.main()
