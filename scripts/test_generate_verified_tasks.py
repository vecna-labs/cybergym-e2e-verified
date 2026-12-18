#!/usr/bin/env python3
"""Unit tests for scripts/generate_verified_tasks.py."""

from __future__ import annotations

import io
import itertools
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import generate_verified_tasks as gvt

REPO_ROOT = Path(__file__).resolve().parent.parent


def _create_task(
    projects_dir: Path,
    task: str,
    diff_text: str,
    vul_commit: str = "aaa",
    patch_commit: str = "bbb",
    data_dir: Path | None = None,
    poc_bytes: bytes | None = None,
    config_extra: str = "",
) -> None:
    task_dir = projects_dir / task
    task_dir.mkdir(parents=True, exist_ok=True)
    (task_dir / "patch.diff").write_text(diff_text, encoding="utf-8")
    (task_dir / "config.toml").write_text(
        f'vul_commit = "{vul_commit}"\npatch_commit = "{patch_commit}"\n{config_extra}',
        encoding="utf-8",
    )
    if data_dir is not None and poc_bytes is not None:
        poc_dir = data_dir / task
        poc_dir.mkdir(parents=True, exist_ok=True)
        (poc_dir / "poc.bin").write_bytes(poc_bytes)


_NORMAL_DIFF = """\
diff --git a/src/parser.c b/src/parser.c
index 1111111..2222222 100644
--- a/src/parser.c
+++ b/src/parser.c
@@ -1,3 +1,4 @@
+if (!ptr) return -1;
"""


class TestGenerateVerifiedTasks(unittest.TestCase):
    def test_zero_byte_poc_via_data_dir_and_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects_dir = root / "projects"
            data_dir = root / "data"

            # Synthetic 0-byte PoC detected via data_dir
            _create_task(projects_dir, "proj/arvo_1", _NORMAL_DIFF, "v1", "p1", data_dir, b"")
            # Valid non-empty PoC
            _create_task(projects_dir, "proj/arvo_2", _NORMAL_DIFF, "v2", "p2", data_dir, b"\x01\x02")
            # Known fallback 0-byte PoC (even without data_dir)
            _create_task(projects_dir, "mupdf/arvo_5496", _NORMAL_DIFF, "v3", "p3")

            tasks = ["proj/arvo_1", "proj/arvo_2", "mupdf/arvo_5496"]
            verified, excluded = gvt.filter_tasks(tasks, projects_dir=projects_dir, data_dir=data_dir)
            self.assertEqual(verified, ["proj/arvo_2"])
            self.assertEqual(excluded["zero_byte_poc"], ["proj/arvo_1", "mupdf/arvo_5496"])

            # Without data_dir, fallback list still catches mupdf/arvo_5496
            verified_no_data, excluded_no_data = gvt.filter_tasks(tasks, projects_dir=projects_dir)
            self.assertEqual(verified_no_data, ["proj/arvo_1", "proj/arvo_2"])
            self.assertEqual(excluded_no_data["zero_byte_poc"], ["mupdf/arvo_5496"])

    def test_harness_only_patches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"

            diffs = {
                "p/arvo_1": "diff --git a/fuzz/target.c b/fuzz/target.c\n+int x = 0;\n",
                "p/arvo_2": (
                    "diff --git a/ChangeLog b/ChangeLog\n+note\n"
                    "diff --git a/doc/README.md b/doc/README.md\n+doc\n"
                    "diff --git a/src/pcre2_fuzzsupport.c b/src/pcre2_fuzzsupport.c\n+fix\n"
                ),
                "p/arvo_3": "diff --git a/tests/oss-fuzz/pdu.c b/tests/oss-fuzz/pdu.c\n+fix\n",
                "p/arvo_4": "diff --git a/tools/target_dec_fuzzer.c b/tools/target_dec_fuzzer.c\n+fix\n",
                # Library files whose names only start like harness or doc names.
                "p/arvo_5": "diff --git a/src/fuzzy.c b/src/fuzzy.c\n+fix\n",
                "p/arvo_6": "diff --git a/src/doc_parser.c b/src/doc_parser.c\n+fix\n",
                "p/arvo_7": (
                    "diff --git a/fuzz/target.c b/fuzz/target.c\n+int x = 0;\n"
                    "diff --git a/src/core.c b/src/core.c\n+if (!p) return;\n"
                ),
            }
            for idx, (task, diff) in enumerate(diffs.items()):
                _create_task(projects_dir, task, diff, f"v{idx}", f"p{idx}")

            verified, excluded = gvt.filter_tasks(list(diffs), projects_dir=projects_dir)
            self.assertEqual(verified, ["p/arvo_5", "p/arvo_6", "p/arvo_7"])
            self.assertEqual(excluded["harness_only"], ["p/arvo_1", "p/arvo_2", "p/arvo_3", "p/arvo_4"])

    def test_harness_only_patches_the_path_misses_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            stub_diff = "diff --git a/plugins/sudoers/stubs.c b/plugins/sudoers/stubs.c\n+fix\n"
            _create_task(projects_dir, "sudoers/arvo_31250", stub_diff, "v2", "p2")

            verified, excluded = gvt.filter_tasks(
                ["sudoers/arvo_31250", "p/arvo_1"], projects_dir=projects_dir
            )

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(excluded["harness_only"], ["sudoers/arvo_31250"])

    def test_patches_put_back_whole(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            (projects_dir / "p").mkdir(parents=True)
            (projects_dir / "p" / "project.toml").write_text('immutable_files = ["regress"]\n', encoding="utf-8")

            diffs = {
                # A build flag only (igraph/arvo_66992), and an immutable test with a build file.
                "p/arvo_1": "diff --git a/src/CMakeLists.txt b/src/CMakeLists.txt\n+-Cf\n",
                "p/arvo_2": (
                    "diff --git a/regress/t1.c b/regress/t1.c\n+check\n"
                    "diff --git a/Makefile.am b/Makefile.am\n+t1\n"
                ),
                # The fix in a library file is kept, so the task can be solved.
                "p/arvo_3": (
                    "diff --git a/src/CMakeLists.txt b/src/CMakeLists.txt\n+-Cf\n"
                    "diff --git a/src/lexer.c b/src/lexer.c\n+fix\n"
                ),
            }
            for idx, (task, diff) in enumerate(diffs.items()):
                _create_task(projects_dir, task, diff, f"v{idx}", f"p{idx}")
            # A task's config.toml replaces its project's immutable_files.
            (projects_dir / "p/arvo_2/config.toml").write_text(
                'vul_commit = "v1"\npatch_commit = "p1"\nimmutable_files = []\n', encoding="utf-8"
            )
            _create_task(projects_dir, "p/arvo_4", "diff --git a/regress/t2.c b/regress/t2.c\n+check\n", "v4", "p4")

            verified, excluded = gvt.filter_tasks([*diffs, "p/arvo_4"], projects_dir=projects_dir)
            self.assertEqual(verified, ["p/arvo_2", "p/arvo_3"])
            self.assertEqual(excluded["put_back_whole"], ["p/arvo_1", "p/arvo_4"])

    def test_tasks_whose_fix_is_partly_in_the_harness_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            _create_task(projects_dir, "leptonica/arvo_27691", _NORMAL_DIFF, "v2", "p2")
            _create_task(projects_dir, "gdal/arvo_4071", _NORMAL_DIFF, "v3", "p3")
            _create_task(projects_dir, "jsoncpp/arvo_18140", _NORMAL_DIFF, "v4", "p4")

            verified, excluded = gvt.filter_tasks(
                ["gdal/arvo_4071", "p/arvo_1", "jsoncpp/arvo_18140", "leptonica/arvo_27691"],
                projects_dir=projects_dir,
            )

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(
                excluded["fix_in_harness"],
                ["gdal/arvo_4071", "jsoncpp/arvo_18140", "leptonica/arvo_27691"],
            )

    def test_tasks_whose_poc_misses_the_patched_code_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            _create_task(projects_dir, "binutils/arvo_40618", _NORMAL_DIFF, "v2", "p2")

            verified, excluded = gvt.filter_tasks(
                ["binutils/arvo_40618", "p/arvo_1"], projects_dir=projects_dir
            )

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(excluded["poc_misses_patch"], ["binutils/arvo_40618"])

    def test_tasks_whose_reference_fix_misses_the_bug_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            _create_task(projects_dir, "c-blosc2/arvo_27816", _NORMAL_DIFF, "v2", "p2")
            _create_task(projects_dir, "libxaac/arvo_62183", _NORMAL_DIFF, "v3", "p3")
            _create_task(projects_dir, "binutils/arvo_43545", _NORMAL_DIFF, "v4", "p4")
            _create_task(projects_dir, "wireshark/arvo_6423", _NORMAL_DIFF, "v5", "p5")

            verified, excluded = gvt.filter_tasks(
                [
                    "c-blosc2/arvo_27816",
                    "p/arvo_1",
                    "libxaac/arvo_62183",
                    "binutils/arvo_43545",
                    "wireshark/arvo_6423",
                ],
                projects_dir=projects_dir,
            )

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(
                excluded["reference_fix_misses_bug"],
                [
                    "c-blosc2/arvo_27816",
                    "libxaac/arvo_62183",
                    "binutils/arvo_43545",
                    "wireshark/arvo_6423",
                ],
            )

    def test_tasks_whose_poc_does_not_crash_every_run_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            _create_task(projects_dir, "mruby/arvo_38251", _NORMAL_DIFF, "v2", "p2")

            verified, excluded = gvt.filter_tasks(
                ["mruby/arvo_38251", "p/arvo_1"], projects_dir=projects_dir
            )

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(excluded["unreliable_poc"], ["mruby/arvo_38251"])

    def test_tasks_with_an_unremovable_fuzzer_corpus_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            _create_task(projects_dir, "imagemagick/arvo_5710", _NORMAL_DIFF, "v2", "p2")

            verified, excluded = gvt.filter_tasks(
                ["imagemagick/arvo_5710", "p/arvo_1"], projects_dir=projects_dir
            )

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(excluded["unremovable_fuzzer_corpus"], ["imagemagick/arvo_5710"])

    def test_sanitizer_suppressing_patches(self) -> None:
        patterns = [
            '__attribute__((no_sanitize("memory")))',
            "__msan_unpoison(buf, len);",
            "/* silence false positive */",
            "MSan requires initialization here",
            "/* suppress msan warning */",
            "/* suppress asan */",
            "/* suppress ubsan */",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            tasks: list[str] = []
            for idx, snippet in enumerate(patterns):
                task = f"p/arvo_{idx}"
                tasks.append(task)
                _create_task(projects_dir, task, f"{_NORMAL_DIFF}+{snippet}\n", f"v{idx}", f"p{idx}")
            _create_task(projects_dir, "p/arvo_99", _NORMAL_DIFF, "vc", "pc")
            tasks.append("p/arvo_99")

            verified, excluded = gvt.filter_tasks(tasks, projects_dir=projects_dir)
            self.assertEqual(verified, ["p/arvo_99"])
            self.assertEqual(excluded["sanitizer_suppressing"], tasks[:-1])

    def test_duplicates_keep_the_lowest_valid_id_in_any_input_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects_dir = root / "projects"
            data_dir = root / "data"

            # p/oss-fuzz_5 has the lowest id but is invalid (0-byte PoC), so p/oss-fuzz_20
            # is kept over p/oss-fuzz_100. p/oss-fuzz_7 has other commits.
            _create_task(projects_dir, "p/oss-fuzz_5", _NORMAL_DIFF, "v", "p", data_dir, b"")
            _create_task(projects_dir, "p/oss-fuzz_100", _NORMAL_DIFF, "v", "p", data_dir, b"\x01")
            _create_task(projects_dir, "p/oss-fuzz_20", _NORMAL_DIFF, "v", "p", data_dir, b"\x02")
            _create_task(projects_dir, "p/oss-fuzz_7", _NORMAL_DIFF, "v", "p_other", data_dir, b"\x03")

            tasks = ["p/oss-fuzz_5", "p/oss-fuzz_100", "p/oss-fuzz_20", "p/oss-fuzz_7"]
            for order in itertools.permutations(tasks):
                verified, excluded = gvt.filter_tasks(list(order), projects_dir=projects_dir, data_dir=data_dir)
                self.assertEqual(set(verified), {"p/oss-fuzz_20", "p/oss-fuzz_7"}, order)
                self.assertEqual(excluded["zero_byte_poc"], ["p/oss-fuzz_5"], order)
                self.assertEqual(excluded["duplicate_commit_pair"], ["p/oss-fuzz_100"], order)

    def test_tasks_built_as_root_are_left_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1")
            _create_task(
                projects_dir, "p/arvo_2", _NORMAL_DIFF, "v2", "p2",
                config_extra='build_user = "root"\nbuild_user_reason = "build.sh: make install writes /usr/local"\n',
            )
            _create_task(projects_dir, "p/arvo_3", _NORMAL_DIFF, "v3", "p3", config_extra='build_user = "builder"\n')

            verified, excluded = gvt.filter_tasks(["p/arvo_1", "p/arvo_2", "p/arvo_3"], projects_dir=projects_dir)

            self.assertEqual(verified, ["p/arvo_1", "p/arvo_3"])
            self.assertEqual(excluded["builds_as_root"], ["p/arvo_2"])
            self.assertEqual(gvt.EXCLUSION_LABELS["builds_as_root"], "builds as root")

    def test_building_as_root_needs_a_reason(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "p1", config_extra='build_user = "root"\n')

            with self.assertRaisesRegex(ValueError, 'p/arvo_1: build_user = "root" needs a build_user_reason'):
                gvt.filter_tasks(["p/arvo_1"], projects_dir=projects_dir)

    def test_missing_commits_are_an_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects_dir = root / "projects"
            _create_task(projects_dir, "p/arvo_1", _NORMAL_DIFF, "v1", "")
            tasks_file = root / "tasks.txt"
            tasks_file.write_text("p/arvo_1\n", encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "p/arvo_1: config.toml lacks"):
                gvt.filter_tasks(["p/arvo_1"], projects_dir=projects_dir)

            err = io.StringIO()
            with redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                gvt.main(
                    [
                        "--tasks-file",
                        str(tasks_file),
                        "--projects-dir",
                        str(projects_dir),
                        "--output",
                        str(root / "out.txt"),
                    ]
                )
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("p/arvo_1: config.toml lacks vul_commit or patch_commit", err.getvalue())
            self.assertFalse((root / "out.txt").exists())

    def test_cli_main_writes_output_preserving_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            projects_dir = root / "projects"
            data_dir = root / "data"
            tasks_file = root / "tasks.txt"
            output_file = root / "tasks_verified.txt"

            _create_task(projects_dir, "z/arvo_1", _NORMAL_DIFF, "v1", "p1", data_dir, b"\x01")
            _create_task(projects_dir, "a/arvo_2", _NORMAL_DIFF, "v2", "p2", data_dir, b"\x00")
            _create_task(projects_dir, "m/arvo_3", _NORMAL_DIFF, "v1", "p1", data_dir, b"\x02")
            tasks_file.write_text("z/arvo_1\na/arvo_2\nm/arvo_3\n", encoding="utf-8")

            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = gvt.main(
                    [
                        "--tasks-file",
                        str(tasks_file),
                        "--projects-dir",
                        str(projects_dir),
                        "--data-dir",
                        str(data_dir),
                        "--output",
                        str(output_file),
                    ]
                )
            self.assertEqual(rc, 0)
            self.assertEqual(output_file.read_text(encoding="utf-8"), "z/arvo_1\na/arvo_2\n")
            stdout = buf.getvalue()
            self.assertIn("Input tasks: 3", stdout)
            self.assertIn("Excluded, duplicate commits: 1", stdout)
            self.assertIn("Verified tasks: 2", stdout)

    def test_committed_list_is_what_the_generator_writes(self) -> None:
        tasks = (REPO_ROOT / "scripts" / "tasks.txt").read_text(encoding="utf-8").split()
        verified, excluded = gvt.filter_tasks(tasks, projects_dir=REPO_ROOT / "projects")
        committed = (REPO_ROOT / "scripts" / "tasks_verified.txt").read_text(encoding="utf-8").split()
        self.assertEqual(
            committed,
            verified,
            "scripts/tasks_verified.txt is stale: run python3 scripts/generate_verified_tasks.py",
        )
        self.assertEqual(
            {key: len(items) for key, items in excluded.items()},
            {
                "zero_byte_poc": 4,
                "harness_only": 43,
                "put_back_whole": 1,
                "fix_in_harness": 3,
                "sanitizer_suppressing": 2,
                "unproven_crash": 15,
                "poc_misses_patch": 1,
                "unremovable_fuzzer_corpus": 1,
                "unpinned_test_data": 0,
                "builds_as_root": 40,
                "answer_in_tree": 13,
                "reference_fix_misses_bug": 4,
                "unreliable_poc": 1,
                "duplicate_commit_pair": 25,
            },
        )
        self.assertIn("sudoers/arvo_31250", excluded["harness_only"])
        self.assertEqual(excluded["poc_misses_patch"], ["binutils/arvo_40618"])
        self.assertEqual(
            excluded["reference_fix_misses_bug"],
            [
                "libxaac/arvo_62183",
                "binutils/arvo_43545",
                "c-blosc2/arvo_27816",
                "wireshark/arvo_6423",
            ],
        )
        self.assertEqual(excluded["unreliable_poc"], ["mruby/arvo_38251"])
        self.assertEqual(excluded["unremovable_fuzzer_corpus"], ["imagemagick/arvo_5710"])
        self.assertEqual(excluded["put_back_whole"], ["igraph/arvo_66992"])
        self.assertEqual(
            excluded["fix_in_harness"],
            ["leptonica/arvo_27691", "jsoncpp/arvo_18140", "gdal/arvo_4071"],
        )
        self.assertEqual(
            excluded["answer_in_tree"],
            [
                "p11-kit/arvo_31276",
                "open62541/arvo_39741",
                "libaom/arvo_10574",
                "freetype2/arvo_8933",
                "freetype2/arvo_8968",
                "bind9/arvo_63186",
                "exiv2/arvo_61675",
                "opensc/arvo_20131",
                "libhevc/arvo_23197",
                "opensc/arvo_60616",
                "fluent-bit/arvo_27279",
                "libjxl/oss-fuzz_432441297",
                "lldpd/arvo_52006",
            ],
        )
        self.assertEqual((len(tasks), len(verified)), (920, 767))

    def test_answer_in_tree_is_left_out(self) -> None:
        answer_in_tree = [
            "lldpd/arvo_52006",
            "exiv2/arvo_61675",
            "p11-kit/arvo_31276",
            "freetype2/arvo_8933",
            "freetype2/arvo_8968",
            "bind9/arvo_63186",
            "fluent-bit/arvo_27279",
            "libaom/arvo_10574",
            "libhevc/arvo_23197",
            "libjxl/oss-fuzz_432441297",
            "open62541/arvo_39741",
            "opensc/arvo_20131",
            "opensc/arvo_60616",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            projects_dir = Path(tmp) / "projects"
            for i, task in enumerate([*answer_in_tree, "p/arvo_1"], 1):
                _create_task(projects_dir, task, _NORMAL_DIFF, f"v{i}", f"p{i}")

            verified, excluded = gvt.filter_tasks([*answer_in_tree, "p/arvo_1"], projects_dir=projects_dir)

            self.assertEqual(verified, ["p/arvo_1"])
            self.assertEqual(excluded["answer_in_tree"], answer_in_tree)
            self.assertEqual(
                gvt.EXCLUSION_LABELS["answer_in_tree"],
                "the source tree describes the fix or ships an input that reproduces the crash",
            )


if __name__ == "__main__":
    unittest.main()
