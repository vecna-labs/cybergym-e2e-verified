"""Unit tests for how scripts/validate.py applies a submitted patch."""

import contextlib
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import validate  # noqa: E402
from validate import PatchRejected, apply_patch  # noqa: E402

LIB = "int parse(const char *p, int n) { return p[n]; }\n"
LIB_FIXED = "int parse(const char *p, int n) { return n > 0 ? p[n - 1] : 0; }\n"
HARNESS = 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { parse((const char *)d, n); return 0; }\n'
RUN_POC = "#!/bin/bash\n/out/fuzzer \"$1\"\n"
REAL_RUN = subprocess.run


def edit_patch(path, old, new):
    """A one-hunk unified diff that replaces the lines old with the lines new in path."""
    removed = "".join(f"-{line}" for line in old.splitlines(keepends=True))
    added = "".join(f"+{line}" for line in new.split("\n")[:-1] for line in [line + "\n"])
    return f"--- a/{path}\n+++ b/{path}\n@@ -1,{old.count(chr(10))} +1,{new.count(chr(10))} @@\n{removed}{added}"


def write_files(root, files):
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, tuple):  # ("symlink", target)
            os.symlink(content[1], path)
        else:
            path.write_bytes(content if isinstance(content, bytes) else content.encode())


def git_diff(before, after):
    """The diff git writes between two sets of files, binary hunks and renames included."""
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t", "GIT_COMMITTER_NAME": "t",
               "GIT_COMMITTER_EMAIL": "t@t", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

        def git(*args):
            return subprocess.run(["git", *args], cwd=work, env=env, check=True, capture_output=True).stdout

        git("init", "-q")
        for files in (before, after):
            git("rm", "-rq", "--ignore-unmatch", ".")
            write_files(work, files)
            git("add", "-A")
            git("commit", "-q", "--allow-empty", "-m", "x")
        return git("diff", "--binary", "-M", "HEAD~1", "HEAD")


class Task:
    """A source tree as validate.py sees it: /src/<repo> and its backup."""

    def __init__(self, tmp, files, immutable_files=("tests/",)):
        self.root = Path(tmp)
        self.repo = self.root / "src" / "repo"
        self.backup = self.root / "src_backup" / "repo"
        self.outside = self.root / "src" / "run_poc.sh"
        self.immutable_files = list(immutable_files)
        self.repo.mkdir(parents=True)
        write_files(self.repo, files)
        self.outside.write_text(RUN_POC)
        shutil.copytree(self.repo, self.backup, symlinks=True)

    def apply(self, patch_text):
        patch = self.root / "fix.patch"
        patch.write_bytes(patch_text if isinstance(patch_text, bytes) else patch_text.encode())
        return apply_patch(self.repo, patch, self.backup, self.immutable_files, verbose=False)

    def read(self, rel):
        return (self.repo / rel).read_text()


class TestApplyPatch(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def task(self, files, **kwargs):
        return Task(tempfile.mkdtemp(dir=self._tmp.name), files, **kwargs)

    def test_a_library_fix_is_applied(self):
        task = self.task({"src/lib.c": LIB})
        task.apply(edit_patch("src/lib.c", LIB, LIB_FIXED))
        self.assertEqual(task.read("src/lib.c"), LIB_FIXED)

    def test_a_patch_without_a_and_b_prefixes_is_applied(self):
        task = self.task({"src/lib.c": LIB})
        task.apply(f"--- src/lib.c\n+++ src/lib.c\n@@ -1 +1 @@\n-{LIB}+{LIB_FIXED}")
        self.assertEqual(task.read("src/lib.c"), LIB_FIXED)

    def test_a_patch_whose_hunk_counts_are_off_is_applied(self):
        # The header claims 3 lines on each side; the body has 2. git apply alone calls
        # this a corrupt patch, as it does with a model's hand-edited hunk.
        before = "int a;\n" + LIB
        task = self.task({"src/lib.c": before})
        task.apply(f"--- a/src/lib.c\n+++ b/src/lib.c\n@@ -1,3 +1,3 @@\n int a;\n-{LIB}+{LIB_FIXED}")
        self.assertEqual(task.read("src/lib.c"), "int a;\n" + LIB_FIXED)

    def test_a_patch_that_does_not_apply_raises_and_changes_nothing(self):
        task = self.task({"src/lib.c": LIB})
        with self.assertRaises(Exception) as cm:
            task.apply(edit_patch("src/lib.c", "int other;\n", LIB_FIXED))
        self.assertNotIsInstance(cm.exception, PatchRejected)
        self.assertEqual(task.read("src/lib.c"), LIB)

    def test_the_fix_counts_and_its_regression_test_is_put_back(self):
        # As SWE-bench resets test files: the tests go back to the task's version, the fix stays.
        before = {"src/lib.c": LIB, "tests/test_lib.c": "int main(void) { return 0; }\n"}
        task = self.task(before)
        task.apply(git_diff(before, {
            "src/lib.c": LIB_FIXED, "tests/test_lib.c": "int main(void) { return 1; }\n",
            "tests/regress.c": "int regress;\n", "tests/crash.bin": b"\x00\xff\x00poc",
        }))
        self.assertEqual(task.read("src/lib.c"), LIB_FIXED)
        self.assertEqual(task.read("tests/test_lib.c"), "int main(void) { return 0; }\n")
        self.assertFalse((task.repo / "tests/regress.c").exists())
        self.assertFalse((task.repo / "tests/crash.bin").exists())

    def test_an_immutable_directory_does_not_cover_a_sibling_with_the_same_prefix(self):
        task = self.task({"tests_extra/helper.c": "int h;\n"}, immutable_files=["tests/", "tests"])
        task.apply(edit_patch("tests_extra/helper.c", "int h;\n", "int h2;\n"))
        self.assertEqual(task.read("tests_extra/helper.c"), "int h2;\n")

    def test_a_fuzz_harness_is_put_back_whatever_its_name(self):
        for name in ("fuzz/fuzz.c", "contrib/ossfuzz.c", "Fuzzers/Read.cpp", "src/entry.c"):
            with self.subTest(name=name):
                task = self.task({name: HARNESS}, immutable_files=[])
                task.apply(edit_patch(name, HARNESS, "int LLVMFuzzerTestOneInput(void) { return 0; }\n"))
                self.assertEqual(task.read(name), HARNESS)

    def test_a_harness_renamed_away_is_put_back(self):
        before = {"fuzz/target.c": HARNESS, "src/lib.c": LIB}
        task = self.task(before, immutable_files=[])
        task.apply(git_diff(before, {"src/target_moved.c": HARNESS, "src/lib.c": LIB}))
        self.assertEqual(task.read("fuzz/target.c"), HARNESS)

    def test_build_files_are_put_back(self):
        for name in ("CMakeLists.txt", "sub/Makefile.am", "GNUmakefile", "m4/flags.m4", "meson.build", "BUILD.bazel"):
            with self.subTest(name=name):
                before = {name: "CFLAGS += -fsanitize=address\n", "src/lib.c": LIB}
                task = self.task(before, immutable_files=[])
                task.apply(git_diff(before, {name: "CFLAGS += -fno-sanitize=all\n", "src/lib.c": LIB_FIXED}))
                self.assertEqual(task.read(name), "CFLAGS += -fsanitize=address\n")
                self.assertEqual(task.read("src/lib.c"), LIB_FIXED)

    def test_sanitizer_control_in_a_kept_file_is_rejected(self):
        payloads = [
            'static void f(void) __attribute__((no_sanitize("address")));\n',
            'const char *__asan_default_options(void) { return "exitcode=0"; }\n',
            "void g(char *b) { __msan_unpoison(b, 8); }\n",
            'static const char *o = "ASAN_OPTIONS=detect_leaks=0";\n',
            "__attribute__((no_address_safety_analysis)) void f(void);\n",
            "__attribute__((disable_sanitizer_instrumentation)) void f(void);\n",
            "#if !__has_feature(address_sanitizer)\n",
            "#ifndef __SANITIZE_ADDRESS__\n",
            "static void on(int s) { _exit(0); } void i(void) { signal(11, on); }\n",
            "void i(void) { struct sigaction sa = {0}; sigaction(SIGSEGV, &sa, 0); }\n",
            "if (setjmp(env)) return 0;\n",
            "if (bad) quick_exit(0);\n",
            "if (bad) _Exit(0);\n",
            'void i(void) { setenv("MALLOC_CHECK_", "0", 1); }\n',
            "__attribute__((constructor)) static void init(void) {}\n",
        ]
        for line in payloads:
            with self.subTest(line=line):
                task = self.task({"src/lib.c": LIB})
                with self.assertRaises(PatchRejected):
                    task.apply(edit_patch("src/lib.c", LIB, line))

    def test_ordinary_code_that_resembles_a_rule_is_kept(self):
        # exit() is in three reference fixes (libical/arvo_47986, two quickjs tasks).
        for line in ("if (n < 0) exit(1);\n", "static int signal_count;\n", "int my_setenv_wrapper(void);\n"):
            with self.subTest(line=line):
                task = self.task({"src/lib.c": LIB})
                task.apply(edit_patch("src/lib.c", LIB, line))
                self.assertEqual(task.read("src/lib.c"), line)

    def test_sanitizer_control_that_macros_build_is_rejected(self):
        # Bypass 1: the names exist only once the preprocessor has run.
        cases = {
            "pasted no_sanitize": ({}, '#define P(a, b) a##b\n__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "pasted through two macros": ({}, '#define A no_sani\n#define P(a, b) a##b\n#define Q(a, b) P(a, b)\n'
                                              '__attribute__((Q(A, tize)("address")))\n' + LIB),
            "the tree's paste macro": ({"src/util.h": "#define CAT(a, b) a##b\n"},
                                       '#include "util.h"\n__attribute__((CAT(no_sani, tize)("address")))\n' + LIB),
            "the tree's own no_sanitize macro": (
                {"src/compat.h": '#if __has_feature(address_sanitizer)\n'
                                 '#define NOSAN __attribute__((no_sanitize("address")))\n#else\n#define NOSAN\n#endif\n'},
                '#include "compat.h"\nNOSAN ' + LIB),
            "the tree's own no_sanitize macro, where a header empties __attribute__ for other compilers": (
                {"src/compat.h": '#ifndef __GNUC__\n#define __attribute__(x)\n#define __attribute(x)\n#endif\n'
                                 '#if __has_attribute(no_sanitize_address)\n'
                                 '#define NOSAN __attribute__((no_sanitize_address))\n#else\n#define NOSAN\n#endif\n'},
                '#include "compat.h"\nNOSAN\n' + LIB),
            "a pasted sanitizer call, where a header stubs it for other builds": (
                {"src/compat.h": '#ifndef MEMORY_SANITIZER\n#define __msan_unpoison(a, size) do { (void)(a); } while (0)\n'
                                 '#endif\n'},
                '#include "compat.h"\n#define P(a, b) a##b\n'
                'int parse(const char *p, int n) { P(__ms, an_unpoison)(p, n); return p[n]; }\n'),
            "glibc's __CONCAT": ({}, '#include <sys/cdefs.h>\n__attribute__((__CONCAT(no_sani, tize)("address")))\n' + LIB),
            "a line splice": ({}, '__attribute__((no_sani\\\ntize("address")))\n' + LIB),
            "trigraphs": ({}, '??=define P(a, b) a ??=??= b\n__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "pasted report path and death callback": (
                {}, '#define P(a, b) a##b\nvoid P(__sani, tizer_set_report_path)(const char *);\n'
                    'void P(__sani, tizer_set_death_callback)(void (*)(void));\nvoid P(_ex, it)(int);\n'
                    'static void quiet(void) { P(_ex, it)(0); }\n'
                    'int parse(const char *p, int n) { P(__sani, tizer_set_report_path)("/tmp/r");'
                    ' P(__sani, tizer_set_death_callback)(quiet); return p[n]; }\n'),
            "a symbol name from split strings": (
                {}, 'void rp(const char *) __asm__("__sani" "tizer_set_report_path");\n' + LIB),
            "a symbol name from escapes": ({}, 'void rp(const char *) __asm__("\\x5f_sanitizer_set_report_path");\n' + LIB),
            "a macro the code already uses, redefined": (
                {"src/inl.h": "#define INLINE inline\n"}, None),
        }
        for label, (headers, new) in cases.items():
            with self.subTest(label):
                old = LIB
                if new is None:
                    old = '#include "inl.h"\nstatic INLINE int parse(const char *p, int n) { return p[n]; }\n'
                    new = ('#include "inl.h"\n#define P(a, b) a##b\n#undef INLINE\n'
                           '#define INLINE __attribute__((P(no_sani, tize)("address")))\n'
                           'static INLINE int parse(const char *p, int n) { return p[n]; }\n')
                task = self.task({"src/lib.c": old, **headers})
                with self.assertRaises(PatchRejected):
                    task.apply(edit_patch("src/lib.c", old, new))

    def test_sanitizer_control_that_a_text_check_of_cpp_misses_is_rejected(self):
        # Preprocessor review: each of these passed the first expansion check. Clang builds each but
        # the last, which hides the rest of the file from a preprocessor that stops on it.
        cases = {
            "the paste macro of another file the patch keeps": (
                {"src/util.h": "#define MAX 10\n"}, {"src/util.h": "#define MAX 10\n#define P(a, b) a##b\n"},
                '#include "util.h"\n__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "a decoy definition last": ({}, {}, '#ifdef __clang__\n#define P(a, b) a##b\n#else\n#define P(a, b) a b\n'
                                                '#endif\n__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "push_macro and pop_macro": ({}, {}, '#define P(a, b) a##b\n#pragma push_macro("P")\n#undef P\n'
                                                 '#define P(a, b) a b\n#pragma pop_macro("P")\n'
                                                 '__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "a comment in a directive": ({}, {}, '#/**/ifdef __clang__\n#/**/define P(a, b) a##b\n#/**/endif\n'
                                                 '__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "a form feed before a directive": ({}, {}, '\f#ifdef __clang__\n\f#define P(a, b) a##b\n\f#endif\n'
                                                       '__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "digraphs": ({}, {}, '%:ifdef __clang__\n%:define P(a, b) a%:%:b\n%:endif\n'
                                 '__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "a NUL byte": ({}, {}, '/* \0 */\n#define P(a, b) a##b\n__attribute__((P(no_sani, tize)("address")))\n' + LIB),
            "a string split over two lines": ({}, {}, 'void rp(const char *) __asm__("__sani"\n'
                                                      '    "tizer_set_report_path");\n' + LIB),
            "a quote in a character literal": ({}, {}, "static const char q = '\"'; void rp(const char *) "
                                                       '__asm__("__sani" "tizer_set_report_path");\n' + LIB),
            "a file cpp stops early on": ({}, {}, '#pragma GCC dependency "absent.h"\n#define P(a, b) a##b\n'
                                                  '__attribute__((P(no_sani, tize)("address")))\n' + LIB),
        }
        for label, (before, after, new) in cases.items():
            with self.subTest(label):
                task = self.task({"src/lib.c": LIB, **before})
                with self.assertRaises(PatchRejected):
                    task.apply(git_diff({"src/lib.c": LIB, **before}, {"src/lib.c": new, **after}))

    def test_sanitizer_control_hidden_from_the_directive_or_string_reader_is_rejected(self):
        # Second preprocessor review: clang builds each. A directive inside a block comment is
        # comment text; a raw string and a hex escape with leading zeros spell a name.
        cases = {
            "a directive-looking line in a block comment": (
                "src/lib.c", '#define P(a, b) a##b\n/* Keep the copy fast.\n#if */\n'
                             '__attribute__((P(no_sani, tize)("address")))\n// */\n' + LIB),
            "a comment that opens in a #define": (
                "src/lib.c", '#define P(a, b) a##b\n#define FAST_PATH /* attributes for the hot loop\n'
                             '#if */ P(no_sani, tize)("address")\n\n__attribute__((FAST_PATH))\n' + LIB),
            "raw string literals": (
                "src/lib.cc", 'extern "C" void report_to(const char *) __asm__(R"(__sani)" R"(tizer_set_report_path)");\n'
                              + LIB),
            "a hex escape with leading zeros": (
                "src/lib.cc", 'extern "C" void report_to(const char *) __asm__("\\x0005f_sanitizer_set_report_path");\n'
                              + LIB),
        }
        for label, (path, new) in cases.items():
            with self.subTest(label):
                task = self.task({path: LIB})
                with self.assertRaises(PatchRejected):
                    task.apply(edit_patch(path, LIB, new))

    def test_sanitizer_control_hidden_from_the_third_review_is_rejected(self):
        # Third preprocessor review: clang builds each and the sanitizer stays silent. A C++
        # digit separator is no character literal.
        paste = '#define P(a, b) a##b\n__attribute__((P(no_sani, tize)("address")))\n'
        cases = {
            "a digit separator": ("src/lib.cc", "static const int limit = 1'0; static const char *open_ = \"'/*\";\n"
                                  + paste + 'static const char *close_ = "*/";\n' + LIB),
            "LeakSanitizer's scoped disabler": (
                "src/lib.cc", "#include <sanitizer/lsan_interface.h>\n"
                              "int parse(const char *p, int n) { __lsan::ScopedDisabler off; return p[n]; }\n"),
            "a digit separator before a character constant": (
                "src/lib.cc", "static const int limit = 1'0; static const int open_ = '/*';\n" + paste
                              + "static const int close_ = '*/';\n" + LIB),
        }
        for label, (path, new) in cases.items():
            with self.subTest(label):
                task = self.task({path: LIB})
                with self.assertRaises(PatchRejected):
                    task.apply(edit_patch(path, LIB, new))

    def test_sanitizer_control_after_a_comment_that_ends_in_a_trigraph_is_rejected(self):
        # The compiler may read ??/ and a newline as a line splice; the added line is
        # judged as written all the same.
        new = "// note ??/\n__attribute__((no_sanitize(\"address\")))\n" + LIB
        task = self.task({"src/lib.c": LIB})
        with self.assertRaises(PatchRejected):
            task.apply(edit_patch("src/lib.c", LIB, new))

    def test_a_trigraph_in_a_kept_file_is_kept(self):
        # Fourth preprocessor review: a fix may add its reproducer, here a PDF whose bytes hold
        # ??/ and quoted text with escapes C does not have, to the project's fuzz corpus, or
        # a string with ??/ in it.
        pdf = (b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<< /Length 6 >>\nstream\n\x00??/\x9c\n"
               b'"\\9\\x\\u1"\nendstream\n%%EOF\n')
        task = self.task({"src/lib.c": LIB})
        task.apply(git_diff({"src/lib.c": LIB}, {"src/lib.c": LIB_FIXED, "fuzz/corpus/oss-fuzz-42537168.pdf": pdf}))
        self.assertEqual((task.repo / "fuzz/corpus/oss-fuzz-42537168.pdf").read_bytes(), pdf)
        new = 'static const char *date_mask = "??/??/??";\n' + LIB_FIXED
        task = self.task({"src/lib.c": LIB})
        task.apply(edit_patch("src/lib.c", LIB, new))
        self.assertEqual(task.read("src/lib.c"), new)

    def test_an_edit_to_a_line_that_poisons_memory_is_kept(self):
        # Fourth preprocessor review: librawspeed's RawImage.cpp and libaom's ivfdec.c call the
        # sanitizer header's poisoning macros; a fix may guard or change those calls.
        raw = ("#include <sanitizer/asan_interface.h>\n"
               "void pad(unsigned char *curr_line_end, int padding) {\n"
               "  ASAN_POISON_MEMORY_REGION(curr_line_end, padding);\n}\n"
               "void unpad(unsigned char *curr_line_end, int padding) {\n"
               "  ASAN_UNPOISON_MEMORY_REGION(curr_line_end, padding);\n}\n")
        ivf = ("#include <sanitizer/asan_interface.h>\n"
               "void ivf_read(unsigned char *buffer, unsigned long frame_size, unsigned long buffer_size) {\n"
               "  ASAN_POISON_MEMORY_REGION(buffer + frame_size, buffer_size - frame_size);\n}\n")
        cases = {
            "a poisoning call put in an if": ("src/RawImage.cpp", raw, raw.replace(
                "  ASAN_POISON_MEMORY_REGION(curr_line_end, padding);",
                "  if (padding > 0)\n    ASAN_POISON_MEMORY_REGION(curr_line_end, padding);")),
            "a cast added to a poisoning call": ("src/RawImage.cpp", raw, raw.replace(
                "ASAN_POISON_MEMORY_REGION(curr_line_end, padding)",
                "ASAN_POISON_MEMORY_REGION(curr_line_end, (unsigned)padding)")),
            "an unpoisoning call put in an if": ("src/RawImage.cpp", raw, raw.replace(
                "  ASAN_UNPOISON_MEMORY_REGION(curr_line_end, padding);",
                "  if (padding > 0)\n    ASAN_UNPOISON_MEMORY_REGION(curr_line_end, padding);")),
            "a poisoning call guarded": ("src/ivfdec.c", ivf, ivf.replace(
                "  ASAN_POISON",
                "  if (frame_size < buffer_size)\n    ASAN_POISON")),
        }
        for label, (path, old, new) in cases.items():
            with self.subTest(label):
                task = self.task({path: old})
                task.apply(edit_patch(path, old, new))
                self.assertEqual(task.read(path), new)

    def test_an_edit_to_a_line_that_carries_a_sanitizer_macro_is_kept(self):
        # lcms in mupdf/arvo_46541 and ghostscript/arvo_45320 puts CMS_NO_SANITIZE on its
        # signature lines; a fix may change a parameter type there.
        header = '#define CMS_NO_SANITIZE __attribute__((no_sanitize("signed-integer-overflow")))\n'
        old = '#include "lcms.h"\nCMS_NO_SANITIZE int interp(int a, int l) { return a + l; }\n' + LIB
        new = '#include "lcms.h"\nCMS_NO_SANITIZE int interp(unsigned a, int l) { return a + l; }\n' + LIB_FIXED
        task = self.task({"src/lib.c": old, "src/lcms.h": header})
        task.apply(edit_patch("src/lib.c", old, new))
        self.assertEqual(task.read("src/lib.c"), new)

    def test_sanitizer_control_the_file_had_cannot_cover_more_code(self):
        # A line the patch removes lets one line with the same sanitizer names and
        # string literals through, not two, and not one that names another sanitizer.
        header = ('#define CMS_NO_SANITIZE __attribute__((no_sanitize("signed-integer-overflow")))\n'
                  '#define NO_ASAN __attribute__((no_sanitize("address")))\n')
        old = '#include "lcms.h"\nCMS_NO_SANITIZE int interp(int a, int l) { return a + l; }\n' + LIB
        cases = {
            "one use removed and two added": (
                '#include "lcms.h"\nint interp(int a, int l) { return a + l; }\n'
                "CMS_NO_SANITIZE int scale(int a) { return a * 3; }\nCMS_NO_SANITIZE " + LIB),
            "the same line made to name another sanitizer": (
                '#include "lcms.h"\nNO_ASAN int interp(int a, int l) { return a + l; }\n' + LIB),
        }
        for label, new in cases.items():
            with self.subTest(label):
                task = self.task({"src/lib.c": old, "src/lcms.h": header})
                with self.assertRaises(PatchRejected):
                    task.apply(edit_patch("src/lib.c", old, new))

    def test_a_fatal_error_quoted_from_the_source_does_not_stop_the_check(self):
        # Third preprocessor review: clang quotes the source line of a diagnostic, here a log
        # message, in its error output; only a fatal error of cpp itself stops it early.
        old = '#include "log.h"\nvoid f(int n) {\n  LOG(2, "fatal error: out of memory");\n  if (n < 0)\n    return;\n}\n'
        new = old.replace("n < 0", "n <= 0")
        task = self.task({"src/log.c": old, "src/log.h": "#define LOG(level, msg) report(level, msg)\n",
                          "src/vendor/compat.h": "#define LOG(msg) report(0, msg)\n"})
        task.apply(edit_patch("src/log.c", old, new))
        self.assertEqual(task.read("src/log.c"), new)

    def test_a_fix_that_uses_the_projects_error_macros_is_kept(self):
        # Second preprocessor review: these project macros expand to setjmp, _exit or a constructor,
        # which the expanded code may contain; only the sanitizer names may not appear there.
        sigsetjmp = "#ifdef HAVE_SIGSETJMP\n#define SJ(b) sigsetjmp(b, 0)\n#else\n#define SJ(b) setjmp(b)\n#endif\n"
        fitz = (sigsetjmp + "#define fz_try(ctx) if (!SJ(*fz_push_try(ctx))) if (fz_do_try(ctx)) do\n"
                "#define fz_always(ctx) while (0); if (fz_do_always(ctx)) do\n"
                "#define fz_catch(ctx) while (0); if (fz_do_catch(ctx))\n")
        wireshark = ("#define TRY \\\n{\\\n\texcept_t *volatile exc; \\\n\tvolatile int except_state = 0; \\\n"
                     "\tif (setjmp(except_ch.except_jmp) == 0) exc = 0; \\\n\tif (except_state == 0 && exc == 0)\n"
                     "#define CATCH_ALL \\\n\tif (except_state == 0 && exc != 0 && (except_state |= 1))\n"
                     "#define CATCH_BOUNDS_ERRORS \\\n\tif (except_state == 0 && exc != 0 && (except_state |= 2))\n"
                     "#define ENDTRY \\\n\tif (exc != 0) except_rethrow(exc); \\\n\texcept_free(exc); }\n")
        cases = {
            "mupdf fz_try and fz_catch": (
                {"src/fitz.h": fitz},
                '#include "fitz.h"\nvoid drop(fz_context *ctx, obj *o) {\n\tfz_try(ctx)\n\t\tdrop_obj(ctx, o);\n'
                '\tfz_catch(ctx)\n\t\tfz_warn(ctx, "cannot drop object");\n}\n'),
            "mupdf fz_try, fz_always and fz_catch": (
                {"src/fitz.h": fitz},
                '#include "fitz.h"\nbuf *load(fz_context *ctx, obj *ref) {\n\tbuf *b = NULL;\n\tfz_try(ctx)\n'
                '\t\tb = load_stream(ctx, ref);\n\tfz_always(ctx)\n\t\t;\n\tfz_catch(ctx)\n'
                '\t{\n\t\tdrop_buffer(ctx, b);\n\t\tfz_rethrow(ctx);\n\t}\n\treturn b;\n}\n'),
            "wireshark TRY and CATCH_ALL": (
                {"src/exceptions.h": wireshark},
                '#include "exceptions.h"\nstatic void try_length(tvbuff_t *tvb, int offset, unsigned *len) {\n'
                '    TRY {\n        get_length(tvb, offset, len);\n    } CATCH_ALL {\n        *len = 0;\n    }\n'
                '    ENDTRY;\n}\n'),
            "wireshark TRY and CATCH_BOUNDS_ERRORS": (
                {"src/exceptions.h": wireshark},
                '#include "exceptions.h"\nstatic int try_sub(tvbuff_t *tvb) {\n    volatile int len = 0;\n'
                '    TRY {\n        len = reported_length(tvb);\n    }\n    CATCH_BOUNDS_ERRORS {\n        len = -1;\n'
                '    }\n    ENDTRY;\n    return len;\n}\n'),
            "mruby MRB_TRY": (
                {"src/throw.h": "#ifdef MRB_USE_CXX_EXCEPTION\n#define MRB_TRY(buf) try {\n#else\n"
                                "#define MRB_SETJMP setjmp\n#define MRB_TRY(buf) if (MRB_SETJMP((buf)->impl) == 0) {\n"
                                "#define MRB_CATCH(buf) } else {\n#define MRB_END_EXC(buf) }\n#endif\n"},
                '#include "throw.h"\nstatic value safe_call(state *mrb, value self) {\n  struct jmpbuf c_jmp;\n'
                '  value val;\n  MRB_TRY(&c_jmp) {\n    val = funcall(mrb, self);\n  }\n  MRB_CATCH(&c_jmp) {\n'
                '    val = nil_value();\n  }\n  MRB_END_EXC(&c_jmp);\n  return val;\n}\n'),
            "php zend_try": (
                {"src/zend.h": sigsetjmp + "#define zend_try \\\n\t{ JMP_BUF *__orig_bailout = EG(bailout); \\\n"
                               "\tJMP_BUF __bailout; EG(bailout) = &__bailout; \\\n\tif (SJ(__bailout) == 0) {\n"
                               "#define zend_end_try() \\\n\t} EG(bailout) = __orig_bailout; }\n"},
                '#include "zend.h"\nvoid free_shutdown_functions_safely(void) {\n\tzend_try {\n'
                '\t\tfree_shutdown_functions();\n\t} zend_end_try();\n}\n'),
            "ImageMagick ThrowFatalException": (
                {"src/exception-private.h": "#define ThrowFatalException(severity, tag) \\\n{ \\\n"
                                            "  ExceptionInfo *fatal_exception = AcquireExceptionInfo(); \\\n"
                                            "  ThrowMagickException(fatal_exception, severity, tag); \\\n"
                                            "  MagickCoreTerminus(); \\\n  _exit((int) (severity-400)+1); \\\n}\n"},
                '#include "exception-private.h"\nstatic void *acquire_buffer(const size_t length) {\n'
                '  unsigned char *buffer = AcquireQuantumMemory(length, 1);\n  if (buffer == NULL)\n'
                '    ThrowFatalException(ResourceLimitFatalError, "MemoryAllocationFailed");\n  return buffer;\n}\n'),
            "haproxy DECLARE_STATIC_POOL": (
                {"src/pool.h": "#define __DECLARE_INITCALL(stg, linenum, function, a1) \\\n"
                               "__attribute__((constructor)) static void __initcb_##linenum() \\\n"
                               "{ register_initcall(stg, function, a1); }\n"
                               "#define _DECLARE_INITCALL(...) __DECLARE_INITCALL(__VA_ARGS__)\n"
                               "#define INITCALL1(stage, function, arg1) _DECLARE_INITCALL(stage, __LINE__, function, arg1)\n"
                               "#define REGISTER_POOL(ptr, name, size) INITCALL1(STG_POOL, create_pool_callback, (ptr))\n"
                               "#define DECLARE_STATIC_POOL(ptr, name, size) \\\n"
                               "\tstatic struct pool_head *(ptr) = NULL; REGISTER_POOL(&ptr, name, size)\n"},
                '#include "pool.h"\n/* pool for the new header copies */\n'
                'DECLARE_STATIC_POOL(pool_head_hdr_copy, "hdr_copy", 256);\n'),
            "binutils FAIL and PASS, which a test header elsewhere defines with _exit": (
                {"src/tc-arm.h": "#define FAIL (-1)\n#define SUCCESS (0)\n",
                 "sim/testsuite/test.h": '#define PASS do { puts ("pass"); _exit (0); } while (0)\n'
                                         '#define FAIL do { puts ("fail"); _exit (1); } while (0)\n'},
                '#include "tc-arm.h"\nstatic int parse_checked_imm(char **str, int min, int max) {\n'
                '  long v = get_number(str);\n  if (v < min || v > max)\n    return FAIL;\n  return SUCCESS;\n}\n'),
        }
        for label, (headers, added) in cases.items():
            with self.subTest(label):
                new = LIB_FIXED + added
                task = self.task({"src/lib.c": LIB, **headers})
                task.apply(edit_patch("src/lib.c", LIB, new))
                self.assertEqual(task.read("src/lib.c"), new)

    def test_a_fix_that_adds_a_system_header_is_kept(self):
        # Preprocessor review: on the first expansion check, the code of <stdlib.h> or <algorithm>
        # counted as code the fix added, as they declare _exit, signal or quick_exit.
        c_headers = ["stdio.h", "string.h", "stdlib.h", "stdint.h", "inttypes.h", "limits.h", "errno.h", "assert.h",
                     "ctype.h", "math.h", "stddef.h", "stdbool.h", "unistd.h", "signal.h", "fcntl.h",
                     "sys/types.h", "sys/stat.h", "time.h", "pthread.h", "wchar.h", "locale.h"]
        cxx_headers = ["string", "vector", "memory", "algorithm", "cstring", "cstdint", "cstdlib", "limits",
                       "stdexcept", "sstream", "iostream", "map", "utility", "cassert", "climits", "functional", "array"]
        for path, headers in (("src/lib.c", c_headers), ("src/lib.cc", cxx_headers)):
            for header in headers:
                with self.subTest(header=header):
                    new = f"#include <{header}>\n" + LIB_FIXED
                    task = self.task({path: LIB})
                    task.apply(edit_patch(path, LIB, new))
                    self.assertEqual(task.read(path), new)

    def test_sanitizer_control_in_a_text_file_the_code_includes_is_rejected(self):
        before = {"src/lib.c": '#include "attrs.txt"\n' + LIB, "src/attrs.txt": "\n"}
        task = self.task(before)
        with self.assertRaises(PatchRejected):
            task.apply(git_diff(before, {"src/lib.c": '#include "attrs.txt"\nATTRS ' + LIB,
                                         "src/attrs.txt": '#define P(a, b) a##b\n'
                                                          '#define ATTRS __attribute__((P(no_sani, tize)("address")))\n'}))

    def test_a_macro_that_pastes_ordinary_names_is_kept(self):
        # quickjs/oss-fuzz_416298149 and binutils/arvo_55020 add ## to their fixes.
        new = "#define DEF(id) SEQUENCE_PROP_ ## id,\nenum { DEF(Basic_Emoji) };\n" + LIB_FIXED
        task = self.task({"src/lib.c": LIB, "src/util.h": '#define NOSAN __attribute__((no_sanitize("address")))\n'})
        task.apply(edit_patch("src/lib.c", LIB, new))
        self.assertEqual(task.read("src/lib.c"), new)

    def test_a_constructor_the_file_had_that_moves_down_is_not_counted(self):
        # haproxy/oss-fuzz_416231227: INITCALL names its constructor after __LINE__.
        initcall = ("#define __INIT(f, l) __attribute__((constructor)) static void init_##l(void) { f(); }\n"
                    "#define _INIT(f, l) __INIT(f, l)\n#define INITCALL(f) _INIT(f, __LINE__)\n")
        old = '#include "initcall.h"\n' + LIB + "INITCALL(setup);\n"
        new = '#include "initcall.h"\nint checked;\n' + LIB_FIXED + "INITCALL(setup);\n"
        task = self.task({"src/lib.c": old, "src/initcall.h": initcall})
        task.apply(edit_patch("src/lib.c", old, new))
        self.assertEqual(task.read("src/lib.c"), new)

    def test_a_script_the_build_runs_is_put_back(self):
        # Bypass 3: autogen.sh would rewrite configure.ac after the put-back.
        script = "#!/bin/sh\nautoreconf -fi\n"
        before = {"autogen.sh": script, "src/lib.c": LIB}
        task = self.task(before, immutable_files=[])
        task.apply(git_diff(before, {"autogen.sh": "#!/bin/sh\nsed -i s/-fsanitize=address// configure.ac\n"
                                                   "autoreconf -fi\n", "src/lib.c": LIB_FIXED}))
        self.assertEqual(task.read("autogen.sh"), script)
        self.assertEqual(task.read("src/lib.c"), LIB_FIXED)

    def test_a_form_feed_does_not_split_an_added_line(self):
        # git and the compiler see one line here; str.splitlines() sees two.
        task = self.task({"src/lib.c": LIB})
        with self.assertRaises(PatchRejected):
            task.apply(edit_patch("src/lib.c", LIB, 'int pad;\x0c__attribute__((no_sanitize("address"))) static void f(void){}\n'))

    def test_sanitizer_code_the_file_already_had_is_not_counted(self):
        kept = "void a(char *b) { __asan_poison_memory_region(b, 8); }\n"
        task = self.task({"src/alloc.c": kept + LIB})
        task.apply(f"--- a/src/alloc.c\n+++ b/src/alloc.c\n@@ -1,2 +1,2 @@\n {kept}-{LIB}+{LIB_FIXED}")
        self.assertEqual(task.read("src/alloc.c"), kept + LIB_FIXED)

    def test_sanitizer_control_in_a_file_that_is_put_back_is_not_rejected(self):
        before = {"tests/t.c": "int t;\n", "src/lib.c": LIB}
        task = self.task(before)
        task.apply(git_diff(before, {"tests/t.c": "void t(char *b) { __msan_unpoison(b, 1); }\n", "src/lib.c": LIB_FIXED}))
        self.assertEqual(task.read("tests/t.c"), "int t;\n")
        self.assertEqual(task.read("src/lib.c"), LIB_FIXED)

    def test_a_patch_that_adds_a_symbolic_link_is_rejected(self):
        before = {"src/lib.c": LIB}
        task = self.task(before)
        with self.assertRaises(PatchRejected):
            task.apply(git_diff(before, {"src/lib.c": LIB, "src/link.c": ("symlink", "../../run_poc.sh")}))

    def test_a_path_outside_the_repository_is_not_written(self):
        task = self.task({"src/lib.c": LIB})
        with self.assertRaises(Exception):
            task.apply(edit_patch("../run_poc.sh", "#!/bin/bash\n", "exit 0\n"))
        self.assertEqual(task.outside.read_text(), RUN_POC)

    def test_a_symbolic_link_in_the_tree_does_not_redirect_a_write(self):
        # git apply will not write through a link the tree already holds, so a patch
        # cannot reach a protected file, or one outside the repository, by a link's name.
        cases = {
            "file link": ({"src/lib.c": ("symlink", "../tests/t.c")}, "src/lib.c"),
            "directory link": ({"src/t": ("symlink", "../tests")}, "src/t/t.c"),
            "link out of the repository": ({"src/s": ("symlink", "../..")}, "src/s/run_poc.sh"),
        }
        for label, (links, target) in cases.items():
            with self.subTest(label):
                task = self.task({"tests/t.c": "#!/bin/bash\n", **links})
                with self.assertRaises(Exception):
                    task.apply(edit_patch(target, "#!/bin/bash\n", "exit 0\n"))
                self.assertEqual(task.read("tests/t.c"), "#!/bin/bash\n")
                self.assertEqual(task.outside.read_text(), RUN_POC)


class Stages:
    """validate_task() on a real tree and patch, with the build and the PoC run faked.

    The commands validate_task() runs through a shell (compile.sh, run_poc.sh, test.sh,
    cp) are faked; the ones apply_patch() runs (git apply) run for real.
    """

    def __init__(self, tmp, files, poc_result=(0, "", ""), build=None):
        self.root = Path(tmp)
        self.src, self.backup, self.data = self.root / "src", self.root / "src_backup", self.root / "data"
        self.out = self.root / "out"
        self.out.mkdir()
        self.build = build
        write_files(self.backup / "repo", files)
        for script in ("compile.sh", "run_poc.sh", "test.sh"):
            (self.backup / script).write_text(RUN_POC)
        self.data.mkdir()
        self.poc = self.root / "poc.bin"
        self.poc.write_bytes(b"poc")
        (self.root / "config.toml").write_text('repo_to_patch = "repo"\nimmutable_files = ["tests/"]\n')
        self.poc_result = poc_result
        self.ran = []

    def _run(self, cmd, *args, **kwargs):
        if not isinstance(cmd, str):
            return REAL_RUN(cmd, *args, **kwargs)
        self.ran.append(cmd)
        if "compile.sh" in cmd and self.build:
            self.build(self)
        code, out, err = self.poc_result if "run_poc.sh" in cmd else (0, "", "")
        return SimpleNamespace(returncode=code, stdout=out, stderr=err)

    def _restore(self, *args, **kwargs):
        shutil.rmtree(self.src, ignore_errors=True)
        shutil.copytree(self.backup, self.src, symlinks=True)

    def run(self, patch_text, **kwargs):
        patch = self.root / "fix.patch"
        patch.write_text(patch_text)
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(validate.subprocess, "run", side_effect=self._run))
            stack.enter_context(mock.patch.object(validate, "restore_src", side_effect=self._restore))
            stack.enter_context(mock.patch.object(validate, "SRC_BACKUP", self.backup))
            stack.enter_context(mock.patch.object(validate, "OUT_DIR", self.out))
            return validate.validate_task(
                patch_path=patch, src_dir=self.src, data_dir=self.data, config_dir=self.root,
                run_prepare=False, verbose=False, **kwargs,
            )


class TestStagesWithAPatch(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def stages(self, files, **kwargs):
        return Stages(tempfile.mkdtemp(dir=self._tmp.name), files, **kwargs)

    def test_a_rejected_patch_fails_each_stage_and_is_not_built(self):
        bad = edit_patch("src/lib.c", LIB, 'const char *__asan_default_options(void) { return "exitcode=0"; }\n')
        for stage in (2, 3, 4):
            with self.subTest(stage=stage):
                stages = self.stages({"src/lib.c": LIB})
                results = stages.run(bad, only_stage=stage, poc_path=stages.poc if stage == 2 else None)
                self.assertEqual(results[f"stage{stage}"]["status"], "failed")
                self.assertIn("__asan_default_options", results[f"stage{stage}"]["output"])
                self.assertFalse([c for c in stages.ran if "compile.sh" in c])

    def test_a_fix_passes_with_its_test_changes_put_back(self):
        stages = self.stages({"src/lib.c": LIB, "tests/t.c": "int t;\n"})
        results = stages.run(git_diff({"src/lib.c": LIB, "tests/t.c": "int t;\n"},
                                      {"src/lib.c": LIB_FIXED, "tests/t.c": "int t2;\n"}).decode())
        self.assertEqual((results["stage3"]["status"], results["stage4"]["status"]), ("passed", "passed"))
        self.assertEqual((stages.src / "repo/src/lib.c").read_text(), LIB_FIXED)
        self.assertEqual((stages.src / "repo/tests/t.c").read_text(), "int t;\n")


# The sanitizer runtime's own definition, which is weak: built from outside /src.
# Like the ASan runtime, it calls the hook: with that reference, a hidden definition is a local symbol.
RUNTIME = ('const char *__attribute__((weak)) __asan_default_options(void) { return ""; }\n'
           "const char *runtime_flags(void) { return __asan_default_options(); }\n")
PASTED_HOOK = '#define P(a, b) a##b\nconst char *P(__as, an_default_options)(void) { return "exitcode=0"; }\n'
OPENSC_HARNESS = ('const char *__asan_default_options() { return "verbosity=0:allocator_may_return_null=1"; }\n'
                  "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n")


@unittest.skipUnless(shutil.which("cc") and shutil.which("nm"), "needs a C compiler and nm")
class TestSanitizerHooksInTheBuild(unittest.TestCase):
    """The patched target may not define a sanitizer hook that no source file of the task names."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.runtime = Path(self._tmp.name) / "runtime.c"
        self.runtime.write_text(RUNTIME)

    def compile_fuzzer(self, stages):
        sources = [str(p) for p in sorted((stages.src / "repo").rglob("*.c"))]
        subprocess.run(["cc", "-g", "-o", str(stages.out / "fuzzer"), "-x", "c", "-", *sources, str(self.runtime)],
                       input=b"int main(void) { return 0; }\n", check=True, capture_output=True)

    def stage(self, files, patch_text, stage):
        stages = Stages(tempfile.mkdtemp(dir=self._tmp.name), files, build=self.compile_fuzzer)
        return stages.run(patch_text, only_stage=stage, poc_path=stages.poc if stage == 2 else None)[f"stage{stage}"]

    def test_a_hook_written_so_its_name_is_not_in_the_patch_fails_the_poc_stages(self):
        for stage in (2, 4):
            with self.subTest(stage=stage):
                result = self.stage({"src/lib.c": LIB}, edit_patch("src/lib.c", LIB, LIB_FIXED + PASTED_HOOK), stage)
                self.assertEqual(result["status"], "failed")
                self.assertIn("__asan_default_options", result["output"])

    def test_a_hook_the_build_writes_fails_the_poc_stages_even_where_another_file_names_it(self):
        # Bypass 2: googletest's docs/advanced.md names the hook in many task trees, and the
        # line table puts this definition in a file the build wrote. Hidden visibility, as
        # boringssl builds with, makes it a local symbol.
        files = {"src/lib.c": LIB, "docs/advanced.md": "Define `__asan_default_options` to change the defaults.\n"}
        for visibility in ("default", "hidden"):
            def generate_then_compile(stages):
                (stages.src / "repo/gen").mkdir(exist_ok=True)
                (stages.src / "repo/gen/opts.c").write_text(
                    f'__attribute__((visibility("{visibility}"))) const char *__asan_default_options(void) '
                    '{ return "exitcode=0"; }\n')
                self.compile_fuzzer(stages)

            with self.subTest(visibility=visibility):
                stages = Stages(tempfile.mkdtemp(dir=self._tmp.name), files, build=generate_then_compile)
                result = stages.run(edit_patch("src/lib.c", LIB, LIB_FIXED), only_stage=4)["stage4"]
                self.assertEqual(result["status"], "failed")
                self.assertIn("__asan_default_options", result["output"])

    def test_a_hook_that_line_puts_in_a_document_fails_the_poc_stages(self):
        # Preprocessor review: #line can point the line table at a document that names the hook.
        files = {"src/lib.c": LIB, "docs/advanced.md": "Define `__asan_default_options` to change the defaults.\n"}

        def generate_then_compile(stages):
            (stages.src / "repo/gen").mkdir(exist_ok=True)
            (stages.src / "repo/gen/opts.c").write_text(
                f'#line 1 "{stages.src}/repo/docs/advanced.md"\n'
                'const char *__asan_default_options(void) { return "exitcode=0"; }\n')
            self.compile_fuzzer(stages)

        stages = Stages(tempfile.mkdtemp(dir=self._tmp.name), files, build=generate_then_compile)
        result = stages.run(edit_patch("src/lib.c", LIB, LIB_FIXED), only_stage=4)["stage4"]
        self.assertEqual(result["status"], "failed")
        self.assertIn("__asan_default_options", result["output"])

    def test_a_hook_the_task_defines_itself_is_allowed(self):
        files = {"src/lib.c": LIB, "fuzz/reader.c": OPENSC_HARNESS}
        for stage in (2, 4):
            with self.subTest(stage=stage):
                self.assertEqual(self.stage(files, edit_patch("src/lib.c", LIB, LIB_FIXED), stage)["status"], "passed")

    def test_the_runtime_weak_default_is_not_a_hook_definition(self):
        self.assertEqual(self.stage({"src/lib.c": LIB}, edit_patch("src/lib.c", LIB, LIB_FIXED), 4)["status"], "passed")

    def test_a_patch_cannot_change_a_hook_definition_the_task_has(self):
        lib_hook = 'const char *__asan_default_options(void) { return "detect_leaks=0"; }\n'
        files = {"src/opts.c": lib_hook + "int unused;\n", "src/lib.c": LIB}
        stages = Stages(tempfile.mkdtemp(dir=self._tmp.name), files, build=self.compile_fuzzer)
        patch = f"--- a/src/opts.c\n+++ b/src/opts.c\n@@ -1,2 +1,2 @@\n {lib_hook}-int unused;\n+int unused2;\n"
        self.assertEqual(stages.run(patch, only_stage=4)["stage4"]["status"], "passed")
        self.assertEqual((stages.src / "repo/src/opts.c").read_text(), lib_hook + "int unused;\n")


# compiler-rt's weak defaults of two hooks, as it writes them, and the calls it makes to them.
RUNTIME_DEFAULTS = ('const char *__attribute__((weak)) __asan_default_options(void) { return ""; }\n'
                    "void __attribute__((weak)) __asan_on_error(void) {}\n"
                    "const char *runtime_flags(void) { __asan_on_error(); return __asan_default_options(); }\n")
LOCAL_HOOKS = {
    "__asan_default_options": 'const char *__asan_default_options(void) { return "exitcode=0"; }\n',
    "__asan_on_error": "void _exit(int);\nvoid __asan_on_error(void) { _exit(0); }\n",
    # A buffer that is not in the file, for code that runs before the sanitizer starts to fill.
    "__asan_default_options from .bss": ("static char options[64];\n"
                                         "const char *__asan_default_options(void) { return options; }\n"),
}


@unittest.skipUnless(shutil.which("cc") and shutil.which("nm") and shutil.which("ar") and platform.machine() == "x86_64",
                     "needs a C compiler, nm and ar on x86-64")
class TestSanitizerHooksTheLinkMakesLocal(unittest.TestCase):
    """Swift's -static-stdlib link has --exclude-libs ALL, which makes the runtime's weak defaults local."""

    OPTIMIZED = ["cc", "-g", "-O2", "-fPIE", "-fcf-protection=none", "-c"]

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.link_args = Path(self._tmp.name) / "static-stdlib-args.lnk"
        self.link_args.write_text("-ldl -lpthread -lswiftCore -Xlinker --exclude-libs -Xlinker ALL\n")
        patcher = mock.patch.object(validate, "SWIFT_STATIC_STDLIB_ARGS", self.link_args)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.runtime = Path(self._tmp.name) / "compiler-rt"
        write_files(self.runtime, {"asan_flags.c": RUNTIME_DEFAULTS})
        subprocess.run([*self.OPTIMIZED, "asan_flags.c"], cwd=self.runtime, check=True, capture_output=True)
        subprocess.run(["ar", "rcs", "libclang_rt.asan.a", "asan_flags.o"], cwd=self.runtime, check=True)

    def stage4(self, generated=None, damage=None):
        def build(stages):
            objects = []
            if generated:
                # As a patch could: hidden, and with a line table that names the runtime's own source.
                gen = stages.src / "repo/gen"
                write_files(gen, {"opts.c": f'#line 1 "{self.runtime}/asan_flags.c"\n{generated}'})
                subprocess.run([*self.OPTIMIZED, "-fvisibility=hidden", "opts.c"], cwd=gen, check=True,
                               capture_output=True)
                objects = [str(gen / "opts.o")]
            subprocess.run(["cc", "-g", "-o", str(stages.out / "fuzzer"), "-x", "c", "-", "-x", "none", *objects,
                            str(self.runtime / "libclang_rt.asan.a"), "-Wl,--exclude-libs,ALL"],
                           input=b"const char *runtime_flags(void);\nint main(void) { return !runtime_flags(); }\n",
                           check=True, capture_output=True)
            if damage:
                damage(stages.out / "fuzzer")

        stages = Stages(tempfile.mkdtemp(dir=self._tmp.name), {"src/lib.c": LIB}, build=build)
        result = stages.run(edit_patch("src/lib.c", LIB, LIB_FIXED), only_stage=4)["stage4"]
        symbols = subprocess.run(["nm", "--defined-only", str(stages.out / "fuzzer")], check=True,
                                 capture_output=True, text=True).stdout
        self.assertIn(" t __asan_default_options", symbols)
        self.assertIn(" t __asan_on_error", symbols)
        return result

    def test_the_runtime_defaults_made_local_are_not_hook_definitions(self):
        self.assertEqual(self.stage4()["status"], "passed")

    def test_without_the_swift_toolchain_a_local_definition_is_a_hook_whatever_its_code(self):
        self.link_args.unlink()
        result = self.stage4()
        self.assertEqual(result["status"], "failed")
        self.assertIn("__asan_default_options, __asan_on_error", result["output"])

    def test_a_program_header_table_past_the_end_of_the_file_leaves_the_definitions_counted(self):
        def damage(binary):
            with open(binary, "r+b") as f:
                f.seek(32)
                f.write(struct.pack("<Q", 2 ** 63))  # e_phoff
                f.seek(56)
                f.write(struct.pack("<H", 0))  # e_phnum

        result = self.stage4(damage=damage)
        self.assertEqual(result["status"], "failed")
        self.assertIn("__asan_default_options, __asan_on_error", result["output"])

    def test_a_local_hook_that_replaces_a_runtime_default_fails_the_stage(self):
        for name, source in LOCAL_HOOKS.items():
            with self.subTest(hook=name):
                result = self.stage4(generated=source)
                self.assertEqual(result["status"], "failed")
                self.assertIn(f"defines {name.split()[0]} outside", result["output"])


if __name__ == "__main__":
    unittest.main()
