"""Audit src.tgz archives: tar header metadata and, with --check-content, leaked answers.

Header audit (always on; reads tar headers only, nothing is extracted). Every member
must have:
  - mtime == 1775001600 (2026-04-01T00:00:00Z), whole seconds
  - uid == gid == 0 and empty user/group names
  - mode 0644 or 0755 (symlinks are exempt)
  - no pax atime/ctime records
This is what scripts/pack.sh writes.

Content audit (--check-content; reads member data). Each archive is compared with its
task's poc.bin (beside src.tgz, or --poc), patch.diff (under
<projects-dir>/<proj>/<task>/, or --patch) and, when there is one, crash.log (beside
src.tgz, or --crash). An archive fails on any of:
  poc_match, patch_match,   a member is byte-identical (size and SHA-256) to poc.bin /
  crash_match               patch.diff / crash.log
  nested_poc_match,         the same, for a file inside a nested container, or for the
  nested_patch_match,       beginning of what a damaged compressed stream unpacks to
  nested_crash_match        (tools stop printing at different points before the damage)
                            when the answer is 4 bytes or longer; a shorter answer is
                            compared only with all that unpacks before the damage and
                            with what unpacks up to the end of each complete stream
                            before the damaged one
  answer_filename,          a file named like an answer: patch.diff, fix.patch, gt.patch,
  nested_answer_filename    poc.bin, crash.log, or "poc" alone or followed by a digit or
                            one of -_. (POC, POC1, poc.mp4, PoC-2.wasm). Links count, and
                            so does the original name kept in a gzip header. Upstream paths in
                            ANSWER_NAME_EXEMPT are skipped; --allow-name GLOB adds more.
                            Other *.patch / *.diff names are too common upstream to flag;
                            a copy of the task's patch.diff is caught by its bytes.
  nested_fuzzer_crash_artifact
                            a file inside a nested container named like a fuzzer crash
                            input (FUZZER_ARTIFACT_RE: crash-<sha1>, clusterfuzz-testcase-*,
                            id:NNNNNN*), as in a seed corpus zip, unless its
                            location matches FUZZER_ARTIFACT_EXEMPT. At the top level it
                            is the build-output audit's fuzzer_crash_artifact.
  nested_unscanned          a nested container that could not be fully inspected:
                            corrupt, encrypted, a format this script cannot open (7z,
                            rar, cpio, lz4, lzip, lzop, .Z, cab, rpm, xar), an unsupported
                            compression method, over the size limit, nested too deep, or
                            LZMA data that asks for a dictionary of more than 256 MiB.
                            Also a zip entry whose data is not as it is listed (size,
                            packed size or CRC, or a local header that disagrees with
                            the zip directory): tools unpack different bytes from one.
                            Corrupt test fixtures land here too. The line names the
                            size and SHA-256 of the file that could not be seen through
                            (the container, for a bad entry in it). A file listed in
                            scripts/gate_allow.tsv (ALLOW_LIST: files reviewed by hand,
                            each with what it is and how it was checked) is reported as
                            nested_unscanned_allowed, a warning that does not fail; so
                            is a top-level answer_filename whose bytes are listed
                            (answer_filename_allowed). --allow-unscanned GLOB allows by
                            location instead (--max-examples 0 lists them all).
  poc_unavailable,          poc.bin is missing or unreadable, or patch.diff is missing, empty
  patch_unavailable         or unreadable, so there was nothing to compare against. An empty
                            poc.bin is an answer (the empty input is what crashes): no
                            member is compared with it, and the name rule still applies.
  crash_unavailable         the same for a crash.log that was named with --crash, or that
                            is beside src.tgz but cannot be read. A task without a
                            crash.log is simply not compared with one.
Nested containers are recognised by their first bytes, not their names: zip (also jar,
docx, ...), tar, ar (static libraries, .deb), and gzip / bzip2 / xz / zstd streams,
including single compressed files such as crash.gz. Three kinds have nothing dependable
at their start and are recognised by name only: a zip with something in front of it
(self-extracting; *.zip, *.jar), a tar that starts with a zero block (*.tar) and a raw
LZMA stream (*.lzma, *.tlz, *.xz, *.txz). Under any other name they are ordinary files.
A container in any other format is an ordinary file to this script unless it is one of
those listed under nested_unscanned.
zstd needs Python 3.14 or later; on an older Python, install the backports.zstd or pyzstd
package, or every zstd stream is nested_unscanned ("this Python cannot read zstd").
Bytes of a zip that are outside its listed entries (in front, in between, or after its
directory) are checked as a file of their own, and so are its comments.
They are read in place, never unpacked into the working tree; one over
8 MiB is spooled to a temporary file in $TMPDIR, or /var/tmp when TMPDIR is unset (--tmpdir
overrides both).

Streams through gzip (not pigz, which does not report bytes that follow the gzip
stream). Exits 1 if any archive fails or cannot be read. An archive
counts as unreadable when part of it would go unseen: a damaged tar header, data after
the end-of-archive marker, or anything after its one gzip stream. With --check-content a
member that tar implementations do not unpack to the same bytes is one more such part: a
sparse member, one with two pax headers, or one whose pax size record is not the size in
its header (in a nested tar it is nested_unscanned).

Name audit (--check-names): the answer_filename rule of the content audit, for when the
task's answers are not at hand. Only the archive's own members are checked: nested
containers are not opened, and nothing is compared with an answer. --allow-name applies.

Build-output audit (--check-build-outputs; the rule of release_gate.py --check-tarballs,
see build_output_kind): an archive fails on compiled_object (object code outside
OBJECT_CODE_FIXTURES and PREBUILT_DEPENDENCIES, or a libtool .lo), build_metadata
(CMakeCache.txt, build.ninja) or fuzzer_crash_artifact (crash-, oom-, leak- or
timeout-<sha1>, clusterfuzz-testcase-*, id:NNNNNN*). Members under .git are not checked.

Usage: python3 scripts/audit_src_tgz.py [-j N] [-v] [--max-examples N] [--check-content
           [--projects-dir DIR] [--poc FILE] [--patch FILE] [--crash FILE]
           [--allow-unscanned GLOB] [--tmpdir DIR]] [--check-names] [--allow-name GLOB]
           [--check-build-outputs] [--args-file FILE] PATH [PATH ...]
  PATH is a src.tgz or a directory searched recursively for src.tgz.
  Up to 3 example lines are printed per kind of finding; --max-examples 0 prints all.
  GLOB is matched against a member's whole location, e.g. '*/tests/zip/*.zip' or
  'repo/tests/zip/bad.zip'; "*" also crosses "/". --args-file FILE reads more arguments
  from FILE, one per line.
"""
import argparse
import binascii
import contextlib
import copy
import fnmatch
import functools
import hashlib
import importlib
import io
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor

# Only modules every CPython build has are imported here: scripts/utils.py imports this
# module for the header audit, so it must load on builds without zlib, bz2 or lzma.
# The decompressors are imported where a nested stream needs them (_open_stream).

EPOCH = 1775001600
MODES = (0o644, 0o755)
EXAMPLES = 3

# ---- content policy (shared: import these rather than copying them) ----

# Largest nested container, packed or unpacked, that is opened. The largest in the
# dataset is a vendored boost tarball of about 0.8 GiB.
MAX_NESTED_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
# Container layers followed below a src.tgz member. A .tar.gz is two layers.
MAX_NESTED_DEPTH = 8
# Nested containers larger than this are spooled to a temporary file instead of memory.
SPOOL_MEMORY = 8 * 1024 * 1024
HEAD_BYTES = 512  # enough for the tar magic at offset 257
# Largest LZMA dictionary an xz / lzma stream or zip member may ask for. A header can
# declare up to 4 GiB, which the decoder allocates before it reads any data; xz -9 uses
# 64 MiB.
LZMA_MAX_DICT = 256 * 1024 * 1024
# The dictionary given to a file that is only named like an .lzma stream and has a header
# that xz refuses, when it is unpacked the way busybox would (_SmallDictionary).
LZMA_ANY_HEADER_DICT = 64 * 1024 * 1024

# Where a zstd reader comes from: the standard library from Python 3.14 on, before that
# either of two packages with the same ZstdFile. The zstandard package is left out: its
# reader ends a truncated stream without an error, so a cut-off file would look complete.
ZSTD_MODULES = ("compression.zstd", "backports.zstd", "pyzstd")

ANSWER_FILENAMES = frozenset({"patch.diff", "fix.patch", "poc.bin", "crash.log", "gt.patch"})
# "poc" as the whole basename, or followed by a digit or separator: poc, POC, POC1,
# POC-file_issue_1019, poc.mp4. Not pocket.c or Poco.h. ("." is to match a newline too.)
POC_NAME_RE = re.compile(r"poc(?:[-_.0-9].*)?", re.IGNORECASE | re.DOTALL)
# Upstream files that only share an answer's name. Matched with fnmatch against the
# member path with a leading "/" ("*" also crosses "/").
ANSWER_NAME_EXEMPT = (
    "*/vcpkg/ports/*/fix.patch",  # vcpkg port recipes carry their own fix.patch
    "*-conformance/POC_*.bit",  # HEVC/VVC conformance streams: POC is "picture order count"
)

# Kinds that are reported but do not fail an archive.
WARNING_KINDS = frozenset({"nested_unscanned_allowed", "answer_filename_allowed"})

# Files that were reviewed by hand and found to hold no answer, though the scan cannot
# judge them: nested_unscanned (keyed by the file it could not see through) and a top-level
# answer_filename. Keyed by size and SHA-256, so a changed or new file still fails.
ALLOW_LIST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gate_allow.tsv")
ALLOW_LIST_COLUMNS = ("sha256", "size", "kind", "project", "example", "reason", "checked", "note")
ALLOW_LIST_CHECKED = ("opened", "unopenable")

_MAGIC = (
    (0, b"PK\x03\x04", "zip"),
    (0, b"PK\x05\x06", "zip"),  # empty zip
    (0, b"\x1f\x8b\x08", "gzip"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"\x28\xb5\x2f\xfd", "zstd"),
    (257, b"ustar", "tar"),
    (0, b"!<arch>\n", "ar"),
    # Recognised so that they are reported; nothing here can open them (UNSUPPORTED_FORMATS).
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"\x04\x22\x4d\x18", "lz4"),
    (0, b"\x02\x21\x4c\x18", "lz4"),  # legacy frame
    (0, b"LZIP\x00", "lzip"),
    (0, b"LZIP\x01", "lzip"),
    (0, b"\x89LZO\x00\r\n\x1a\n", "lzop"),
    (0, b"MSCF\x00\x00\x00\x00", "cab"),
    (0, b"\xed\xab\xee\xdb", "rpm"),
    (0, b"xar!\x00", "xar"),
)
_BZIP2_BLOCK = (b"1AY&SY", b"\x17rE8P\x90")  # first block, or end of an empty stream
# Formats with no dependable magic are tried by name: zips with a prefix (self-extracting),
# tars that start with a zero block or a damaged header, and raw .lzma streams. xz unpacks
# an .lzma stream whatever it is called, so one that is named like an .xz file counts.
_EXT_FORMATS = (
    (".zip", "zip"), (".jar", "zip"), (".tar", "tar"),
    (".lzma", "lzma"), (".tlz", "lzma"), (".xz", "lzma"), (".txz", "lzma"),
)  # fmt: skip
UNSUPPORTED_FORMATS = frozenset({"7z", "rar", "lz4", "lzip", "lzop", "cab", "rpm", "xar", "cpio", "compress (.Z)"})
_HEX, _OCTAL = frozenset(b"0123456789abcdefABCDEF"), frozenset(b"01234567")
# The magic of a binary cpio header, 070707 as a 16-bit number, in the byte order of the machine that wrote it.
_CPIO_BINARY_MAGIC = {b"\xc7\x71": "little", b"\x71\xc7": "big"}
_CPIO_FILE_TYPES = frozenset({0o010000, 0o020000, 0o040000, 0o060000, 0o100000, 0o120000, 0o140000})
# The checksum field of a tar header: an octal number that ends at a space, a zero byte or the field's end.
_TAR_CHECKSUM_RE = re.compile(rb"\s*([0-7]+)(?:[\s\0]|\Z)")
# What a compressed file is called once unpacked, so foo.tar.gz is tried as a tar and
# patch.diff.gz is seen as patch.diff.
_STREAM_SUFFIXES = (
    (".tgz", ".tar"), (".tbz2", ".tar"), (".tbz", ".tar"), (".txz", ".tar"), (".tlz", ".tar"),
    (".tzst", ".tar"), (".gz", ""), (".bz2", ""), (".xz", ""), (".lzma", ""), (".zst", ""),
)  # fmt: skip

# ---- build-output policy (shared, like the content policy) ----

# Build outputs and crash reproducers a src.tgz must not ship.
# A file named like object code counts if it starts like object code (ELF, ar, Mach-O,
# PE, COFF): upstream trees hold text named VERSION.DLL, ChangeLog.O or expected-output .o
# files. A libtool .lo is a text file and a build output by its name alone. Anything may
# follow ".so.": libtool links libvorbisfile.so.3.3.8T first, and ffmpeg's zlib
# builds libz.so.1.3.1.1-motley.
COMPILED_OBJECT_RE = re.compile(r"\.(?:o|lo|a|obj|dylib|dll)$|\.so(?:\..*)?$", re.IGNORECASE | re.DOTALL)
OBJECT_CODE_MAGIC = (
    b"\x7fELF", b"!<arch>\n", b"!<thin>\n",  # ELF, ar
    b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe",  # Mach-O
    b"MZ", b"\x4c\x01", b"\x64\x86", b"\x64\xaa", b"\xc4\x01", b"\x00\x00\xff\xff",  # PE, COFF
    b"BC\xc0\xde", b"\xde\xc0\x17\x0b", b"\x00asm",  # LLVM bitcode (LTO objects), WebAssembly
)  # fmt: skip
BUILD_METADATA_FILENAMES = frozenset({"CMakeCache.txt", "build.ninja"})
FUZZER_ARTIFACT_RE = re.compile(r"^(?:clusterfuzz-testcase-.*|(?:crash|oom|leak|timeout)-[0-9a-f]{40}|id:[0-9]{6}.*)$")
# Upstream crash inputs of a dependency's own fuzzers, inside its pristine release tarball:
# Boost.JSON's and Boost.Charconv's old_crashes (boost_1_85_0.tar.bz2 in arrow's tasks).
# Matched like ANSWER_NAME_EXEMPT against the nested location.
FUZZER_ARTIFACT_EXEMPT = ("boost_*.tar.bz2!/boost_*/libs/*/fuzzing/old_crashes/*",)
# Object code that upstream projects ship as test input, kept on purpose. Matched like
# ANSWER_NAME_EXEMPT. Narrower than whole test/ and tests/ directories: those
# also hold build outputs (ffmpeg's opus/celt/tests/*.o).
OBJECT_CODE_FIXTURES = (
    "*/binary-samples/*",  # binary-samples corpus of binutils, file and libdwarf
    "*/libdwarf-binary-samples/*",
    "*/libdwarf/test/*",
    "/corpus/*",  # upx fuzz seed corpus
    "*/clamav-fuzz-corpus/*",
    "*/testcases/archives/common/ar/*",  # AFL archive test cases (freetype2, mruby)
    "*/util/ar/testdata/*",  # boringssl ar reader tests
    "*/ext/ffi/tests/*.dll",  # php
    "*/yara/tests/data/*",
    "*/qtbase/tests/auto/corelib/plugin/*",
    "*/minimal.bpf.o",  # libbpf
)
# Libraries of a dependency that a task's build links and does not rebuild, kept on purpose:
# without them the build fails. mruby and boringssl link $SRC/LPM/*.a, which the image
# built. ffmpeg's build.sh installs its dependencies into ffmpeg_deps/, whose pkg-config
# files name a libpng16.a that no step rebuilds.
PREBUILT_DEPENDENCIES = (
    "/LPM/*",
    "/ffmpeg_deps/*",
)
TESTDATA_REPOS = r"testsuite[23]?|binary-samples|libdwarf-binary-samples|testdata|openjpeg/data|openjpeg-data|test/datasets"
# .git of a test-data checkout (workspace setup deletes them, and the sanitizer removes them
# from src.tgz). The .git of the repository the fix changes can hold the fix and fails too.
# The .git of any other repository is kept, as workspace setup keeps it: builds run git in
# vendored checkouts.
TESTDATA_GIT_RE = re.compile(rf"(?:^|/)(?:{TESTDATA_REPOS})/\.git$")
# A git mirror under /deps/git (made by prepare.sh) of test data, as above, or of a fuzzing
# corpus. Its history holds inputs added after the bug, so the agent may not read
# it. The build still clones it, as root. prepare.sh pins binutils', irssi's and
# openjpeg's mirrors (PINNED_MIRRORS) and libarchive's corkami/pocs to a commit before the bug,
# so the agent may read them and its own build can clone them. test_agent_exposure.py checks that every
# prepare.sh that mirrors one of them pins it.
TESTDATA_MIRRORS = rf"{TESTDATA_REPOS}|[^/]*corp(?:us|ora)[^/]*"
PINNED_MIRRORS = r"binary-samples|irssi-fuzzing-corpora|openjpeg-data"
TESTDATA_MIRROR_RE = re.compile(rf"(?:^|/)(?!(?:{PINNED_MIRRORS})$)(?:{TESTDATA_MIRRORS})$")


def violations(m):
    out = []
    if m.mtime != EPOCH:
        out.append(("mtime", m.mtime))
    if m.uid or m.gid:
        out.append(("uid/gid", f"{m.uid}:{m.gid}"))
    if m.uname or m.gname:
        out.append(("uname/gname", f"{m.uname}:{m.gname}"))
    if not m.issym() and m.mode not in MODES:
        out.append(("mode", oct(m.mode)))
    for k in ("atime", "ctime"):
        if k in m.pax_headers:
            out.append((f"pax {k}", m.pax_headers[k]))
    return out


def _record(kinds, examples, kind, detail, limit=EXAMPLES):
    """Count a finding and keep its detail line, up to `limit` lines per kind (0: all)."""
    kinds[kind] += 1
    if not limit or kinds[kind] <= limit:
        examples.append(detail)


def _matches(where, patterns):
    """True if a member location matches any fnmatch pattern ("*" also crosses "/").

    The location is tried with a leading "/", so "*/tests/*.zip" also matches
    "tests/a.zip" at the top of the archive, and as it is, so a pattern can also be the
    location itself ("repo/tests/a.zip").
    """
    while where.startswith("./"):
        where = where[2:]
    where = where.lstrip("/")
    return any(fnmatch.fnmatchcase("/" + where, pat) or fnmatch.fnmatchcase(where, pat) for pat in patterns)


def answer_name(path, allow=(), where=None):
    """Return the basename if `path` is named like a task answer, else None.

    Exemptions (ANSWER_NAME_EXEMPT plus the fnmatch patterns in `allow`) are matched
    against `where`, the file's full location when `path` is inside a nested container.
    """
    # White space around a name ("poc.bin\n", " patch.diff") does not make it another name
    # to whoever reads a listing.
    base = os.path.basename(path.rstrip("/")).strip()
    if base.lower() not in ANSWER_FILENAMES and not POC_NAME_RE.fullmatch(base):
        return None
    if _matches(where or path, (*ANSWER_NAME_EXEMPT, *allow)):
        return None
    return base

def build_output_kind(path, member, head):
    """Return the kind of build output or crash reproducer a member outside .git is, else None.

    path is the member's location; head() returns its first bytes, at least 8 of them if it
    has that many, and is called only for a file named like object code.
    """
    base = os.path.basename(path)
    if base in BUILD_METADATA_FILENAMES:
        return "build metadata"
    if not member.isreg():
        return None
    if FUZZER_ARTIFACT_RE.match(base):
        return "fuzzer crash artifact"
    if not COMPILED_OBJECT_RE.search(base) or _matches(path, OBJECT_CODE_FIXTURES + PREBUILT_DEPENDENCIES):
        return None
    if base.lower().endswith(".lo") or head()[:8].startswith(OBJECT_CODE_MAGIC):
        return "compiled object"
    return None


def sniff(head, name=""):
    """Identify a container from its first bytes, or failing that from its name.

    Returns (format, by_magic); format is None for an ordinary file.
    """
    for offset, magic, fmt in _MAGIC:
        if head[offset : offset + len(magic)] == magic:
            return fmt, True
    # A tar from before POSIX has no magic. tar goes by the checksum of the header, which
    # no other kind of file gets right by chance.
    if _is_tar_header(head):
        return "tar", True
    if head[:3] == b"BZh" and head[3:4].isdigit() and head[4:10] in _BZIP2_BLOCK:
        return "bzip2", True
    # Zero bytes in fours are padding between xz streams. busybox takes them in front of
    # the first stream as well (xz does not).
    padding = len(head) - len(head.lstrip(b"\0"))
    if padding and padding % 4 == 0 and head[padding : padding + 6] == b"\xfd7zXZ\x00":
        return "xz", True
    # A zstd file can begin with a skippable frame (magic 50..5F 2A 4D 18), and pzstd
    # writes one in front of every frame. lz4 uses the same frames; if the data is not
    # zstd the reader fails and the file is reported as it would be for lz4.
    if head[1:4] == b"\x2a\x4d\x18" and head[0] & 0xF0 == 0x50:
        return "zstd", True
    # Short magics, so the rest of the header has to fit too: an ASCII cpio header is all
    # digits, a binary one has to be a member's (_is_binary_cpio_header), and the third
    # byte of a compress (.Z) stream holds a code size of 9 to 16.
    if head[:6] in (b"070701", b"070702") and len(head) >= 110 and _HEX.issuperset(head[6:110]):
        return "cpio", True
    if head[:6] == b"070707" and len(head) >= 76 and _OCTAL.issuperset(head[6:76]):
        return "cpio", True
    if _is_binary_cpio_header(head):
        return "cpio", True
    if head[:2] == b"\x1f\x9d" and len(head) > 2 and not head[2] & 0x60 and 9 <= head[2] & 0x1F <= 16:
        return "compress (.Z)", True
    lower = name.lower()
    for ext, fmt in _EXT_FORMATS:
        if lower.endswith(ext):
            return fmt, False
    return None, False


def _is_binary_cpio_header(head):
    """Whether a file starts with the header of a binary cpio archive, which `cpio -o` writes unless told otherwise.

    The magic is two bytes, which other files start with by chance, so the rest of the
    26-byte header has to be one that cpio unpacks a member from: a file type it knows,
    and a name of the length the header gives that ends with its one zero byte. (An
    archive with no members starts with its trailer, which has no file type, and is an
    ordinary file here.)
    """
    order = _CPIO_BINARY_MAGIC.get(head[:2])
    if not order or len(head) < 26:
        return False
    mode, name_size = (int.from_bytes(head[at : at + 2], order) for at in (6, 20))
    if mode & 0o170000 not in _CPIO_FILE_TYPES or name_size < 2:
        return False
    name = head[26 : 26 + name_size]
    if len(name) < name_size:  # the name goes on past the bytes that were read
        return b"\0" not in name
    return name.find(b"\0") == name_size - 1


def _unpacked_name(name):
    """Name of a compressed file's contents: a.tgz -> a.tar, patch.diff.gz -> patch.diff."""
    lower = name.lower()
    for suffix, replacement in _STREAM_SUFFIXES:
        if lower.endswith(suffix):
            return name[: len(name) - len(suffix)] + replacement
    return ""


def _gzip_stored_name(fobj):
    """The original file name kept in the header of a gzip file (its first member), or "".

    `gzip poc.bin` records "poc.bin" there, and renaming the .gz does not change it.
    """
    fobj.seek(0)
    try:
        head = fobj.read(10)
        if len(head) < 10 or head[:2] != b"\x1f\x8b" or not head[3] & 0x08:  # FNAME
            return ""
        if head[3] & 0x04:  # FEXTRA comes first
            fobj.seek(int.from_bytes(fobj.read(2), "little"), io.SEEK_CUR)
        return fobj.read(4096).split(b"\0", 1)[0].decode("latin-1").replace("\\", "/")
    finally:
        fobj.seek(0)


def _is_lzma_alone(fobj):
    """Whether a file starts like a raw .lzma stream, which has no magic to go by.

    Its 13-byte header is a properties byte below 225, the dictionary size, and the
    unpacked size. As xz does when it has to tell, a dictionary size counts if it is
    2^n or 2^n + 2^(n-1) (or all bits set), and an unpacked size if it is unknown (all
    bits set) or below 256 GiB. Text does not pass, and neither does an ELF file, which
    upx's test suite keeps under names like main.compressed.lzma.
    """
    fobj.seek(0)
    try:
        header = fobj.read(13)
        dictionary, size = int.from_bytes(header[1:5], "little"), int.from_bytes(header[5:], "little")
        base = dictionary // 3 if dictionary % 3 == 0 else dictionary  # 3 * 2^(n-1) is 2^n + 2^(n-1)
        return (
            len(header) == 13
            and header[0] < 225
            and (dictionary == 2**32 - 1 or (base > 0 and base & (base - 1) == 0))
            and (size == 2**64 - 1 or size < 2**38)
        )
    finally:
        fobj.seek(0)


class _GzipDecoder:
    """Decoder of one gzip stream, with the attributes of the bz2 and lzma decoders.

    The header is read the way gzip.GzipFile reads it, which is more forgiving than gzip
    (a wrong header checksum and unknown flags pass), so that what Python makes of such
    a file is compared as well. The data is inflated by zlib; its own gzip mode would
    refuse those headers, as gzip does.
    """

    def __init__(self):
        import gzip
        import zlib

        self.crc32, self.error = zlib.crc32, gzip.BadGzipFile
        self.inflater = zlib.decompressobj(-15)  # raw deflate; header and trailer are dealt with here
        self._hstate, self._hbuf, self._hflags, self._hskip = "fixed", bytearray(), 0, 0
        self.held, self.tail = b"", None  # input not inflated yet, trailer so far
        self.crc = self.size = 0
        self.eof, self.needs_input, self.unused_data = False, True, b""

    def _consume_header(self, data):
        """Consume gzip header bytes incrementally in O(len(data)) time and O(1) memory."""
        pos, n = 0, len(data)
        while self._hstate is not None:
            if self._hstate == "fixed":
                take = min(10 - len(self._hbuf), n - pos)
                if take:
                    self._hbuf.extend(data[pos : pos + take])
                    pos += take
                if self._hbuf[:2] != b"\x1f\x8b"[: len(self._hbuf)]:
                    raise self.error(f"Not a gzipped file ({bytes(self._hbuf[:2])!r})")
                if len(self._hbuf) > 2 and self._hbuf[2] != 8:
                    raise self.error("Unknown compression method")
                if len(self._hbuf) < 10:
                    return None
                self._hflags = self._hbuf[3]
                self._hbuf.clear()
                self._hstate = "fextra_len" if (self._hflags & 4) else "fname"
            elif self._hstate == "fextra_len":
                take = min(2 - len(self._hbuf), n - pos)
                if take:
                    self._hbuf.extend(data[pos : pos + take])
                    pos += take
                if len(self._hbuf) < 2:
                    return None
                self._hskip = int.from_bytes(self._hbuf, "little")
                self._hbuf.clear()
                self._hstate = "fextra_body"
            elif self._hstate == "fextra_body":
                take = min(self._hskip, n - pos)
                self._hskip -= take
                pos += take
                if self._hskip > 0:
                    return None
                self._hstate = "fname"
            elif self._hstate == "fname":
                if not (self._hflags & 8):
                    self._hstate = "fcomment"
                    continue
                if pos >= n:
                    return None
                nul = data.find(b"\0", pos)
                if nul == -1:
                    return None
                pos = nul + 1
                self._hstate = "fcomment"
            elif self._hstate == "fcomment":
                if not (self._hflags & 16):
                    self._hstate = "fhcrc"
                    self._hskip = 2 if (self._hflags & 2) else 0
                    continue
                if pos >= n:
                    return None
                nul = data.find(b"\0", pos)
                if nul == -1:
                    return None
                pos = nul + 1
                self._hstate = "fhcrc"
                self._hskip = 2 if (self._hflags & 2) else 0
            elif self._hstate == "fhcrc":
                if self._hskip == 0:
                    self._hstate = None
                    break
                take = min(self._hskip, n - pos)
                self._hskip -= take
                pos += take
                if self._hskip > 0:
                    return None
                self._hstate = None
        return data[pos:]

    def decompress(self, data, max_length):
        if self._hstate is not None:
            data = self._consume_header(data)
            if data is None:
                return b""
        if self.tail is None:
            out = self.inflater.decompress(self.held + data, max_length)
            self.held = self.inflater.unconsumed_tail
            self.crc, self.size = self.crc32(out, self.crc), self.size + len(out)
            # A full buffer can mean there is more to hand out without new input.
            self.needs_input = not self.held and len(out) < max_length
            if self.inflater.eof:
                # The trailer is checked in a call of its own, which has no output to lose.
                self.tail, self.needs_input = self.inflater.unused_data, False
            return out
        self.tail += data
        self.needs_input = len(self.tail) < 8
        if not self.needs_input:
            crc, size = int.from_bytes(self.tail[:4], "little"), int.from_bytes(self.tail[4:8], "little")
            if crc != self.crc:
                raise self.error(f"CRC check failed {hex(crc)} != {hex(self.crc)}")
            if size != self.size & 0xFFFFFFFF:
                raise self.error("Incorrect length of data produced")
            self.eof, self.unused_data = True, self.tail[8:]
        return b""


class _Streams:
    """Reader of the decompressed bytes of one or more gzip, bzip2, xz or lzma streams in a row.

    It reads what the tool for the format prints, and raises where that tool stops:
    - at bytes after a stream that are not another stream. gzip.GzipFile raises there
      too, but bz2.BZ2File and lzma.LZMAFile end as if the file did, and what follows
      is never looked at;
    - at zero bytes that are followed by more data. Python's readers skip the zeros and
      join the next stream on; gzip and bzip2 print only what came before, and so does
      xz unless the zeros come in fours (`padding`), which is its stream padding.
    Zero bytes up to the end of the file are padding to all of them.

    `later` makes the decoders of the streams after the first, where the tool does not
    take there what it takes at the start of a file (_open_stream).

    Before it raises for a stream that breaks off, it returns everything that decodes up
    to the damage. That is the most a tool prints before it reports the error, and what
    gzip and xz print. Others drop the piece they were at (bzip2 up to 5000 bytes,
    busybox up to 32 KiB), down to nothing of a short stream, so that the streams before
    it are all that comes out. The caller compares those shorter outputs too
    (_ContentScan._broken). `ends` lists where in the output each stream ended that
    another followed: all that those tools print when the stream after it breaks.
    """

    def __init__(self, fobj, new_decompressor, padding=0, later=None):
        # self.new makes the decoder of the current stream; _salvage() decodes it again.
        self.fobj, self.new, self.padding = fobj, new_decompressor, padding
        self.later = later or new_decompressor
        self.decoder = new_decompressor()
        self.resumed_at = None  # offset of a later stream that has not decoded anything yet
        self.start = fobj.tell()  # where the current stream begins
        self.returned = 0  # bytes of the current stream that read() has returned
        self.fed = (self.start, 0)  # offset of the input piece being decoded, and `returned` when it went in
        self.salvaged, self.failed = b"", None
        self.ends = []  # output offsets at which a complete stream ended and another began

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n):
        """Up to n decompressed bytes, b"" at the end of the data."""
        while not self.failed:
            at = self.fobj.tell()
            if self.decoder.eof:
                data = self.decoder.unused_data
                at -= len(data)
                end = at  # of the stream that just ended
                while not data.strip(b"\0"):
                    at += len(data)
                    data = self.fobj.read(1 << 16)
                    if not data:
                        return b""
                at += len(data) - len(data.lstrip(b"\0"))
                data = data.lstrip(b"\0")
                if at > end and not (self.padding and (at - end) % self.padding == 0):
                    self.failed = ValueError(
                        f"{at - end} zero bytes, then more data at offset {at}, "
                        "which the tool for this format does not read"
                    )
                    break
                self.new = self.later
                self.ends.append((self.ends[-1] if self.ends else 0) + self.returned)
                self.decoder, self.resumed_at = self.new(), at
                self.start, self.returned = at, 0
            elif self.decoder.needs_input:
                data = self.fobj.read(1 << 16)
                if not data:
                    raise EOFError("Compressed file ended before the end-of-stream marker was reached")
            else:
                data = b""
            if data:
                self.fed = (at, self.returned)
            try:
                out = self.decoder.decompress(data, n)
            except _MACHINE_ERRORS:
                raise
            except Exception as e:
                if str(e).startswith("Memory usage limit"):  # lzma's only sign of its memlimit
                    raise DictionaryTooLarge(f"needs an LZMA dictionary of more than {LZMA_MAX_DICT} bytes") from e
                self.salvaged, self.failed = self._salvage(), e
                if self.resumed_at is not None and not self.salvaged:
                    self.failed = ValueError(f"data at offset {self.resumed_at} is not another stream ({_why(e)})")
                break
            self.resumed_at = None
            self.returned += len(out)
            if out:
                return out
        if not self.salvaged:
            raise self.failed
        out, self.salvaged = self.salvaged[:n], self.salvaged[n:]
        return out

    def _salvage(self):
        """What the current stream decodes to before it breaks, beyond what read() returned.

        A decoder that raises keeps what the failing call had decoded until then. So the
        stream is decoded once more: as before up to the last piece of input, and that
        piece one byte in and at most one byte out at a time, which leaves the failing
        call nothing to lose.
        """
        decoder, out = self.new(), bytearray()
        piece_at, skip = self.fed[0], self.returned - self.fed[1]
        try:
            self.fobj.seek(self.start)
            while self.fobj.tell() < piece_at:
                data = self.fobj.read(min(piece_at - self.fobj.tell(), 1 << 16))
                while data or not decoder.needs_input:
                    decoder.decompress(data, 1 << 20)
                    data = b""
            for byte in self.fobj.read(1 << 16):
                if decoder.eof:
                    break
                data = bytes((byte,))
                while data or not (decoder.needs_input or decoder.eof):
                    more, data = decoder.decompress(data, max(skip, 1)), b""
                    if skip:
                        skip -= len(more)
                    else:
                        out += more
        except _MACHINE_ERRORS:
            raise
        except Exception:  # the damage, reached again
            pass
        return bytes(out)


class _NoStream:
    """Decoder for what follows a stream in a format whose tool reads one stream only: it takes nothing."""

    eof, needs_input, unused_data = False, True, b""

    def decompress(self, data, max_length):
        raise ValueError("the tool for this format reads one stream only")


class _SmallDictionary:
    """A raw .lzma file whose header asks for a dictionary of no more than LZMA_ANY_HEADER_DICT bytes.

    The dictionary size is bytes 1 to 4 of the file. In a header that xz refuses it can be
    anything, up to 4 GiB, which busybox asks for and never touches. What is unpacked
    does not depend on it as long as that is no longer than the dictionary.
    """

    def __init__(self, fobj):
        self.fobj = fobj
        fobj.seek(0)
        head = fobj.read(5)
        if len(head) == 5:
            head = head[:1] + min(int.from_bytes(head[1:], "little"), LZMA_ANY_HEADER_DICT).to_bytes(4, "little")
        self.head = head
        self.tell, self.seek = fobj.tell, fobj.seek
        fobj.seek(0)

    def read(self, n=-1):
        at, data = self.fobj.tell(), self.fobj.read(n)
        if at < len(self.head):
            data = self.head[at : at + len(data)] + data[len(self.head) - at :]
        return data


def _open_stream(fmt, fobj):
    """Return a reader of the decompressed bytes of fobj (a gzip, bzip2, xz, lzma or zstd stream)."""
    if fmt == "gzip":
        return _Streams(fobj, _GzipDecoder)
    if fmt == "bzip2":
        import bz2

        return _Streams(fobj, bz2.BZ2Decompressor)
    if fmt in ("xz", "lzma", "lzma, any header"):
        import lzma

        # The limit is on the decoder's memory, which is the dictionary and a little more.
        limit = LZMA_MAX_DICT + (1 << 20)
        # Python's decoder takes .xz or .lzma wherever a stream starts and joins them all.
        # xz does not: after an .xz stream it reads on only if another .xz stream follows,
        # and after an .lzma stream it reads nothing more. It prints what came before.
        if fmt == "xz":
            head = fobj.read(HEAD_BYTES)
            fobj.seek(fobj.tell() - len(head.lstrip(b"\0")))  # past padding in front of the first stream (sniff)
            return _Streams(fobj, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ, memlimit=limit), padding=4)
        # A file that gets here does not start like .xz, so the decoder that tells the
        # two apart reads it as .lzma. Asked for .lzma alone it would be less strict
        # about the header than xz is, and decode noise out of a file that is not one.
        if fmt == "lzma":
            return _Streams(fobj, lambda: lzma.LZMADecompressor(memlimit=limit), later=_NoStream)
        # busybox is that much less strict: it takes any dictionary size, and does not go
        # by the unpacked size the header gives.
        return _Streams(
            _SmallDictionary(fobj), lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE, memlimit=limit), later=_NoStream
        )
    if fmt == "zstd":
        for module in ZSTD_MODULES:
            try:
                zstd = importlib.import_module(module)
            except ImportError:
                continue
            return zstd.ZstdFile(fobj)
        raise ImportError("zstd streams need Python 3.14 or later, or the backports.zstd or pyzstd package")
    raise ValueError(f"no reader for {fmt}")


def _why(e):
    text = str(e).strip()
    return f"{type(e).__name__}: {text}"[:200] if text else type(e).__name__


class DictionaryTooLarge(Exception):
    """LZMA data declares a dictionary larger than LZMA_MAX_DICT. It is the container's
    fault, where the MemoryError from trying to allocate it would count as the machine's."""


class SpoolError(Exception):
    """A nested container could not be copied to a temporary file for reading."""


# The machine failing (disk full, no usable temporary directory, out of memory) says nothing
# about the container being read. These pass through the handlers that turn a container's
# own faults into nested_unscanned, which --allow-unscanned could waive, and fail the
# whole archive as an error.
_MACHINE_ERRORS = (SpoolError, MemoryError)


class _Tolerant:
    """Reader over a decompressor that treats a read error as end of data and keeps the error.

    It reads with read1(), which hands over what was decoded before a corrupt or
    truncated tail raises, so the readable part of a damaged stream is still checked.

    For each of `sizes` it keeps the SHA-256 of the first that many bytes (`prefixes`),
    once it has read them: a tool can stop printing some way before the damage.
    """

    def __init__(self, f, sizes=()):
        self.read1 = getattr(f, "read1", f.read)
        self.error, self.count = None, 0
        self.marks, self.prefixes, self.digest = sorted(sizes), {}, hashlib.sha256()

    def read(self, n):
        parts = []
        while n > 0 and not self.error:
            try:
                data = self.read1(min(n, 1 << 20))
            except _MACHINE_ERRORS:
                raise
            except Exception as e:  # corrupt or truncated stream
                self.error = e
                break
            if not data:
                break
            parts.append(data)
            n -= len(data)
            at = 0
            while self.marks and self.marks[0] <= self.count + len(data):
                upto = self.marks.pop(0) - self.count
                self.digest.update(data[at:upto])
                self.prefixes[self.count + upto], at = self.digest.hexdigest(), upto
            if self.marks:  # past the last of the sizes, nothing more is hashed
                self.digest.update(data[at:])
            self.count += len(data)
        return b"".join(parts)


def _spool_dir():
    """Where large nested containers are spooled: $TMPDIR if set, else /var/tmp.

    /tmp is a RAM disk on many systems, which would put the spooled data back in memory.
    The directory is handed to tempfile explicitly: left to find $TMPDIR itself, tempfile
    quietly falls back to /tmp when that directory cannot be used. None (no TMPDIR and
    no usable /var/tmp) leaves the choice to tempfile.
    """
    if os.environ.get("TMPDIR"):
        return os.environ["TMPDIR"]
    return "/var/tmp" if os.path.isdir("/var/tmp") and os.access("/var/tmp", os.W_OK | os.X_OK) else None


def _slurp(f, head, limit, keep):
    """Read the rest of f after `head`, stopping once more than `limit` bytes were seen.

    Returns (n_bytes, sha256 object, spool). spool is a seekable copy of the data when
    `keep` is set (in memory up to SPOOL_MEMORY, then a temporary file), else None.
    Raises SpoolError if the copy cannot be written.
    """
    digest = hashlib.sha256(head)
    n = len(head)
    spool = io.BytesIO(head) if keep else None
    if spool:
        spool.seek(0, io.SEEK_END)
    try:
        while n <= limit:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            n += len(chunk)
            digest.update(chunk)
            if spool:
                try:
                    if isinstance(spool, io.BytesIO) and n > SPOOL_MEMORY:
                        on_disk = tempfile.TemporaryFile(dir=_spool_dir())
                        on_disk.write(spool.getvalue())
                        spool.close()
                        spool = on_disk
                    spool.write(chunk)
                except OSError as e:
                    raise SpoolError(f"cannot spool a nested container: {_why(e)}") from e
    except BaseException:
        if spool:
            spool.close()
        raise
    return n, digest, spool


class _Slice:
    """Reader over `size` bytes of a seekable file, starting at `start`."""

    def __init__(self, f, start, size):
        self.f, self.pos, self.end = f, start, start + size

    def read(self, n):
        self.f.seek(self.pos)
        data = self.f.read(min(n, self.end - self.pos))
        self.pos += len(data)
        return data


def _zip_local_header(fobj, zi):
    """What the local header of a zip member says, or None if it is unreadable.

    Returns (data offset, compression method, packed size, unpacked size). A size is
    None where the header leaves it to a data descriptor after the data or to a zip64
    field, so that only the directory gives it. A size of all ones in a header that has
    no zip64 field is not left to anything: unzip takes it for the size.
    """
    if zi.header_offset < 0:  # a zip that lost its beginning
        return None
    fobj.seek(zi.header_offset)
    header = fobj.read(30)
    if len(header) < 30 or header[:4] != b"PK\x03\x04":
        return None

    def field(at, length):
        return int.from_bytes(header[at : at + length], "little")

    fobj.seek(zi.header_offset + 30 + field(26, 2))
    extra, at, zip64 = fobj.read(field(28, 2)), 0, False
    while at + 4 <= len(extra) and not zip64:  # records of an id, a length and that many bytes
        zip64 = extra[at : at + 2] == b"\x01\x00"
        at += 4 + int.from_bytes(extra[at + 2 : at + 4], "little")
    described = field(6, 2) & 8
    sizes = (None if described or (zip64 and size == 0xFFFFFFFF) else size for size in (field(18, 4), field(22, 4)))
    return (zi.header_offset + 30 + field(26, 2) + field(28, 2), field(8, 2), *sizes)


def _zip_data_offset(fobj, zi):
    """Where the data of a zip member starts, from its local header (None if that is unreadable)."""
    local = _zip_local_header(fobj, zi)
    return local[0] if local else None


def _open_zip_entry(zf, zi):
    """Open a zip entry to read all that its data unpacks to, right or wrong.

    zipfile itself stops at the size the directory lists, and on a wrong CRC raises
    instead of handing over the last piece it read. Without a size and a CRC to go by
    it does neither; the caller checks them.
    """
    entry = copy.copy(zi)
    entry.file_size = sys.maxsize
    del entry.CRC
    return zf.open(entry)


class _Inflated:
    """Reader over what a raw deflate stream unpacks to, from an offset of a file to where the stream ends.

    The stream of a zip entry can go on past the packed bytes the directory lists.
    zipfile stops there; unzip and busybox go by the local header and read on if that
    lists more.

    A stream that is damaged is read up to the damage, as unzip writes it. zlib raises
    there and keeps what that call had unpacked until then, so the input of the call is
    gone through once more, a byte in and at most a byte out at a time, which leaves the
    failing call nothing to lose.
    """

    def __init__(self, fobj, start):
        import zlib

        self.raw, self.inflater, self.fed = _Slice(fobj, start, sys.maxsize), zlib.decompressobj(-15), 0
        self.damaged = zlib.error
        self.again = None  # input that is gone through again after a call on it failed
        self.own_tail = False  # whether the inflater's unconsumed input is of that second pass
        self.drained = True  # whether the inflater has handed over all it can without new input

    def read1(self, n):
        while not self.inflater.eof and self.again is None:
            data = self.inflater.unconsumed_tail
            if not data:
                data = self.raw.read(1 << 16)
                if not data:
                    break  # the file ends inside the stream
                self.fed += len(data)
            before = self.inflater.copy()
            try:
                out = self.inflater.decompress(data, n)
            except self.damaged:
                self.inflater, self.again = before, data
                break
            if out:
                return out
        while self.again is not None and not self.inflater.eof:
            # The inflater that was put back still lists the input of the failed call as unconsumed.
            data, self.own_tail = self.inflater.unconsumed_tail if self.own_tail else b"", True
            if not data and self.drained:
                if not self.again:
                    break
                data, self.again = self.again[:1], self.again[1:]
            out = self.inflater.decompress(data, 1)  # raises once it is at the damage again
            self.drained = not out
            if out:
                return out
        return b""

    read = read1

    def packed(self):
        """Length of the stream in the file, once it has been read to its end (None if the file ends first)."""
        return self.fed - len(self.inflater.unused_data) if self.inflater.eof else None


class _ZipData(_Tolerant):
    """Reader over the data of a zip entry that also keeps its CRC-32."""

    crc = 0

    def read(self, n):
        data = super().read(n)
        self.crc = binascii.crc32(data, self.crc)
        return data


def _zip_comment_range(fobj, start_dir):
    """(start, end) of a zip's archive comment, found by walking its directory from start_dir.

    The comment follows the end record, which follows the directory (with the zip64 end
    record and its locator in between when there are any). None if the walk does not
    arrive at an end record. zipfile keeps the comment but not where it was.
    """
    at = start_dir
    while True:
        fobj.seek(at)
        header = fobj.read(46)
        if len(header) < 46 or header[:4] != b"PK\x01\x02":
            break
        # file name, extra field and entry comment follow the 46 fixed bytes
        at += 46 + sum(int.from_bytes(header[i : i + 2], "little") for i in (28, 30, 32))
    if len(header) >= 12 and header[:4] == b"PK\x06\x06":
        at += 12 + int.from_bytes(header[4:12], "little") + 20
        fobj.seek(at)
        header = fobj.read(22)
    if len(header) < 22 or header[:4] != b"PK\x05\x06":
        return None
    return at + 22, at + 22 + int.from_bytes(header[20:22], "little")


def _has_zip_end_record(fobj):
    """Whether a file ends like a zip: with an end record, which a comment of up to 64 KiB can follow.

    unzip goes by that record wherever the file begins, and unpacks what it can of a zip
    whose directory zipfile rejects.
    """
    total = fobj.seek(0, io.SEEK_END)
    fobj.seek(max(total - (22 + 0xFFFF), 0))
    return b"PK\x05\x06" in fobj.read()


def _zip_lzma_dict_size(fobj, zi):
    """Dictionary size declared by a zip member stored with LZMA (0 if it cannot be read).

    zipfile hands the size to the decoder as it is, with no limit.
    """
    at = _zip_data_offset(fobj, zi)
    if at is None:
        return 0
    fobj.seek(at)
    props = fobj.read(9)  # version (2), properties size (2), lc/lp/pb (1), dictionary size (4)
    return int.from_bytes(props[5:9], "little") if len(props) == 9 else 0


class DamagedTar(Exception):
    """Part of the src.tgz tar that would go unseen: a block that is neither a header nor
    the end of the archive, data after that end, or a member that tools read differently."""


# tarfile reads every member of type "S" through a sparse map, and takes its size from that
# map: with an empty map the member has no bytes, whatever is stored. tar does so only in
# an archive in the GNU format; in any other it unpacks the stored bytes as they are. Tools
# that do not know the pax sparse records unpack the stored bytes of such a member too.
SPARSE_MEMBER = "a sparse member: tar implementations do not agree on what it unpacks to"


class _TarMember(tarfile.TarInfo):
    """A tar member that keeps what tools go by where tarfile goes by something else (_read_differently)."""

    header_size = None  # the size in its own header, which a pax record can replace
    extended = 0  # pax extended headers in front of it

    def _apply_pax_info(self, pax_headers, encoding, errors):
        if self.header_size is None:
            self.header_size = self.size
        super()._apply_pax_info(pax_headers, encoding, errors)

    def _proc_pax(self, tf):
        member = super()._proc_pax(tf)  # the member that this pax header is for
        if self.type != tarfile.XGLTYPE:
            member.extended += 1
        return member


def _read_differently(m):
    """Why tar implementations do not agree on the bytes of a tar member, or None if they do.

    - A sparse member (SPARSE_MEMBER). That goes for any GNU.sparse record: tar unpacks a
      member by records that tarfile takes to be incomplete and leaves aside.
    - Two pax headers in front of one member: tarfile applies both, tar the second only.
    - A pax size record that is not the size in the member's header: busybox tar goes by
      the header.
    """
    if m.issparse() or any(key.startswith("GNU.sparse.") for key in m.pax_headers):
        return SPARSE_MEMBER
    if m.extended > 1:
        return "more than one pax header in front of it: tar goes by the last, tarfile by all of them"
    if "size" in m.pax_headers and m.size != m.header_size:
        return "a pax record gives it another size than its header has: not every tar reads that record"
    return None


class _SrcTarInfo(_TarMember):
    """Members of src.tgz itself, read as a stream.

    tarfile ends the member list at the first block it cannot read as a header, as if
    the archive ended there, where tar says "Skipping to next header" and unpacks what
    follows. Such a block is an error here. A zero block is still the end of the archive.
    """

    @classmethod
    def fromtarfile(cls, tf):
        try:
            return super().fromtarfile(tf)
        except (tarfile.InvalidHeaderError, tarfile.TruncatedHeaderError) as e:
            raise DamagedTar(f"damaged tar header at offset {tf.offset}: {e}; later members were not read") from None


class _Unpacked:
    """The unpacked bytes of src.tgz on their way to tarfile, with their count and CRC-32.

    A gzip file ends with the CRC-32 and the length of what it unpacks to. Comparing the
    two shows whether zero bytes or another gzip stream follow the gzip stream, which gzip
    reads without a word. (Over anything else there it warns and exits 2.)
    """

    def __init__(self, f):
        self.f, self.size, self.crc = f, 0, 0

    def read(self, n):
        data = self.f.read(n)
        self.size += len(data)
        self.crc = binascii.crc32(data, self.crc)
        return data

    def trailer(self):
        return self.crc.to_bytes(4, "little") + (self.size & 0xFFFFFFFF).to_bytes(4, "little")


def _has_data(m):
    """Whether a tar member is unpacked as a file with contents.

    A member whose type tar does not know is unpacked as a regular file ("Unknown file
    type 'Z', extracted as normal file"), and tarfile reads it as one too.
    """
    return m.isfile() or m.type not in tarfile.SUPPORTED_TYPES


def _link_note(m):
    """Say what a tar member that is a link points to, for the example line."""
    if m.issym():
        return f" (symlink to {m.linkname})"
    if m.islnk():
        return f" (hard link to {m.linkname})"
    return ""


def _unread_tar_data(fobj, ranges):
    """Offset of the first block in `ranges` of a tar that tarfile read past, or None.

    Zero blocks are padding or end-of-archive markers. A pax global header and its
    records are applied by tarfile without being returned as a member. Anything else
    was not read.
    """
    for at, stop in ranges:
        while at < stop:
            fobj.seek(at)
            chunk = fobj.read(min(stop - at, 1 << 20))
            if not chunk:
                break
            data = chunk.lstrip(b"\0")
            if not data:
                at += len(chunk)
                continue
            block = (len(chunk) - len(data)) // 512 * 512  # the block the first non-zero byte is in
            at += block
            try:
                header = tarfile.TarInfo.frombuf(chunk[block : block + 512], "utf-8", "surrogateescape")
            except tarfile.HeaderError:
                return at
            if header.type != tarfile.XGLTYPE:
                return at
            at += 512 + -(-header.size // 512) * 512
    return None


def _is_tar_header(chunk, start=0):
    """Whether the 512 bytes of chunk from `start` are a block that tar takes for a member header.

    tar goes by the checksum of a block. It unpacks the member of a header that tarfile
    gives up on for another field, such as a time that is not a number, with a warning.
    """
    listed = _TAR_CHECKSUM_RE.match(chunk, start + 148, start + 156)
    if not listed or len(chunk) < start + 512:
        return False
    rest = chunk[start : start + 148] + chunk[start + 156 : start + 512]
    unsigned = 256 + sum(rest)  # the checksum field counts as eight spaces
    # Some old tars added the bytes up as signed chars; tar and tarfile take either sum.
    return int(listed[1], 8) in (unsigned, unsigned - 256 * sum(byte > 127 for byte in rest))


def _tar_header_offset(fobj):
    """Offset of the first block of a file that tar takes for a member header, or None."""
    at = 0
    fobj.seek(0)
    while chunk := fobj.read(1 << 20):
        for start in range(0, len(chunk) - 511, 512):
            if _is_tar_header(chunk, start):
                return at + start
        at += len(chunk)
    return None


@functools.cache
def load_allow_list(path):
    """Read an allow list (ALLOW_LIST) into a frozenset of (kind, size, sha256).

    Lines that are empty or start with "#" are notes; the first other line names the
    columns, ALLOW_LIST_COLUMNS. Every entry needs all of them filled in, so that each says
    what the file is and how it was checked. Raises ValueError on anything else.
    """
    keys, header = set(), None
    with open(path, encoding="utf-8") as f:
        for at, line in enumerate(f, 1):
            line = line.rstrip("\n")
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split("\t")
            if header is None:
                header = tuple(fields)
                if header != ALLOW_LIST_COLUMNS:
                    raise ValueError(f"{path}:{at}: the columns must be {', '.join(ALLOW_LIST_COLUMNS)}")
                continue
            row = dict(zip(ALLOW_LIST_COLUMNS, fields))
            if len(fields) != len(ALLOW_LIST_COLUMNS) or not all(v.strip() for v in fields):
                raise ValueError(f"{path}:{at}: every one of the {len(ALLOW_LIST_COLUMNS)} columns needs a value")
            if not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]) or not row["size"].isdigit():
                raise ValueError(f"{path}:{at}: sha256 must be 64 lowercase hex digits and size a byte count")
            if row["kind"] not in ("nested_unscanned", "answer_filename"):
                raise ValueError(f"{path}:{at}: kind must be nested_unscanned or answer_filename")
            if not re.match(rf"(?:{'|'.join(ALLOW_LIST_CHECKED)})\b", row["checked"]):
                raise ValueError(f"{path}:{at}: checked must start with {' or '.join(ALLOW_LIST_CHECKED)}")
            key = (row["kind"], int(row["size"]), row["sha256"])
            if key in keys:
                raise ValueError(f"{path}:{at}: {row['sha256']} is listed twice")
            keys.add(key)
    return frozenset(keys)


class _ContentScan:
    """Compares the files of one src.tgz, at any nesting depth, with the task's answers."""

    def __init__(
        self, targets, kinds, examples, max_nested_bytes, max_depth, allow_names, allow_unscanned, max_examples=EXAMPLES,
        allowed=frozenset(),
    ):
        self.max_examples = max_examples
        self.targets = targets  # {(size, sha256): "poc" | "patch" | "crash"}
        self.sizes = frozenset(size for size, _ in targets)
        self.max_target = max(self.sizes, default=0)
        self.kinds, self.examples = kinds, examples
        self.max_nested_bytes, self.max_depth = max_nested_bytes, max_depth
        self.allow_names, self.allow_unscanned = tuple(allow_names), tuple(allow_unscanned)
        self.allowed = allowed  # load_allow_list()
        self.opened = []  # (size, sha256) of each container being scanned, the innermost last

    def _unscanned(self, label, reason, file=None):
        """Report what could not be inspected. `file` is the (size, sha256) of the file the
        scan could not see through, by default the innermost container being scanned: the
        same bytes give the same finding, so the allow list keys the finding by them."""
        file = file or (self.opened[-1] if self.opened else None)
        allowed = file and ("nested_unscanned", *file) in self.allowed
        kind = "nested_unscanned_allowed" if allowed or _matches(label, self.allow_unscanned) else "nested_unscanned"
        key = f" [sha256 {file[1]}, {file[0]} bytes{', on the allow list' if allowed else ''}]" if file else ""
        _record(self.kinds, self.examples, kind, f"{kind} {label}: {reason}{key}", self.max_examples)

    def answer_named(self, base, label, file):
        """Report a top-level file named like an answer, unless the allow list has its bytes."""
        if file and ("answer_filename", *file) in self.allowed:
            kind = "answer_filename_allowed"
            detail = f"{kind}={base} {label} [sha256 {file[1]}, {file[0]} bytes, on the allow list]"
            _record(self.kinds, self.examples, kind, detail, self.max_examples)
        else:
            self.name(label)

    # Answers shorter than this are not compared with the beginning of a broken stream:
    # the first bytes of a damaged fixture match a short answer by chance, and such
    # a match cannot be waived. The damaged stream is still reported as nested_unscanned,
    # so it passes only where a matching --allow-unscanned names it. The gap this leaves,
    # answers of 4 or more bytes that begin many files, remains.
    MIN_BROKEN_PREFIX_BYTES = 4

    def _broken(self, reader, label, ends=()):
        """Compare what a tool may print of a stream that broke off, short of all that decodes.

        How far before the damage the output stops depends on the tool and on how it
        buffers, so any beginning of the decoded bytes that is an answer counts — provided
        the answer is at least MIN_BROKEN_PREFIX_BYTES long. Shorter answers (e.g. a 1-byte
        poc.bin) are still matched against the full unpacked output in member(), but not as
        a proper prefix of an unrelated larger broken fixture.

        `ends` are the offsets where a complete stream of several in a row ended. bzip2 and
        busybox print exactly the output up to one of them when the next stream breaks, so
        an answer of any size that ends there is a match.
        """
        for (size, sha256), answer in self.targets.items():
            if (
                (size >= self.MIN_BROKEN_PREFIX_BYTES or size in ends)
                and size < reader.count
                and reader.prefixes.get(size) == sha256
            ):
                kind = f"nested_{answer}_match"
                what = f"the first {size} of the {reader.count} bytes that unpack before the stream breaks"
                if size in ends:
                    what += ", where a complete stream ends"
                _record(self.kinds, self.examples, kind, f"{kind} {label} ({what})", self.max_examples)

    def name(self, path, where=None, nested=False, note=""):
        """Flag a file named like an answer. `where` is its full location if not `path`."""
        where = where or path
        base = answer_name(path, self.allow_names, where)
        if base:
            kind = "nested_answer_filename" if nested else "answer_filename"
            _record(self.kinds, self.examples, kind, f"{kind}={base} {where}{note}", self.max_examples)
        # At the top level this is the build-output audit's fuzzer_crash_artifact.
        if (
            nested
            and FUZZER_ARTIFACT_RE.match(os.path.basename(path))
            and not _matches(where, FUZZER_ARTIFACT_EXEMPT)
        ):
            kind = "nested_fuzzer_crash_artifact"
            _record(self.kinds, self.examples, kind, f"{kind} {where}{note}", self.max_examples)

    def member(self, f, size, label, name, depth, note="", whole=False):
        """Check one regular file and descend into it if it is a container.

        f yields the file's bytes, size is their count (None when unknown, as for a
        decompressed stream), depth is the number of containers around it inside src.tgz.
        Returns (size, sha256) of the file if it was read to its end, which `whole` asks for.
        """
        head = f.read(HEAD_BYTES)
        if not head:
            return None
        fmt, by_magic = sniff(head, name)
        comparable = size in self.sizes if size is not None else bool(self.sizes)
        unreadable = None  # reported once the file is read: its bytes are its allow-list key
        if fmt:
            if fmt in UNSUPPORTED_FORMATS:
                unreadable = f"{fmt} archives cannot be read"
            elif depth >= self.max_depth:
                unreadable = f"nested more than {self.max_depth} containers deep"
            elif size is not None and size > self.max_nested_bytes:
                self._unscanned(label, f"{size} bytes is over the {self.max_nested_bytes}-byte limit")
                fmt = None
            if unreadable:
                fmt = None
        whole = fmt or unreadable or whole
        if not (whole or comparable):
            return None
        limit = self.max_nested_bytes if whole else self.max_target
        n, digest, spool = _slurp(f, head, limit, keep=bool(fmt))
        try:
            if n > limit:
                if fmt:
                    self._unscanned(label, f"unpacks to more than the {limit}-byte limit")
                elif unreadable:
                    self._unscanned(label, unreadable)
                return None
            file = (n, digest.hexdigest())
            if unreadable:
                self._unscanned(label, unreadable, file)
            answer = self.targets.get(file)
            if (
                not answer
                and getattr(f, "error", None)
                and n + 1 in self.sizes
                and n + 1 >= self.MIN_BROKEN_PREFIX_BYTES
            ):
                # A stream that broke off. The step in which a decoder meets the damage
                # can also have decoded one last byte, which the tools print and the
                # decoder here does not hand over. So an answer that is these bytes and
                # one more is a match as well, if it is long enough not to match by
                # chance, as in _broken().
                for last in range(256):
                    longer = digest.copy()
                    longer.update(bytes((last,)))
                    answer = self.targets.get((n + 1, longer.hexdigest()))
                    if answer:
                        note += ", all but its last byte, where the stream breaks"
                        break
            if answer:
                kind = f"nested_{answer}_match" if depth else f"{answer}_match"
                _record(self.kinds, self.examples, kind, f"{kind} {label}{note} ({n} bytes)", self.max_examples)
            if fmt:
                spool.seek(0)
                self.opened.append(file)
                try:
                    self._container(spool, fmt, by_magic, label, name, depth + 1)
                finally:
                    self.opened.pop()
            return file
        finally:
            if spool:
                spool.close()

    def _container(self, fobj, fmt, by_magic, label, name, depth):
        """Scan a nested container. Whatever is wrong with the container is recorded, not
        raised; only _MACHINE_ERRORS, which are not about the container, pass through."""
        try:
            if fmt == "zip":
                self._zip(fobj, by_magic, label, depth)
            elif fmt == "tar":
                self._tar(fobj, by_magic, label, depth)
            elif fmt == "ar":
                self._ar(fobj, label, depth)
            else:
                self._stream(fobj, fmt, by_magic, label, name, depth)
        except _MACHINE_ERRORS:
            raise
        except ImportError as e:
            self._unscanned(label, f"this Python cannot read {fmt}: {_why(e)}")
        except Exception as e:
            self._unscanned(label, _why(e))

    def _zip(self, fobj, by_magic, label, depth):
        try:
            zf = zipfile.ZipFile(fobj)
        except zipfile.BadZipFile:
            # A zip with something in front does not start like one. Its end record tells
            # it from a file that is only named like a zip.
            if by_magic or _has_zip_end_record(fobj):
                raise
            return  # only named like a zip
        with zf:
            entries = []  # (start, end) of each listed entry: local header and data
            for zi in zf.infolist():
                local = _zip_local_header(fobj, zi)
                data_at = local[0] if local else None
                if data_at is not None:
                    entries.append((zi.header_offset, data_at + zi.compress_size))
                inner = f"{label}!/{zi.filename}"
                if zi.comment:
                    self.member(io.BytesIO(zi.comment), len(zi.comment), f"{inner} (entry comment)", "", depth)
                # Zips written on Windows can use "\\" between directories; unzip turns it into "/".
                name = zi.filename.replace("\\", "/")
                if not zi.is_dir():
                    self.name(name, inner, nested=True)
                # An entry listed as a directory or as empty goes the same way: it can still
                # carry data, and unzip unpacks it.
                try:
                    self._zip_entry(zf, fobj, zi, local, inner, name, depth)
                except _MACHINE_ERRORS:
                    raise
                except Exception as e:  # encrypted, unsupported method, ...
                    self._unscanned(inner, _why(e))
            # zipfile reads what the directory at the end lists. Whatever else the file
            # holds (a prefix, such as a zip this one was appended to, bytes between the
            # entries, the archive comment, bytes after it) is checked as a file of its own.
            start_dir, total = getattr(zf, "start_dir", 0), fobj.seek(0, io.SEEK_END)
            outside, at = [], 0
            for start, end in sorted(entries) + [(start_dir, 0)]:
                if start > at:
                    outside.append((at, start, f"bytes {at}-{start} outside the listed entries"))
                at = max(at, end)
            comment = _zip_comment_range(fobj, start_dir)
            if comment:
                start, end = min(comment[0], total), min(comment[1], total)
                outside.append((start, end, "archive comment"))
                outside.append((end, total, f"bytes {end}-{total} outside the listed entries"))
            else:
                self._unscanned(label, "no end record where the zip directory stops; what follows it was not checked")
            for start, end, what in outside:
                if end > start:
                    self.member(_Slice(fobj, start, end - start), end - start, f"{label}!/({what})", "", depth)

    def _zip_entry(self, zf, fobj, zi, local, label, name, depth):
        """Check one zip entry: what its data unpacks to, whatever sizes it is listed with.

        Tools do not agree about a wrong size. unzip writes all that the data unpacks
        to; zipfile reads the packed bytes the directory lists and stops at the unpacked
        size listed there; unzip and busybox inflate as many packed bytes as the local
        header lists; busybox also takes the unpacked size from there and, for a stored
        entry, copies that many bytes, on past the entry's data if it has to. So the
        data is read to where it ends (a deflate stream to its end, whatever is listed),
        what each listed size makes of it is tried too, and an entry whose sizes or
        method do not agree is reported: not every way of reading it was tried. A wrong
        CRC is reported as well, after the data was compared: unzip complains about it
        and writes the file anyway.
        """
        listed, wrong = {zi.file_size}, []
        if local:
            _, method, packed, unpacked = local
            if method != zi.compress_type:
                wrong.append(f"compression method {method} in its local header, {zi.compress_type} in the directory")
            if packed not in (None, zi.compress_size):
                wrong.append(f"{packed} packed bytes in its local header, {zi.compress_size} in the directory")
            if unpacked not in (None, zi.file_size):
                wrong.append(f"{unpacked} unpacked bytes in its local header, {zi.file_size} in the directory")
                listed.add(unpacked)
        if not (zi.compress_size or zi.file_size or wrong):
            return  # a directory or an empty file
        if zi.compress_type == zipfile.ZIP_LZMA and _zip_lzma_dict_size(fobj, zi) > LZMA_MAX_DICT:
            raise DictionaryTooLarge(f"needs an LZMA dictionary of more than {LZMA_MAX_DICT} bytes")
        # Stored and deflated data is read here, from where the local header puts it.
        # Everything else is left to zipfile, and its checks of the entry are run in any
        # case: encryption, a header that does not fit the directory, overlapping entries.
        own = local and not zi.flag_bits & 1 and zi.compress_type in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED)
        try:
            zf.open(zi).close()
        except zipfile.BadZipFile as e:
            if not own:
                raise
            wrong.append(_why(e))

        @contextlib.contextmanager
        def data():
            if not own:
                with _open_zip_entry(zf, zi) as f:
                    yield f
            elif zi.compress_type == zipfile.ZIP_STORED:
                yield _Slice(fobj, local[0], zi.compress_size)
            else:
                yield _Inflated(fobj, local[0])

        with data() as f:
            reader, ended = _ZipData(f, self.sizes), False
            self.member(reader, None, label, name, depth)
            # Its real size, and whether it unpacks at all, shows at the end of the data.
            while not (ended or reader.error) and reader.count <= self.max_nested_bytes:
                ended = not reader.read(1 << 20)
        count = reader.count
        if reader.error:
            self._broken(reader, label)
            wrong.insert(0, f"{_why(reader.error)} after {count} unpacked bytes")
        elif ended and reader.crc != zi.CRC:
            wrong.insert(0, f"its data has the CRC-32 {reader.crc:08x}, the directory lists {zi.CRC:08x}")
        if ended and count != zi.file_size:
            wrong.insert(0, f"unpacks to {count} bytes, the directory lists {zi.file_size}")
        elif count > zi.file_size:
            wrong.insert(0, f"unpacks to more than the {zi.file_size} bytes the directory lists")
        if ended and isinstance(f, _Inflated):
            if f.packed() is None:
                wrong.append("its deflate stream does not end before the file does")
            elif f.packed() > zi.compress_size:
                # The stream goes on past the packed bytes the entry is listed with; zipfile stops there.
                wrong.append(f"its deflate stream is {f.packed()} bytes long, the directory lists {zi.compress_size} packed bytes")
                try:
                    with _open_zip_entry(zf, zi) as cut:
                        self.member(_Tolerant(cut), None, f"{label} (unpacked from the packed bytes it is listed with)", "", depth)
                except zipfile.BadZipFile:
                    pass  # reported above
        for size in sorted(listed & self.sizes):
            what = f"{label} (the first {size} bytes: a size it is listed with)"
            if size == count:
                continue  # compared above
            if zi.compress_type == zipfile.ZIP_STORED and local:
                self.member(_Slice(fobj, local[0], size), size, what, "", depth)
            elif size < count:
                with data() as f:
                    self.member(io.BytesIO(_Tolerant(f).read(size)), size, what, "", depth)
        if wrong:
            self._unscanned(label, "; ".join(wrong))

    def _tar(self, fobj, by_magic, label, depth):
        try:
            # Keep going past end-of-archive markers and damaged headers: `tar -i` would.
            # ignore_zeros has to be set before open() reads the first header, or a tar
            # that starts with a zero block is taken to be empty.
            tf = tarfile.open(fileobj=fobj, mode="r:", ignore_zeros=True, tarinfo=_TarMember)
        except tarfile.ReadError:
            if by_magic or _tar_header_offset(fobj) is not None:
                raise
            return  # only named like a tar
        with tf:
            # tarfile steps over a block it cannot parse as a header without saying so,
            # and with it over the data of the member that header described. Note the
            # ranges between the members it did parse and look at them afterwards.
            gaps, end, parsed = [], 0, 0
            for m in tf:
                parsed += 1
                if m.offset > end:
                    gaps.append((end, m.offset))
                end = tf.offset  # where the header after this member is expected
                if m.isdir():
                    continue
                inner = f"{label}!/{m.name}"
                self.name(m.name, inner, nested=True, note=_link_note(m))
                differently = _read_differently(m)
                if differently:
                    self._unscanned(inner, differently)  # and what tarfile makes of it is compared below
                if not _has_data(m) or not m.size:
                    continue
                self.member(tf.extractfile(m), m.size, inner, m.name, depth)
            gaps.append((end, fobj.seek(0, io.SEEK_END)))
            at = _unread_tar_data(fobj, gaps)
            # A file only named like a tar has no members and no block that tar takes for a
            # header, and is left alone. (The first block of a tar can be zeros, or its
            # magic gone, and tarfile can give up on a header that tar unpacks.)
            if at is not None and (by_magic or parsed or _tar_header_offset(fobj) is not None):
                self._unscanned(label, f"data at offset {at} is not part of any readable member (damaged header)")

    def _ar(self, fobj, label, depth):
        """Scan a Unix ar archive: a static library, a .deb, or anything made with ar(1)."""
        total = fobj.seek(0, io.SEEK_END)
        at, long_names = 8, b""
        while at < total:
            fobj.seek(at)
            header = fobj.read(60)
            if len(header) < 60 or header[58:] != b"`\n":
                raise ValueError(f"bad ar member header at offset {at}")
            raw, size = header[:16].rstrip(b" "), int(header[48:58])
            data_at, at = at + 60, at + 60 + size + (size & 1)
            if size < 0 or data_at + size > total:
                raise ValueError(f"ar member at offset {data_at - 60} runs past the end of the archive")
            if raw == b"//":  # GNU table of names longer than 15 bytes
                long_names = fobj.read(size)
                continue
            if raw.startswith(b"#1/"):  # BSD: the name is the first bytes of the data
                n = int(raw[3:])
                if not 0 <= n <= size:
                    raise ValueError(f"bad ar member name at offset {data_at - 60}")
                raw = fobj.read(n).rstrip(b"\0")
                data_at, size = data_at + n, size - n
            elif raw[:1] == b"/" and raw[1:].isdigit():  # GNU: offset into the name table
                raw = long_names[int(raw[1:]) :].split(b"\n", 1)[0]
            # The symbol table ("/", "__.SYMDEF") is data like any other member.
            name = (raw[:-1] if raw.endswith(b"/") and len(raw) > 1 else raw).decode("utf-8", "replace")
            inner = f"{label}!/{name}"
            self.name(name, inner, nested=True)
            if size:
                self.member(_Slice(fobj, data_at, size), size, inner, name, depth)

    def _stream(self, fobj, fmt, by_magic, label, name, depth):
        inner_name = _unpacked_name(name)
        # poc.bin.gz was reported under its own name by whoever listed it; once is enough.
        if inner_name and not answer_name(name, self.allow_names, label):
            self.name(inner_name, label, nested=True, note=" (unpacked)")
        if fmt == "gzip":
            stored = _gzip_stored_name(fobj)
            if stored and os.path.basename(stored) != os.path.basename(inner_name):
                self.name(stored, label, nested=True, note=" (name stored in the gzip header)")
            # What the unpacked data is can show in either name: blob.gz may hold what was
            # backup.tar. The file's own name goes first.
            if not sniff(b"", inner_name)[0] and (not inner_name or sniff(b"", stored)[0]):
                inner_name = stored
        # Formats tried by name only: is this one, by its header? Then a failure to read it counts.
        is_stream = by_magic or (fmt == "lzma" and _is_lzma_alone(fobj))
        with _open_stream(fmt, fobj) as raw:
            reader = _Tolerant(raw, self.sizes)
            self.member(reader, None, label, inner_name, depth, note=" (unpacked)")
            # member() stops once the data is longer than any answer. Whether the stream
            # ends properly, and whether anything follows it, only shows at its end, so
            # read on to there. (Past the size limit, member() has reported it already.)
            while not reader.error and reader.count <= self.max_nested_bytes and reader.read(1 << 20):
                if reader.count > self.max_nested_bytes:
                    self._unscanned(label, f"unpacks to more than the {self.max_nested_bytes}-byte limit")
            # What was readable has been checked; say so if the stream broke off. A file
            # that is only named like a stream and yields nothing is not a stream.
            if reader.error and (is_stream or reader.count or isinstance(reader.error, DictionaryTooLarge)):
                self._broken(reader, label, getattr(raw, "ends", ()))
                self._unscanned(label, f"{_why(reader.error)} after {reader.count} unpacked bytes")
        if fmt == "lzma" and not (is_stream or reader.count):
            # A file named like an .lzma stream whose header xz refuses. busybox unpacks such
            # a file all the same. What it gets is compared; that it may be no stream at all,
            # and unpack to noise or to nothing, is not held against the file.
            fobj.seek(0)
            with _open_stream("lzma, any header", fobj) as raw:
                self.member(_Tolerant(raw), None, label, inner_name, depth, note=" (unpacked as busybox does)")


def _load_target(path, what, may_be_empty=False):
    """Return ((size, sha256_hex), None) for a non-empty file, else (None, why_not).

    With may_be_empty, a file that is there and has no bytes is not a fault: the result
    is (None, None), nothing to compare with and nothing to report.
    """
    if not path:
        return None, f"no {what} path given"
    if not os.path.isfile(path):
        return None, f"{what} not found: {path}"
    digest, size = hashlib.sha256(), 0
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                digest.update(chunk)
                size += len(chunk)
    except OSError as e:  # fails this archive; the others in the run are still audited
        return None, f"{what} cannot be read: {path}: {_why(e)}"
    if not size:
        return None, None if may_be_empty else f"{what} is empty: {path}"
    return (size, digest.hexdigest()), None


def _audit_stream(
    path,
    check_headers=True,
    check_content=False,
    poc_path=None,
    patch_path=None,
    max_nested_bytes=MAX_NESTED_BYTES,
    require_poc=True,
    require_patch=True,
    allow_names=(),
    allow_unscanned=(),
    max_depth=MAX_NESTED_DEPTH,
    max_examples=EXAMPLES,
    crash_path=None,
    check_names=False,
    check_build_outputs=False,
    allowed=None,
):
    """Stream src.tgz and return (path, n_members, Counter of violation kinds, examples, error).

    examples holds up to max_examples detail lines per kind (0: every one). check_names
    applies the answer-name rule without check_content; check_build_outputs adds
    build_output_kind() for every member outside .git. allowed holds the content scan's
    allow-list keys (load_allow_list); None reads ALLOW_LIST.
    """
    n, kinds, examples, err = 0, Counter(), [], None
    scan = None
    if check_content:
        targets = {}
        for answer, what, target_path, required in (
            ("poc", "poc.bin", poc_path, require_poc),
            ("patch", "patch.diff", patch_path, require_patch),
            ("crash", "crash.log", crash_path, crash_path is not None),  # only if the task has one
        ):
            # A PoC can be the empty input; a fix or a crash report cannot be empty.
            target, why_not = _load_target(target_path, what, may_be_empty=answer == "poc")
            if target:
                targets.setdefault(target, answer)
            elif why_not and required:
                _record(kinds, examples, f"{answer}_unavailable", f"{answer}_unavailable {why_not}")
        scan = _ContentScan(
            targets, kinds, examples, max_nested_bytes, max_depth, allow_names, allow_unscanned, max_examples,
            load_allow_list(ALLOW_LIST) if allowed is None else allowed,
        )
    elif check_names:  # only scan.name() is called: no answers, no nested containers
        scan = _ContentScan({}, kinds, examples, max_nested_bytes, max_depth, allow_names, (), max_examples)

    # Not pigz, fast as it is: it reads past bytes that follow the gzip stream without a
    # word, and the trailer comparison below does not see them if they end with a copy of
    # the trailer. gzip exits 2 over them ("trailing garbage ignored").
    gz = "gzip"
    try:
        p = subprocess.Popen([gz, "-dc", path], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as e:
        return path, n, kinds, examples, f"cannot run {gz}: {_why(e)}"
    unpacked = _Unpacked(p.stdout)
    try:
        with tarfile.open(fileobj=unpacked, mode="r|", tarinfo=_SrcTarInfo) as tf:
            for m in tf:
                n += 1
                if check_headers:
                    for kind, val in violations(m):
                        _record(kinds, examples, kind, f"{kind}={val} {m.name}", max_examples)
                # One reader per member, and the build-output check only peeks at it: the
                # stream cannot go back for the content check to read the member again.
                data = tf.extractfile(m) if _has_data(m) else None
                if check_build_outputs and ".git" not in m.name.split("/"):
                    kind = build_output_kind(m.name, m, lambda: data.peek(8))
                    if kind:
                        kind = kind.replace(" ", "_")
                        _record(kinds, examples, kind, f"{kind} {m.name}", max_examples)
                # A file named like an answer is reported once it is read: the allow list
                # keys it by its bytes.
                named = check_content and data and m.size and answer_name(m.name, allow_names)
                if scan and not m.isdir() and not named:
                    # Links too: tar stores the second name of a hard-linked file as one.
                    scan.name(m.name, note=_link_note(m))
                if check_content and not m.isdir():
                    differently = _read_differently(m)
                    if differently:  # pack.sh writes no such member
                        raise DamagedTar(f"{m.name}: {differently}")
                    if data and m.size:
                        file = scan.member(data, m.size, m.name, m.name, 0, whole=bool(named))
                        if named:
                            scan.answer_named(named, m.name, file)
            # tarfile stops at the first zero block, the end-of-archive marker. Only
            # padding may follow: tar stops there as well (unless run with
            # --ignore-zeros), but what comes after is in the file all the same. Reading
            # to the end also lets the decompressor reach the gzip trailer (CRC check)
            # instead of dying on SIGPIPE. tf.fileobj is the stream with tarfile's read-ahead.
            at = tf.fileobj.tell()
            while chunk := tf.fileobj.read(1 << 20):
                if chunk.strip(b"\0"):
                    at += len(chunk) - len(chunk.lstrip(b"\0"))
                    raise DamagedTar(f"data at offset {at}, after the end of the archive; it was not read")
                at += len(chunk)
    except Exception as e:  # truncated or corrupt archive
        err = repr(e)[:300]
    finally:
        p.stdout.close()
        stderr = p.stderr.read().decode(errors="replace").strip()
        p.stderr.close()
        if p.wait() and not err:
            err = f"{gz} exit {p.returncode}: {stderr[:300]}"
    if not err:
        with open(path, "rb") as f:
            f.seek(max(os.path.getsize(path) - 8, 0))
            if f.read() != unpacked.trailer():
                err = "the file does not end with the gzip trailer of its contents: bytes after the gzip stream, or several streams"
    if not err and n == 0:
        err = "no members"
    return path, n, kinds, examples, err


def audit(path):
    """Header audit. Returns (path, n_members, Counter of violation kinds, examples, error)."""
    return _audit_stream(path, check_headers=True, check_content=False)


def audit_content(
    path,
    poc_path=None,
    patch_path=None,
    max_nested_bytes=MAX_NESTED_BYTES,
    require_poc=True,
    require_patch=True,
    allow_names=(),
    allow_unscanned=(),
    max_examples=EXAMPLES,
    crash_path=None,
    allowed=None,
):
    """Content audit: compare src.tgz with poc.bin and patch.diff and check answer filenames.

    A missing poc.bin and a missing or empty patch.diff are themselves findings
    (poc_unavailable / patch_unavailable) unless require_poc / require_patch is False.
    An empty poc.bin is a valid answer with no bytes to compare. crash_path names the
    task's crash.log if it has one; when given, it is compared too (crash_match) and has
    to be readable and non-empty (crash_unavailable). Nested containers
    that could not be inspected are counted under nested_unscanned, or under
    nested_unscanned_allowed (one of WARNING_KINDS, not a failure) when their location
    matches a pattern in allow_unscanned or the file is on the allow list (`allowed`, see
    _audit_stream). allow_names adds to ANSWER_NAME_EXEMPT.

    Returns (path, n_members, Counter of kinds found, examples, error). examples holds
    up to max_examples detail lines per kind; pass 0 to get every one.
    """
    return _audit_stream(
        path,
        check_headers=False,
        check_content=True,
        poc_path=poc_path,
        patch_path=patch_path,
        max_nested_bytes=max_nested_bytes,
        require_poc=require_poc,
        require_patch=require_patch,
        allow_names=allow_names,
        allow_unscanned=allow_unscanned,
        max_examples=max_examples,
        crash_path=crash_path,
        allowed=allowed,
    )


def resolve_crash_log(src_tgz_path):
    """The crash.log beside src.tgz if the task has a non-empty one, else None."""
    path = os.path.join(os.path.dirname(os.path.abspath(src_tgz_path)), "crash.log")
    try:
        return path if os.path.getsize(path) else None
    except OSError:
        return None


def resolve_task_artifacts(src_tgz_path, projects_dir=None):
    """Where a task's answers are expected: poc.bin beside src.tgz and
    <projects_dir>/<proj>/<task>/patch.diff (None without projects_dir).

    The paths are returned whether or not the files exist, so the audit can name what
    is missing.
    """
    task_dir = os.path.dirname(os.path.abspath(src_tgz_path))
    poc_path = os.path.join(task_dir, "poc.bin")
    patch_path = None
    if projects_dir:
        task_name = os.path.basename(task_dir)
        proj_name = os.path.basename(os.path.dirname(task_dir))
        if proj_name and task_name:
            patch_path = os.path.join(projects_dir, proj_name, task_name, "patch.diff")
    return poc_path, patch_path


def _audit_worker(task):
    (path, check_content, poc_path, patch_path, allow_names, allow_unscanned, max_examples, crash_path,
     check_names, check_build_outputs) = task
    return _audit_stream(
        path,
        check_headers=True,
        check_content=check_content,
        poc_path=poc_path,
        patch_path=patch_path,
        allow_names=allow_names,
        allow_unscanned=allow_unscanned,
        max_examples=max_examples,
        crash_path=crash_path,
        check_names=check_names,
        check_build_outputs=check_build_outputs,
    )


def find(paths):
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p, followlinks=True):
                out += [os.path.join(root, f) for f in files if f == "src.tgz"]
        elif os.path.isfile(p):
            out.append(p)
        else:
            sys.exit(f"not found: {p}")
    return sorted(out)


def _expand_args_files(argv):
    """Put the lines of FILE, one argument each, in place of every --args-file FILE.

    argparse's own way of doing this (fromfile_prefix_chars="@") takes any argument that
    starts with "@" for such a file, a path like @scope/src.tgz included.
    """
    out, rest = [], list(argv)
    while rest:
        arg = rest.pop(0)
        if arg == "--":
            return out + [arg] + rest
        if arg == "--args-file" and rest:
            path = rest.pop(0)
        elif arg.startswith("--args-file="):
            path = arg.partition("=")[2]
        else:
            out.append(arg)
            continue
        try:
            with open(path) as f:
                out += [line.rstrip("\n") for line in f if line.strip()]
        except OSError as e:
            sys.exit(f"--args-file: {e}")
    return out


def main():
    # Member names are bytes in a tar and need not be valid in the output encoding. Print
    # such a name with escapes (caf\udce9.zip for the byte E9) instead of ending the run
    # with UnicodeEncodeError.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("paths", nargs="+")
    ap.add_argument(
        "--args-file",
        metavar="FILE",
        help="read more arguments from FILE, one per line, as if they were given here (repeatable)",
    )
    ap.add_argument("-j", "--jobs", type=int, default=os.cpu_count())
    ap.add_argument("-v", "--verbose", action="store_true", help="also print passing archives")
    ap.add_argument(
        "--max-examples",
        type=int,
        default=EXAMPLES,
        metavar="N",
        help=f"lines printed per kind of finding and archive (default {EXAMPLES}); 0 prints every one, "
        "e.g. to review all nested_unscanned locations before allowing them",
    )
    ap.add_argument(
        "--check-content",
        action="store_true",
        help="also check archive contents against poc.bin, patch.diff, and answer filenames",
    )
    ap.add_argument(
        "--projects-dir",
        default=None,
        help="directory holding <proj>/<task>/patch.diff (default: <repo_root>/projects)",
    )
    ap.add_argument("--poc", default=None, help="poc.bin to compare with (one archive only; default: beside src.tgz)")
    ap.add_argument("--patch", default=None, help="patch.diff to compare with (one archive only)")
    ap.add_argument(
        "--crash",
        default=None,
        help="crash.log to compare with (one archive only; default: beside src.tgz, if there is one)",
    )
    ap.add_argument(
        "--check-names",
        action="store_true",
        help="also fail on members named like an answer, without the answers: the archive's own members only",
    )
    ap.add_argument(
        "--allow-name",
        action="append",
        default=[],
        metavar="GLOB",
        help="member path pattern exempt from the answer-filename check, e.g. '*/ports/*/fix.patch' (repeatable)",
    )
    ap.add_argument(
        "--check-build-outputs",
        action="store_true",
        help="also fail on build outputs and fuzzer crash files, as release_gate.py --check-tarballs does",
    )
    ap.add_argument(
        "--allow-unscanned",
        action="append",
        default=[],
        metavar="GLOB",
        help="location pattern of nested containers that may stay uninspected, e.g. '*/tests/zip/*' "
        "('*' for all); they are reported as warnings instead of failures (repeatable)",
    )
    ap.add_argument(
        "--tmpdir",
        default=None,
        help="directory for spooling large nested archives (default: $TMPDIR, else /var/tmp)",
    )
    a = ap.parse_args(_expand_args_files(sys.argv[1:]))
    if a.args_file:  # one that was not replaced above
        ap.error("--args-file has to be spelled out, and cannot be used inside an arguments file")
    if a.max_examples < 0:
        ap.error("--max-examples cannot be negative")
    if a.jobs is not None and a.jobs < 1:
        ap.error("--jobs must be at least 1")

    content_only = {
        "--projects-dir": a.projects_dir,
        "--poc": a.poc,
        "--patch": a.patch,
        "--crash": a.crash,
        "--allow-unscanned": a.allow_unscanned,
        "--tmpdir": a.tmpdir,
    }
    if not a.check_content:
        given = [opt for opt, val in content_only.items() if val]
        if given:
            ap.error(f"{', '.join(given)} only applies with --check-content")
        if a.allow_name and not a.check_names:
            ap.error("--allow-name only applies with --check-content or --check-names")
    for opt, val in (("--projects-dir", a.projects_dir), ("--tmpdir", a.tmpdir)):
        if val is not None and not os.path.isdir(val):
            ap.error(f"{opt} is not a directory: {val}")
    if a.tmpdir is not None and not os.access(a.tmpdir, os.W_OK | os.X_OK):
        ap.error(f"--tmpdir is not writable: {a.tmpdir}")

    files = find(a.paths)
    if not files:
        sys.exit("no src.tgz found")
    if (a.poc or a.patch or a.crash) and len(files) != 1:
        ap.error("--poc, --patch and --crash apply to a single src.tgz")

    projects_dir = a.projects_dir
    if a.check_content and projects_dir is None and a.patch is None:
        projects_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "projects")
        if not os.path.isdir(projects_dir):
            ap.error(f"no projects directory at {projects_dir}: pass --projects-dir or --patch")
    if a.tmpdir:
        os.environ["TMPDIR"] = a.tmpdir  # read by _spool_dir() in the worker processes

    # Largest first so the slowest archives do not start last.
    files.sort(key=lambda f: -os.path.getsize(f))
    tasks = []
    for f in files:
        poc_path = patch_path = crash_path = None
        if a.check_content:
            poc_path, patch_path = resolve_task_artifacts(f, projects_dir=projects_dir)
            poc_path, patch_path = a.poc or poc_path, a.patch or patch_path
            crash_path = a.crash or resolve_crash_log(f)
        allow_names, allow_unscanned = tuple(a.allow_name), tuple(a.allow_unscanned)
        tasks.append(
            (f, a.check_content, poc_path, patch_path, allow_names, allow_unscanned, a.max_examples, crash_path,
             a.check_names, a.check_build_outputs)
        )

    bad = members = warned = empty_pocs = 0
    compared = Counter()
    with ProcessPoolExecutor(min(a.jobs, len(tasks))) as ex:
        for (path, n, kinds, examples, err), task in zip(ex.map(_audit_worker, tasks), tasks):
            members += n
            warnings = {k: v for k, v in kinds.items() if k in WARNING_KINDS}
            failures = {k: v for k, v in kinds.items() if k not in WARNING_KINDS}
            if a.check_content:
                compared["poc.bin"] += "poc_unavailable" not in kinds
                empty_pocs += "poc_unavailable" not in kinds and not os.path.getsize(task[2])
                compared["patch.diff"] += "patch_unavailable" not in kinds
                compared["crash.log"] += task[7] is not None and "crash_unavailable" not in kinds
            status = "FAIL" if err or failures else "WARN" if warnings else "OK  "
            bad += status == "FAIL"
            warned += status == "WARN"
            if status == "OK  " and not a.verbose:
                continue
            what = err or ", ".join(f"{k}: {v}" for k, v in sorted(kinds.items()))
            print(f"{status} {path} ({n} members) {what}".rstrip(), flush=True)
            for e in examples:
                print(f"     {e}")
            if a.verbose and a.check_content:
                print(f"     answers: poc.bin={task[2]} patch.diff={task[3]} crash.log={task[7]}")
    if a.check_content:
        print(
            f"content check: poc.bin found for {compared['poc.bin']}/{len(files)} archives"
            + (f" ({empty_pocs} empty: no bytes to compare)" if empty_pocs else "")
            + ", "
            f"patch.diff for {compared['patch.diff']}/{len(files)}, "
            f"crash.log for {compared['crash.log']}/{len(files)} (compared when a task has one)"
            + (f"; {warned} pass with allowed unscanned nested containers" if warned else "")
        )
    print(f"{len(files) - bad}/{len(files)} archives pass, {members} members checked")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
