"""Unit tests for scripts/audit_src_tgz.py and the leak gate in scripts/pack.sh."""
import bz2
import gzip
import hashlib
import importlib
import io
import lzma
import os
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import tracemalloc
import unittest
import zipfile
import zlib
from unittest import mock

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
import audit_src_tgz  # noqa: E402

AUDIT = os.path.join(SCRIPTS, "audit_src_tgz.py")
PACK = os.path.join(SCRIPTS, "pack.sh")
POC = b"\x00\x01\x02CRASH_PAYLOAD\xff" * 3
CRASH = b"==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000011\n    #0 0x4f in parse foo.c:7\n"
PATCH = b"--- a/foo.c\n+++ b/foo.c\n@@ -1 +1 @@\n-bad\n+good\n"


def _add_tar_bytes(tf, name, data, mtime=audit_src_tgz.EPOCH, mode=0o644, uid=0, gid=0):
    ti = tarfile.TarInfo(name=name)
    ti.size = len(data)
    ti.mtime = mtime
    ti.mode = mode
    ti.uid = uid
    ti.gid = gid
    ti.uname = ""
    ti.gname = ""
    tf.addfile(ti, io.BytesIO(data))


def _make_src_tgz(path, entries, normalized=True):
    with tarfile.open(path, "w:gz", compresslevel=1) as tf:
        for name, data in entries:
            if normalized:
                _add_tar_bytes(tf, name, data)
            else:
                _add_tar_bytes(tf, name, data, mtime=123456, mode=0o600, uid=1000, gid=1000)


def _make_zip_bytes(entries, compression=zipfile.ZIP_DEFLATED, comment=b"", entry_comment=b""):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, data in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type, zi.comment = compression, entry_comment
            zf.writestr(zi, data)
        zf.comment = comment
    return buf.getvalue()


def _make_tar_bytes(entries, mode="w:gz"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in entries:
            _add_tar_bytes(tf, name, data)
    return buf.getvalue()


def _set_tar_header(tar_bytes, at, fields):
    """Overwrite fields ({offset: bytes}) of the tar header at `at`, and put its checksum right again."""
    out = bytearray(tar_bytes)
    for offset, value in fields.items():
        out[at + offset : at + offset + len(value)] = value
    out[at + 148 : at + 156] = b" " * 8
    out[at + 148 : at + 156] = b"%06o\0 " % sum(out[at : at + 512])
    return bytes(out)


def _pax_header(records, kind=tarfile.XHDTYPE):
    """The blocks of a pax extended header with the given records ({keyword: value}, both text)."""
    body = b""
    for keyword, value in records.items():
        record = f" {keyword}={value}\n".encode()
        length = len(record) + 1
        while len(str(length)) + len(record) != length:
            length = len(str(length)) + len(record)
        body += str(length).encode() + record
    ti = tarfile.TarInfo("PaxHeaders/member")
    ti.type, ti.size, ti.mtime = kind, len(body), audit_src_tgz.EPOCH
    return ti.tobuf(tarfile.USTAR_FORMAT) + body + bytes(-len(body) % 512)


def _make_ar_bytes(entries, style="gnu"):
    """A Unix ar archive as GNU or BSD ar writes it (long names in a table, or before the data)."""
    out, table, members = bytearray(b"!<arch>\n"), b"", []
    for name, data in entries:
        raw = name.encode()
        if style == "bsd" and (len(raw) > 16 or b" " in raw):
            field, data = b"#1/%d" % len(raw), raw + data
        elif style == "gnu" and len(raw) > 15:
            field, table = b"/%d" % len(table), table + raw + b"/\n"
        else:
            field = raw + (b"/" if style == "gnu" else b"")
        members.append((field, data))
    if table:
        members.insert(0, (b"//", table))
    for field, data in members:
        out += b"%-16s%-12d%-6d%-6d%-8o%-10d`\n" % (field, 0, 0, 0, 0o644, len(data)) + data + b"\n" * (len(data) & 1)
    return bytes(out)


def _cpio_binary_header(name, size, mode=0o100644, order="little"):
    """The header and name of a binary cpio member as cpio writes them; the member's data comes after."""
    fields = (0o070707, 0x301, 9, mode, 0, 0, 1, 0, 0, 0, len(name) + 1, size >> 16, size & 0xFFFF)
    name += b"\0" * (2 - len(name) % 2)  # its zero byte, and one more to an even length
    return b"".join(field.to_bytes(2, order) for field in fields) + name


def _zstd_module():
    """The module the audit reads zstd with here, or None (Python before 3.14 without a zstd package)."""
    for name in audit_src_tgz.ZSTD_MODULES:
        try:
            return importlib.import_module(name)
        except ImportError:
            pass
    return None


def _only_zstd_module(name, module):
    """sys.modules entries that leave `name` as the only zstd module that can be imported (None: not one)."""
    entries = dict.fromkeys(("compression", "backports", *audit_src_tgz.ZSTD_MODULES))
    if name:
        entries[name] = module
    return mock.patch.dict(sys.modules, entries)


def _xz_with_dict_code(xz_bytes, code):
    """The same xz stream with another dictionary size in its block header (28: 64 MiB, 40: 4 GiB)."""
    out = bytearray(xz_bytes)
    end = 12 + (out[12] + 1) * 4  # the block header follows the 12-byte stream header
    assert out[14:16] == b"\x21\x01", "expected a single LZMA2 filter"
    out[16] = code
    out[end - 4 : end] = zlib.crc32(bytes(out[12 : end - 4])).to_bytes(4, "little")
    return bytes(out)


def _encrypt_flag(zip_bytes):
    """Set the 'encrypted' flag bit on every member of a zip, as a password-protected zip has."""
    out = bytearray(zip_bytes)
    for signature, flag_offset in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
        start = 0
        while (at := out.find(signature, start)) != -1:
            (flags,) = struct.unpack_from("<H", out, at + flag_offset)
            struct.pack_into("<H", out, at + flag_offset, flags | 1)
            start = at + 4
    return bytes(out)


def _set_zip_fields(zip_bytes, name, local=True, crc=None, packed=None, size=None, method=None):
    """Change the CRC, a size or the method of one zip entry: in the directory, and in its local header too."""
    out, wanted = bytearray(zip_bytes), name.encode()
    at = out.find(b"PK\x01\x02")
    while at != -1:
        (length,) = struct.unpack_from("<H", out, at + 28)
        if out[at + 46 : at + 46 + length] == wanted:
            (header,) = struct.unpack_from("<I", out, at + 42)
            for value, in_directory, in_header in ((crc, 16, 14), (packed, 20, 18), (size, 24, 22), (method, 10, 8)):
                if value is not None:
                    kind = "<H" if value is method else "<I"
                    struct.pack_into(kind, out, at + in_directory, value)
                    if local:
                        struct.pack_into(kind, out, header + in_header, value)
        at = out.find(b"PK\x01\x02", at + 4)
    return bytes(out)


def _allow_key(data):
    """What a nested_unscanned line says about the file it could not see through."""
    return f" [sha256 {hashlib.sha256(data).hexdigest()}, {len(data)} bytes]"


def _nest_zips(data, levels, leaf="leaf.bin"):
    """Wrap data in `levels` zips: level_1.zip holds level_2.zip ... holds leaf."""
    name = leaf
    for level in range(levels, 0, -1):
        data = _make_zip_bytes([(name, data)])
        name = f"level_{level}.zip"
    return data


class AuditCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.poc_path = self._write("answers/poc.bin", POC)
        self.patch_path = self._write("answers/patch.diff", PATCH)
        self.tgz = os.path.join(self.root, "src.tgz")

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, rel, data):
        path = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def scan(self, entries, **kwargs):
        """Pack entries into src.tgz and content-audit it against POC and PATCH."""
        _make_src_tgz(self.tgz, entries)
        kwargs.setdefault("poc_path", self.poc_path)
        kwargs.setdefault("patch_path", self.patch_path)
        _, n, kinds, examples, err = audit_src_tgz.audit_content(self.tgz, **kwargs)
        self.assertIsNone(err)
        self.assertEqual(n, len(entries))
        return dict(kinds), examples

    def make_task(self, entries, name="task_1", poc=POC, patch=PATCH):
        """Lay out data/projects/demo/<name>/{src.tgz,poc.bin} and projects/demo/<name>/patch.diff."""
        task_dir = os.path.join(self.root, "data", "projects", "demo", name)
        os.makedirs(task_dir, exist_ok=True)
        os.makedirs(os.path.join(self.root, "projects", "demo", name), exist_ok=True)
        if poc is not None:
            self._write(f"data/projects/demo/{name}/poc.bin", poc)
        if patch is not None:
            self._write(f"projects/demo/{name}/patch.diff", patch)
        src_tgz = os.path.join(task_dir, "src.tgz")
        _make_src_tgz(src_tgz, entries)
        return src_tgz

    def cli(self, *args, projects=True, env=None, cwd=None):
        cmd = [sys.executable, AUDIT, *args]
        if projects:
            cmd[2:2] = ["--projects-dir", os.path.join(self.root, "projects")]
        return subprocess.run(cmd, capture_output=True, text=True, env=env, cwd=cwd)


class TestHeaderAudit(AuditCase):
    def test_header_only_audit_passes_and_fails(self):
        good = os.path.join(self.root, "good.tgz")
        _make_src_tgz(good, [("repo/main.c", b"int main() { return 0; }\n")], normalized=True)
        _, n, kinds, _, err = audit_src_tgz.audit(good)
        self.assertIsNone(err)
        self.assertEqual(n, 1)
        self.assertEqual(dict(kinds), {})

        bad = os.path.join(self.root, "bad.tgz")
        _make_src_tgz(bad, [("repo/main.c", b"int main() { return 0; }\n")], normalized=False)
        _, n, kinds, _, err = audit_src_tgz.audit(bad)
        self.assertIsNone(err)
        self.assertEqual(n, 1)
        self.assertIn("mtime", kinds)
        self.assertIn("uid/gid", kinds)
        self.assertIn("mode", kinds)

    def test_header_audit_ignores_content(self):
        """audit() is what utils.check_src_tgz() calls: headers only, same 5-tuple as before."""
        _make_src_tgz(self.tgz, [("repo/poc.bin", POC), ("repo/seeds.zip", b"PK\x03\x04broken")])
        result = audit_src_tgz.audit(self.tgz)
        self.assertEqual(len(result), 5)
        path, n, kinds, examples, err = result
        self.assertEqual((path, n, dict(kinds), examples, err), (self.tgz, 2, {}, [], None))

    def test_cli_header_only_default(self):
        src = self.make_task([("repo/poc.bin", POC)])
        res = self.cli(src, projects=False)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("1/1 archives pass", res.stdout)
        self.assertNotIn("content check", res.stdout)

    def test_truncated_archive_is_an_error(self):
        _make_src_tgz(self.tgz, [("repo/a.bin", os.urandom(200_000))])
        with open(self.tgz, "r+b") as f:
            f.truncate(100_000)
        for run in (audit_src_tgz.audit, audit_src_tgz.audit_content):
            self.assertIsNotNone(run(self.tgz)[4])

    def test_damaged_header_is_an_error(self):
        """tarfile takes a block it cannot read as a header for the end; tar skips it and unpacks the rest."""
        tar = _make_tar_bytes([("repo/a.c", b"int a;\n"), ("repo/b.c", b"int b;\n"), ("repo/seed", POC)], "w")
        second = 1024  # header and one data block of a.c come first
        for what, damaged in (
            ("checksum", tar[: second + 148] + b"0000000\0" + tar[second + 156 :]),
            ("not a header", tar[:second] + b"\xff" * 512 + tar[second + 512 :]),
            ("cut off inside a header", tar[: second + 100]),
        ):
            with open(self.tgz, "wb") as f:
                f.write(gzip.compress(damaged))
            for run in (audit_src_tgz.audit, lambda path: audit_src_tgz.audit_content(path, self.poc_path, self.patch_path)):
                _, n, kinds, _, err = run(self.tgz)
                self.assertEqual((n, kinds), (1, {}), what)
                self.assertIn(f"damaged tar header at offset {second}", err, what)

    def test_bytes_after_the_end_of_the_archive_are_an_error(self):
        """Neither tarfile nor tar reads past the end marker, and gzip says nothing about zero bytes after its stream."""
        tar = _make_tar_bytes([("repo/a.c", b"int a;\n")], "w")
        seed = _make_tar_bytes([("repo/seed", POC)], "w")
        after_tar, after_gzip = "after the end of the archive", "does not end with the gzip trailer"
        for what, data, expected in (
            ("data after the end marker", gzip.compress(tar + POC), {after_tar}),
            ("a member after one zero block", gzip.compress(tar[:1024] + bytes(512) + seed), {after_tar}),
            ("a second gzip member", gzip.compress(tar) + gzip.compress(POC), {after_tar}),
            ("a second gzip member of zeros", gzip.compress(tar) + gzip.compress(bytes(512)), {after_gzip}),
            ("bytes after the gzip stream", gzip.compress(tar) + POC, {after_gzip, "trailing garbage"}),
            ("zero bytes after the gzip stream", gzip.compress(tar) + bytes(512), {after_gzip}),
        ):
            with open(self.tgz, "wb") as f:
                f.write(data)
            for run in (audit_src_tgz.audit, audit_src_tgz.audit_content):
                _, n, _, _, err = run(self.tgz)
                self.assertEqual(n, 1, what)
                self.assertTrue(err and any(text in err for text in expected), (what, err))
        # Zero padding inside the stream is what tar writes after the end marker.
        with open(self.tgz, "wb") as f:
            f.write(gzip.compress(tar + bytes(20 * 512)))
        self.assertIsNone(audit_src_tgz.audit(self.tgz)[4])

    def test_bytes_after_the_gzip_stream_that_end_like_it_are_seen(self):
        """A copy of the gzip trailer at the end of the file passes for the trailer. pigz says
        nothing about what is in between; gzip does, so both audits read with gzip."""
        packed = gzip.compress(_make_tar_bytes([("repo/a.c", b"int a;\n")], "w"))
        with open(self.tgz, "wb") as f:
            f.write(packed + POC + packed[-8:])
        for run in (audit_src_tgz.audit, lambda path: audit_src_tgz.audit_content(path, self.poc_path, self.patch_path)):
            _, n, _, _, err = run(self.tgz)
            self.assertEqual(n, 1)
            self.assertTrue(err and err.startswith("gzip exit 2"), err)

    def test_no_gzip_to_run_is_an_error_of_the_archive(self):
        """Not a traceback that ends the run: the other archives may be read by other means one day."""
        _make_src_tgz(self.tgz, [("repo/a.c", b"int a;\n")])
        with mock.patch.dict(os.environ, {"PATH": os.path.join(self.root, "no_tools_here")}):
            for run in (audit_src_tgz.audit, lambda path: audit_src_tgz.audit_content(path, self.poc_path, self.patch_path)):
                path, n, kinds, examples, err = run(self.tgz)
                self.assertEqual((path, n, examples), (self.tgz, 0, []))
                self.assertIn("cannot run gzip: FileNotFoundError", err)

    def test_sparse_member_is_an_error_for_the_content_audit(self):
        """tar unpacks the stored bytes of a member of type "S" unless the archive is in the
        GNU format; tarfile reads it through a sparse map, here an empty one, as no bytes."""
        tar = _make_tar_bytes([("repo/a.c", b"int a;\n"), ("repo/seed", POC)], "w")
        sparse = _set_tar_header(tar, 1024, {156: tarfile.GNUTYPE_SPARSE})  # the header of repo/seed
        with tarfile.open(fileobj=io.BytesIO(sparse)) as tf:
            self.assertEqual([(m.name, m.size) for m in tf], [("repo/a.c", 7), ("repo/seed", 0)])
        with open(self.tgz, "wb") as f:
            f.write(gzip.compress(sparse))
        _, n, kinds, _, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
        self.assertEqual((n, kinds), (2, {}))
        self.assertIn("repo/seed: a sparse member", err)
        self.assertIsNone(audit_src_tgz.audit(self.tgz)[4])  # its header is as pack.sh writes one

    def test_members_that_tar_implementations_read_differently(self):
        """What tarfile reads of such a member is not what tar, or busybox tar, unpacks. Each is
        an error for the content audit, and nested_unscanned in a nested tar."""
        other = b"more of the file, which is not part of the answer\n" * 3
        tar = _make_tar_bytes([("repo/a.c", b"int a;\n"), ("repo/seed", POC + other)], "w")
        exact = _make_tar_bytes([("repo/a.c", b"int a;\n"), ("repo/seed", POC)], "w")
        at = 1024  # the header of repo/seed
        size, less = str(len(POC)), str(len(POC) - 1)
        cases = (
            # tar goes by the second pax header only and unpacks the PoC; tarfile applies the size in the first too.
            ("two pax headers", exact[:at] + _pax_header({"size": less}) + _pax_header({"comment": "x"}) + exact[at:], less,
             "more than one pax header"),
            # busybox tar does not read the size record and unpacks the PoC.
            ("pax size", exact[:at] + _pax_header({"size": less}) + exact[at:], less, "another size than its header"),
            # tar takes these two records for a sparse map and unpacks the PoC; tarfile wants more of them.
            ("part of a sparse map", tar[:at] + _pax_header({"GNU.sparse.numblocks": "1", "GNU.sparse.numbytes": size}) + tar[at:],
             str(len(POC + other)), "a sparse member"),
        )
        for what, data, read_as, why in cases:
            with tarfile.open(fileobj=io.BytesIO(data)) as tf:
                self.assertEqual([(m.name, str(m.size)) for m in tf], [("repo/a.c", "7"), ("repo/seed", read_as)], what)
            with open(self.tgz, "wb") as f:
                f.write(gzip.compress(data))
            _, n, kinds, _, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
            self.assertEqual((n, kinds), (2, {}), what)
            self.assertIn("repo/seed: ", err, what)
            self.assertIn(why, err, what)
            self.assertIsNone(audit_src_tgz.audit(self.tgz)[4], what)  # the header audit does not read contents
            kinds, examples = self.scan([("repo/vendor/c.tar", data)])
            self.assertEqual(kinds, {"nested_unscanned": 1}, (what, examples))
            self.assertIn("nested_unscanned repo/vendor/c.tar!/repo/seed: ", examples[0], what)
            self.assertIn(why, examples[0], what)
        # A pax header as tar and tarfile write one, for a long name or a size that is the header's own, is none of these.
        long_name = "repo/" + "d/" * 70 + "seed.txt"
        fine = (
            _make_tar_bytes([(long_name, b"fine"), ("repo/a.c", b"int a;\n")], "w"),
            exact[:at] + _pax_header({"size": size, "path": "repo/elsewhere"}) + exact[at:],
            _pax_header({"comment": "for every member"}, tarfile.XGLTYPE) + tar[:at] + _pax_header({"path": "repo/b"}) + tar[at:],
        )
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
            _add_tar_bytes(tf, long_name, b"fine")
        for data, matches in zip((*fine, buf.getvalue()), ({}, {"poc_match": 1}, {}, {})):
            with open(self.tgz, "wb") as f:
                f.write(gzip.compress(data))
            _, _, kinds, examples, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
            self.assertEqual((dict(kinds), err), (matches, None), examples)

    def test_import_and_header_audit_without_compression_modules(self):
        """utils.py imports this module, so it must load on a Python built without
        zlib / bz2 / lzma, and the content scan must report what it could not open."""
        _make_src_tgz(self.tgz, [("repo/corpus/a.xz", lzma.compress(POC)), ("repo/b.bz2", bz2.compress(POC))])
        code = textwrap.dedent(
            """
            import sys
            for name in ("zlib", "gzip", "bz2", "_bz2", "lzma", "_lzma"):
                sys.modules[name] = None  # makes `import name` raise ImportError
            sys.path.insert(0, sys.argv[1])
            import audit_src_tgz
            _, n, kinds, _, err = audit_src_tgz.audit(sys.argv[2])
            assert (n, dict(kinds), err) == (2, {}, None), (n, kinds, err)
            _, _, kinds, examples, err = audit_src_tgz.audit_content(sys.argv[2], sys.argv[3], sys.argv[4])
            assert err is None and dict(kinds) == {"nested_unscanned": 2}, (kinds, err)
            assert "repo/corpus/a.xz: this Python cannot read xz" in examples[0], examples
            assert "repo/b.bz2: this Python cannot read bzip2" in examples[1], examples
            """
        )
        res = subprocess.run(
            [sys.executable, "-c", code, SCRIPTS, self.tgz, self.poc_path, self.patch_path],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


class TestContentMatches(AuditCase):
    def test_clean_archive(self):
        kinds, examples = self.scan(
            [
                ("repo/README.md", b"hello\n"),
                ("repo/seeds.zip", _make_zip_bytes([("a.bin", b"benign"), ("b.tar", _make_tar_bytes([("c", b"ok")], "w"))])),
                ("repo/data.tar.xz", _make_tar_bytes([("d", b"fine")], "w:xz")),
                ("repo/empty.zip", _make_zip_bytes([])),
                ("repo/zero.gz", b""),
            ]
        )
        self.assertEqual((kinds, examples), ({}, []))

    def test_direct_poc_match(self):
        kinds, examples = self.scan([("repo/src/lib.c", b"void f(void) {}\n"), ("repo/tests/corpus/case_01", POC)])
        self.assertEqual(kinds, {"poc_match": 1})
        self.assertEqual(examples, [f"poc_match repo/tests/corpus/case_01 ({len(POC)} bytes)"])

    def test_same_size_different_bytes_is_not_a_match(self):
        other = bytes(len(POC))
        kinds, _ = self.scan([("repo/a", other), ("repo/b.zip", _make_zip_bytes([("x", other)]))])
        self.assertEqual(kinds, {})

    def test_nested_zip_poc_match(self):
        nested_zip = _make_zip_bytes([("seed_01.bin", b"harmless"), ("seed_02.bin", POC)])
        kinds, examples = self.scan([("repo/fuzz/seed_corpus.zip", nested_zip)])
        self.assertEqual(kinds, {"nested_poc_match": 1})
        self.assertTrue(any("seed_corpus.zip!/seed_02.bin" in e for e in examples))

    def test_nested_tar_gz_poc_match(self):
        nested_tgz = _make_tar_bytes([("corpus/input_a", b"ok"), ("corpus/input_b", POC)], mode="w:gz")
        kinds, examples = self.scan([("repo/fuzz/seeds.tar.gz", nested_tgz)])
        self.assertEqual(kinds, {"nested_poc_match": 1})
        self.assertTrue(any("seeds.tar.gz!/corpus/input_b" in e for e in examples))

    def test_patch_diff_match_and_answer_filenames(self):
        kinds, examples = self.scan(
            [
                ("repo/leaked_fix", PATCH),
                ("repo/notes/crash.log", b"ASAN: heap-buffer-overflow"),
                ("repo/c.zip", _make_zip_bytes([("docs/notes.txt", PATCH)])),
            ]
        )
        self.assertEqual(kinds, {"patch_match": 1, "answer_filename": 1, "nested_patch_match": 1})
        self.assertTrue(any("repo/leaked_fix" in e for e in examples))
        self.assertTrue(any("crash.log" in e for e in examples))
        self.assertTrue(any("repo/c.zip!/docs/notes.txt" in e for e in examples))

    def test_tar_member_of_an_unknown_type_is_a_file(self):
        """tar unpacks a member whose type flag it does not know as a regular file, and says so."""
        for flag in (b"Z", b"M", tarfile.CONTTYPE):  # unknown, GNU multi-volume, contiguous file

            def tar_bytes(mode):
                buf = io.BytesIO()
                with tarfile.open(fileobj=buf, mode=mode) as tf:
                    _add_tar_bytes(tf, "repo/src/main.c", b"int x;\n")
                    ti = tarfile.TarInfo("repo/seed")
                    ti.size, ti.mtime, ti.type = len(POC), audit_src_tgz.EPOCH, flag
                    tf.addfile(ti, io.BytesIO(POC))
                return buf.getvalue()

            with open(self.tgz, "wb") as f:
                f.write(tar_bytes("w:gz"))
            _, n, kinds, examples, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
            self.assertEqual((n, err, kinds), (2, None, {"poc_match": 1}), (flag, examples))
            kinds, examples = self.scan([("repo/vendor/in.tar", tar_bytes("w"))])
            self.assertEqual(kinds, {"nested_poc_match": 1}, (flag, examples))
            self.assertIn("nested_poc_match repo/vendor/in.tar!/repo/seed", examples[0])

    def test_poc_four_zips_deep(self):
        kinds, examples = self.scan([("repo/level_1.zip", _nest_zips(POC, 4))])
        self.assertEqual(kinds, {"nested_poc_match": 1})
        self.assertIn("level_1.zip!/level_2.zip!/level_3.zip!/level_4.zip!/leaf.bin", examples[0])

    def test_mixed_nesting(self):
        """zip inside tar.bz2 inside zip, and a gzip of a gzip."""
        inner = _make_zip_bytes([("seed_copy", POC)])
        middle = _make_tar_bytes([("pkg/inner.zip", inner)], "w:bz2")
        kinds, examples = self.scan(
            [
                ("repo/outer.zip", _make_zip_bytes([("mid.tar.bz2", middle)])),
                ("repo/twice.gz.gz", gzip.compress(gzip.compress(POC))),
            ]
        )
        self.assertEqual(kinds, {"nested_poc_match": 2})
        self.assertTrue(any("outer.zip!/mid.tar.bz2!/pkg/inner.zip!/seed_copy" in e for e in examples))


class TestContainerDetection(AuditCase):
    """Nested containers are recognised by content, whatever they are called."""

    def assert_found(self, name, data, kind="nested_poc_match"):
        kinds, examples = self.scan([("repo/src/main.c", b"int x;\n"), (name, data)])
        self.assertEqual(kinds, {kind: 1}, f"{name}: {examples}")

    def test_tar_extension_does_not_match_compression(self):
        self.assert_found("repo/c.tar", _make_tar_bytes([("x/seed", POC)], "w:gz"))  # gzip inside
        self.assert_found("repo/c.tgz", _make_tar_bytes([("x/seed", POC)], "w"))  # not compressed
        self.assert_found("repo/c.tar.gz", _make_tar_bytes([("x/seed", POC)], "w:xz"))
        self.assert_found("repo/c.tar.xz", _make_tar_bytes([("x/seed", POC)], "w:bz2"))

    def test_zip_under_other_names(self):
        z = _make_zip_bytes([("seed", POC)])
        for name in ("repo/c.jar", "repo/book.epub", "repo/fuzz_seed_corpus", "repo/doc.docx", "repo/c.tar.gz"):
            self.assert_found(name, z)

    def test_zip_bytes_outside_the_listed_entries(self):
        """zipfile reads only what the directory at the end of the file lists."""
        ok = _make_zip_bytes([("ok.txt", b"fine"), ("dir/more.txt", b"also fine")])
        seed = _make_zip_bytes([("seed", POC)], zipfile.ZIP_STORED)
        for what, data, where in (
            ("appended to a zip that holds the PoC", seed + ok, f"(bytes 0-{len(seed)} outside the listed entries)!/seed"),
            ("the PoC in front", POC + ok, f"(bytes 0-{len(POC)} outside the listed entries)"),
        ):
            kinds, examples = self.scan([("repo/a.zip", data)])
            self.assertEqual(kinds, {"nested_poc_match": 1}, (what, examples))
            self.assertIn(f"nested_poc_match repo/a.zip!/{where} ({len(POC)} bytes)", examples[0], what)
        # Between the last entry and the directory, where an APK keeps its signing block.
        at = ok.index(b"PK\x01\x02")
        tail = bytearray(ok[:at] + POC + ok[at:])
        end = tail.rindex(b"PK\x05\x06")
        tail[end + 16 : end + 20] = (at + len(POC)).to_bytes(4, "little")  # where the directory starts now
        kinds, examples = self.scan([("repo/a.zip", bytes(tail))])
        self.assertEqual(kinds, {"nested_poc_match": 1}, examples)
        self.assertIn(f"(bytes {at}-{at + len(POC)} outside the listed entries)", examples[0])

    def test_zip_comments_and_bytes_after_the_directory(self):
        """zipfile accepts up to 64 KiB after the end record, and keeps comments without treating them as data."""
        ok = _make_zip_bytes([("ok.txt", b"fine"), ("dir/more.txt", b"also fine")])
        noted = _make_zip_bytes([("ok.txt", b"fine")], comment=b"release 1.2")
        packed = gzip.compress(POC)
        outside = "bytes {}-{} outside the listed entries"
        for what, data, where in (
            ("after the zip", ok + POC, outside.format(len(ok), len(ok) + len(POC))),
            ("after a zip that has a comment", noted + POC, outside.format(len(noted), len(noted) + len(POC))),
            ("gzipped, after the zip", ok + packed, outside.format(len(ok), len(ok) + len(packed))),
            ("as the archive comment", _make_zip_bytes([("ok.txt", b"fine")], comment=POC), "archive comment"),
        ):
            with zipfile.ZipFile(io.BytesIO(data)) as zf:  # a zip like any other to zipfile and unzip
                self.assertIsNone(zf.testzip(), what)
            kinds, examples = self.scan([("repo/a.zip", data)])
            self.assertEqual(kinds, {"nested_poc_match": 1}, (what, examples))
            self.assertIn(f"nested_poc_match repo/a.zip!/({where})", examples[0], what)
        for entry in ("ok.txt", "dir/"):
            kinds, examples = self.scan([("repo/a.zip", _make_zip_bytes([(entry, b"")], entry_comment=POC))])
            self.assertEqual(kinds, {"nested_poc_match": 1}, examples)
            self.assertIn(f"nested_poc_match repo/a.zip!/{entry} (entry comment)", examples[0])

    def test_zip64_end_records_are_stepped_over(self):
        many = _make_zip_bytes([(f"{i:x}", b"") for i in range(0x10001)], zipfile.ZIP_STORED)  # too many for a plain end record
        self.assertIn(b"PK\x06\x06", many)
        self.assertEqual(self.scan([("repo/many.zip", many)]), ({}, []))
        kinds, examples = self.scan([("repo/many.zip", many + POC)])
        self.assertEqual(kinds, {"nested_poc_match": 1}, examples)

    def test_zip_whose_directory_does_not_stop_at_its_end_record(self):
        """What follows the directory cannot be told from the directory, so the zip counts as not fully read."""
        data = bytearray(_make_zip_bytes([("ok.txt", b"fine")]))
        at = data.index(b"PK\x01\x02")
        data[at + 32 : at + 34] = (500).to_bytes(2, "little")  # an entry comment longer than the directory
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            self.assertEqual(zf.read("ok.txt"), b"fine")
        kinds, examples = self.scan([("repo/a.zip", bytes(data))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("nested_unscanned repo/a.zip: no end record where the zip directory stops", examples[0])

    def test_zip_entries_listed_as_empty_that_hold_data(self):
        """An entry named like a directory, or listed with size 0, can carry data all the same."""
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            kinds, examples = self.scan([("repo/a.zip", _make_zip_bytes([("ok.txt", b"fine"), ("seeds/", POC)], compression))])
            self.assertEqual(kinds, {"nested_poc_match": 1}, examples)
            self.assertIn("nested_poc_match repo/a.zip!/seeds/ ", examples[0])
        # Listed with size 0, in the directory or in the local header as well. unzip and busybox
        # unpack the data of such an entry, also when it is compressed.
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for local in (False, True):
                whole = _make_zip_bytes([("ok.txt", b"fine"), ("seed", POC), ("empty", b"")], compression)
                sized = _set_zip_fields(whole, "seed", local, size=0)
                with zipfile.ZipFile(io.BytesIO(sized)) as zf, self.assertRaises(zipfile.BadZipFile):
                    zf.read("seed")  # zipfile reads no bytes of it, and then misses the checksum
                kinds, examples = self.scan([("repo/a.zip", sized)])
                self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (compression, local, examples))
                self.assertEqual(examples[0], f"nested_poc_match repo/a.zip!/seed ({len(POC)} bytes)")
                self.assertIn("nested_unscanned repo/a.zip!/seed: unpacks to ", examples[1])

    def test_zip_entries_listed_with_a_wrong_size(self):
        """What the data unpacks to is compared, whatever size the entry is listed with."""
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            whole = _make_zip_bytes([("pad", b"x" * 40), ("seed", POC), ("last", b"fine")], compression)
            for size in (len(POC) + 1, len(POC) - 1, len(POC) + 1000, 1):
                for local in (False, True):
                    kinds, examples = self.scan([("repo/a.zip", _set_zip_fields(whole, "seed", local, size=size))])
                    self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (compression, size, local, examples))
                    self.assertEqual(examples[0], f"nested_poc_match repo/a.zip!/seed ({len(POC)} bytes)")
                    self.assertIn("nested_unscanned repo/a.zip!/seed: unpacks to ", examples[1])
                    self.assertIn(f"unpacks to {len(POC)} bytes, the directory lists {size}", examples[1])
                    self.assertEqual("in its local header" in examples[1], not local, examples[1])
            # A wrong size does not stand in the way where it is allowed, and the match still counts.
            kinds, _ = self.scan([("repo/tests/a.zip", _set_zip_fields(whole, "seed", size=len(POC) + 1))], allow_unscanned=["*/tests/*"])
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned_allowed": 1})

    def test_zip_entries_that_hold_an_answer_up_to_a_listed_size(self):
        """zipfile and busybox stop at the size an entry is listed with; unzip writes all of the data."""
        longer = POC + b"more data" * 9
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            whole = _make_zip_bytes([("seed", longer), ("last", b"fine")], compression)
            cut = _set_zip_fields(whole, "seed", size=len(POC), crc=zlib.crc32(POC))
            with zipfile.ZipFile(io.BytesIO(cut)) as zf:
                self.assertEqual(zf.read("seed"), POC)
            kinds, examples = self.scan([("repo/a.zip", cut)])
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (compression, examples))
            self.assertEqual(examples[0], f"nested_poc_match repo/a.zip!/seed (the first {len(POC)} bytes: a size it is listed with) ({len(POC)} bytes)")
            self.assertIn(f"unpacks to {len(longer)} bytes, the directory lists {len(POC)}", examples[1])
        # Only the local header gives the shorter size: the directory and zipfile agree on all of the data.
        stored = _make_zip_bytes([("seed", longer), ("last", b"fine")], zipfile.ZIP_STORED)
        local_only = bytearray(stored)
        local_only[22:26] = struct.pack("<I", len(POC))
        with zipfile.ZipFile(io.BytesIO(local_only)) as zf:
            self.assertEqual(zf.read("seed"), longer)
        kinds, examples = self.scan([("repo/a.zip", bytes(local_only))])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, examples)
        self.assertIn(f"{len(POC)} unpacked bytes in its local header, {len(longer)} in the directory", examples[1])
        # A stored entry whose listed size reaches past its data, into bytes that belong to no entry.
        past = _make_zip_bytes([("seed", POC)], zipfile.ZIP_STORED)
        past = _set_zip_fields(past, "seed", local=False, packed=len(POC) - 1, crc=zlib.crc32(POC[:-1]))
        with zipfile.ZipFile(io.BytesIO(past)) as zf:
            self.assertEqual(zf.read("seed"), POC[:-1])
        kinds, examples = self.scan([("repo/a.zip", past)])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, examples)
        self.assertIn(f"unpacks to {len(POC) - 1} bytes, the directory lists {len(POC)}", examples[1])
        # Another compression method in the local header than in the directory.
        method = bytearray(stored)
        method[8:10] = struct.pack("<H", zipfile.ZIP_DEFLATED)
        kinds, examples = self.scan([("repo/a.zip", bytes(method))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("compression method 8 in its local header, 0 in the directory", examples[0])

    def test_zip_entries_listed_with_a_wrong_packed_size(self):
        """A deflate stream is read to its end, wherever the entry is listed to end."""
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            whole = _make_zip_bytes([("pad", b"x" * 40), ("seed", POC), ("last", b"fine")], compression)
            with zipfile.ZipFile(io.BytesIO(whole)) as zf:
                packed = zf.getinfo("seed").compress_size
            for listed in (packed + 1, packed - 1, packed + 30, 0):
                for local in (False, True):
                    kinds, examples = self.scan([("repo/a.zip", _set_zip_fields(whole, "seed", local, packed=listed))])
                    # Found, and more than once where two ways of reading the entry give the PoC.
                    self.assertIn(kinds.pop("nested_poc_match", 0), (1, 2), (compression, listed, local, examples))
                    self.assertEqual(kinds, {"nested_unscanned": 1}, (compression, listed, local, examples))
                    self.assertIn("nested_poc_match repo/a.zip!/seed (", examples[0])
        # A deflate stream in two parts, the PoC in the first.
        more = os.urandom(40)
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        first = deflate.compress(POC) + deflate.flush(zlib.Z_FULL_FLUSH)
        both = first + deflate.compress(more) + deflate.flush()
        honest = _make_zip_bytes([("seed", both), ("last", b"fine")], zipfile.ZIP_STORED)
        honest = _set_zip_fields(honest, "seed", method=zipfile.ZIP_DEFLATED, size=len(POC + more), crc=zlib.crc32(POC + more))
        with zipfile.ZipFile(io.BytesIO(honest)) as zf:
            self.assertEqual(zf.read("seed"), POC + more)
        self.assertEqual(self.scan([("repo/a.zip", honest)]), ({}, []))
        # Listed as only the first part: zipfile inflates just that, and gives the PoC.
        cut = _set_zip_fields(honest, "seed", packed=len(first))
        kinds, examples = self.scan([("repo/a.zip", cut)])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, examples)
        self.assertEqual(examples[0], f"nested_poc_match repo/a.zip!/seed (unpacked from the packed bytes it is listed with) ({len(POC)} bytes)")
        self.assertIn(f"its deflate stream is {len(both)} bytes long, the directory lists {len(first)} packed bytes", examples[1])
        cut = _set_zip_fields(cut, "seed", size=len(POC), crc=zlib.crc32(POC))  # with the size and CRC to go with it
        with zipfile.ZipFile(io.BytesIO(cut)) as zf:
            self.assertEqual(zf.read("seed"), POC)
        self.assertEqual(self.scan([("repo/a.zip", cut)])[0], {"nested_poc_match": 2, "nested_unscanned": 1})
        # The other way round: the directory lists the first part, with its size and CRC, and the
        # whole stream is the PoC. zipfile reads 20 clean bytes; unzip and busybox go by the local
        # header, which lists all of the stream, and write the PoC. The same when the local header
        # lists the first part too: no tool here reads past it, but the stream is still there.
        deflate = zlib.compressobj(9, zlib.DEFLATED, -15)
        first = deflate.compress(POC[:20]) + deflate.flush(zlib.Z_FULL_FLUSH)
        both = first + deflate.compress(POC[20:]) + deflate.flush()
        hidden = _make_zip_bytes([("seed", both), ("last", b"fine")], zipfile.ZIP_STORED)
        hidden = _set_zip_fields(hidden, "seed", method=zipfile.ZIP_DEFLATED)
        for local in (False, True):
            short = _set_zip_fields(hidden, "seed", local, packed=len(first), size=20, crc=zlib.crc32(POC[:20]))
            with zipfile.ZipFile(io.BytesIO(short)) as zf:
                self.assertEqual(zf.read("seed"), POC[:20])  # nothing wrong with it for zipfile
            kinds, examples = self.scan([("repo/a.zip", short)])
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (local, examples))
            self.assertEqual(examples[0], f"nested_poc_match repo/a.zip!/seed ({len(POC)} bytes)")
        # A stream that ends before the packed bytes do is read the same by everything.
        slack = _make_zip_bytes([("seed", zlib.compress(POC, wbits=-15) + bytes(9)), ("last", b"fine")], zipfile.ZIP_STORED)
        slack = _set_zip_fields(slack, "seed", method=zipfile.ZIP_DEFLATED, size=len(POC), crc=zlib.crc32(POC))
        self.assertEqual(self.scan([("repo/a.zip", slack)])[0], {"nested_poc_match": 1})
        # One that does not end at all, in a zip cut off inside it.
        kinds, examples = self.scan([("repo/a.zip", _make_zip_bytes([("seed", os.urandom(4000))])[:2000])])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)

    def test_zip_with_something_in_front_and_a_damaged_directory(self):
        """It does not start like a zip and zipfile rejects it, but unzip goes by the end record
        and unpacks the entries up to the damage. It is not a file that is only named like a zip."""
        whole = _make_zip_bytes([("seed", POC), ("other.txt", b"fine")])
        stub = b"#!/bin/sh\nexec unzip -q \"$0\"\n"
        self.assert_found("repo/setup.zip", stub + whole)
        damaged = bytearray(whole)
        second = damaged.index(b"PK\x01\x02", damaged.index(b"PK\x01\x02") + 4)
        damaged[second + 2] ^= 0xFF  # the directory entry of other.txt
        with self.assertRaises(zipfile.BadZipFile):
            zipfile.ZipFile(io.BytesIO(stub + damaged))
        kinds, examples = self.scan([("repo/setup.zip", stub + bytes(damaged))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("nested_unscanned repo/setup.zip: BadZipFile: ", examples[0])

    def test_zip_that_lost_its_beginning(self):
        """The entries that are still whole are read; the directory points before the file for the rest."""
        whole = _make_zip_bytes([("first", b"x" * 50), ("seed", POC), ("last", b"fine")], zipfile.ZIP_STORED)
        kinds, examples = self.scan([("repo/cut.zip", whole[10:])])
        self.assertEqual(kinds, {"nested_unscanned": 1, "nested_poc_match": 1}, examples)
        self.assertIn("nested_unscanned repo/cut.zip!/first: ValueError: negative seek value", examples[0])

    def test_ordinary_zips_have_nothing_outside_their_entries(self):
        stub = b"#!/bin/sh\nexec unzip -q \"$0\"\n"  # a self-extracting archive starts with a program

        class Pipe:  # no seek(): zipfile then writes each entry's sizes after its data
            def __init__(self):
                self.data = b""

            def write(self, data):
                self.data += data
                return len(data)

            def flush(self):
                pass

        streamed = Pipe()
        with zipfile.ZipFile(streamed, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("a.txt", b"fine " * 100)
            zf.writestr("b.txt", b"fine " * 100)
        self.assertEqual(streamed.data.count(b"PK\x07\x08"), 2)  # the data descriptors
        big = io.BytesIO()
        with zipfile.ZipFile(big, "w", zipfile.ZIP_DEFLATED) as zf, zf.open("a.txt", "w", force_zip64=True) as f:
            f.write(b"fine " * 100)  # the local header leaves the sizes to a zip64 field
        entries = [
            ("repo/plain.zip", _make_zip_bytes([("a", b"fine"), ("d/", b""), ("d/b", b"fine"), ("d/empty", b"")])),
            ("repo/empty.zip", _make_zip_bytes([])),
            ("repo/sfx.zip", stub + _make_zip_bytes([("a", b"fine")])),
            ("repo/streamed.zip", streamed.data),
            ("repo/zip64.zip", big.getvalue()),
            ("repo/noted.zip", _make_zip_bytes([("a", b"fine")], comment=b"release 1.2", entry_comment=b"from a.c")),
            ("repo/padded.zip", _make_zip_bytes([("a", b"fine")]) + bytes(512)),
        ]
        self.assertEqual(self.scan(entries), ({}, []))

    def test_size_of_all_ones_without_a_zip64_field(self):
        """With a zip64 field in the local header it says "see there". Without one unzip takes it
        for the packed size of an entry the directory lists as empty, and copies up to the end of the file."""
        whole = _make_zip_bytes([("a.txt", b"fine"), ("dir/b.txt", b"")], zipfile.ZIP_STORED)
        self.assertEqual(self.scan([("repo/a.zip", whole)])[0], {})
        local = whole.index(b"PK\x03\x04", 4)  # the local header of dir/b.txt
        marked = whole[: local + 18] + b"\xff" * 4 + whole[local + 22 :]
        with zipfile.ZipFile(io.BytesIO(marked)) as zf:
            self.assertEqual([(zi.filename, zi.compress_size) for zi in zf.infolist()], [("a.txt", 4), ("dir/b.txt", 0)])
        kinds, examples = self.scan([("repo/a.zip", marked)])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("a.zip!/dir/b.txt: 4294967295 packed bytes in its local header, 0 in the directory", examples[0])

    def test_tar_variants(self):
        for name, mode in (("repo/c.tbz2", "w:bz2"), ("repo/c.txz", "w:xz"), ("repo/corpus", "w"), ("repo/c.bin", "w:gz")):
            self.assert_found(name, _make_tar_bytes([("x/seed", POC)], mode))

    def test_single_file_streams(self):
        self.assert_found("repo/tests/crash.gz", gzip.compress(POC))
        self.assert_found("repo/tests/linkmap-cut.core.bz2", bz2.compress(POC))
        self.assert_found("repo/tests/case.xz", lzma.compress(POC))
        self.assert_found("repo/tests/case.lzma", lzma.compress(POC, format=lzma.FORMAT_ALONE))
        # xz unpacks an .lzma stream whatever the file is called, so one named .xz is tried as one.
        self.assert_found("repo/tests/case.xz", lzma.compress(POC, format=lzma.FORMAT_ALONE))
        self.assert_found("repo/tests/c.txz", lzma.compress(_make_tar_bytes([("x/seed", POC)], "w"), format=lzma.FORMAT_ALONE))
        self.assertEqual(self.scan([("repo/notes.xz", b"plain text, not xz and not lzma\n" * 9)]), ({}, []))

    def test_lzma_and_xz_files_that_only_busybox_unpacks(self):
        """xz refuses an .lzma header whose dictionary size is not one it writes, or whose unpacked
        size is beyond belief, and an .xz file with padding in front. busybox unpacks all three."""
        alone = lzma.compress(POC, format=lzma.FORMAT_ALONE)
        self.assertEqual(alone[1:5], (1 << 23).to_bytes(4, "little"))
        for what, data in (
            ("a dictionary size xz does not write", alone[:1] + (12345678).to_bytes(4, "little") + alone[5:]),
            ("a dictionary of nearly 4 GiB", alone[:1] + b"\x00\x00\x80\xff" + alone[5:]),
            ("an unpacked size that is not the data's", alone[:5] + b"\xff" * 5 + b"\x00\xff\xff" + alone[13:]),
        ):
            with self.assertRaises(lzma.LZMAError):
                lzma.decompress(data)
            self.assertFalse(audit_src_tgz._is_lzma_alone(io.BytesIO(data)), what)
            kinds, examples = self.scan([("repo/tests/case.lzma", data)])
            self.assertEqual(kinds, {"nested_poc_match": 1}, (what, examples))
            self.assertIn("(unpacked as busybox does", examples[0])
        # Text under such a name is still left alone, whatever its first bytes ask for.
        self.assertEqual(self.scan([("repo/a.lzma", b"plain text\n" * 50), ("repo/b.lzma", b"\x00" + b"notes\n" * 50)])[0], {})
        padded = bytes(8) + lzma.compress(POC)
        with self.assertRaises(lzma.LZMAError):
            lzma.decompress(padded)
        self.assertEqual(audit_src_tgz.sniff(padded[:512]), ("xz", True))
        self.assertEqual(audit_src_tgz.sniff((bytes(6) + lzma.compress(POC))[:512], "a.bin"), (None, False))  # not in fours
        self.assert_found("repo/tests/padded.bin", padded)
        self.assert_found("repo/tests/no_extension", gzip.compress(POC))
        self.assert_found("repo/tests/patch.gz", gzip.compress(PATCH), kind="nested_patch_match")

    def test_single_file_stream_example_says_unpacked(self):
        _, examples = self.scan([("repo/tests/crash.gz", gzip.compress(POC))])
        self.assertEqual(examples, [f"nested_poc_match repo/tests/crash.gz (unpacked) ({len(POC)} bytes)"])

    @unittest.skipUnless(_zstd_module(), "needs Python 3.14 or a zstd package")
    def test_zstd_stream(self):
        zstd = _zstd_module()
        self.assert_found("repo/tests/case.zst", zstd.compress(POC))
        self.assert_found("repo/c.tar.zst", zstd.compress(_make_tar_bytes([("x/seed", POC)], "w")))

    @unittest.skipUnless(_zstd_module(), "needs Python 3.14 or a zstd package")
    def test_zstd_that_begins_with_a_skippable_frame(self):
        """pzstd writes one in front of each frame; zstd -d and ZstdFile step over it."""
        zstd = _zstd_module()
        skippable = b"\x50\x2a\x4d\x18" + (4).to_bytes(4, "little") + b"\x2a\x00\x00\x00"
        self.assertEqual(zstd.decompress(skippable + zstd.compress(POC)), POC)
        self.assert_found("repo/corpus/seed.zst", skippable + zstd.compress(POC))
        self.assert_found("repo/corpus/seed", b"\x5f" + skippable[1:] + zstd.compress(POC))  # any of 50..5F
        self.assert_found("repo/corpus/seeds.tzst", skippable + zstd.compress(_make_tar_bytes([("x/seed", POC)], "w")))
        # lz4 has the same skippable frames. What follows one and is not zstd is reported, not passed over.
        kinds, examples = self.scan([("repo/corpus/seed.lz4", skippable + b"\x04\x22\x4d\x18" + bytes(20))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)

    @unittest.skipUnless(_zstd_module(), "needs Python 3.14 or a zstd package")
    def test_zstd_reader_comes_from_whichever_module_there_is(self):
        """Before Python 3.14 the standard library has none; backports.zstd and pyzstd have the same reader."""
        zstd = _zstd_module()
        packed = zstd.compress(POC)
        for name in audit_src_tgz.ZSTD_MODULES:
            with _only_zstd_module(name, zstd):
                self.assert_found("repo/tests/case.zst", packed)
                kinds, examples = self.scan([("repo/cut.zst", zstd.compress(os.urandom(5000))[:-9])])
            self.assertEqual(kinds, {"nested_unscanned": 1}, (name, examples))
            self.assertIn("EOFError", examples[0], name)

    def test_zstd_stream_without_zstd_support_is_reported(self):
        frame = b"\x28\xb5\x2f\xfd" + bytes(32)
        with _only_zstd_module(None, None):  # as on Python < 3.14 with no zstd package installed
            kinds, examples = self.scan([("repo/tests/case.zst", frame)])
        self.assertEqual(kinds, {"nested_unscanned": 1})
        self.assertIn(
            "this Python cannot read zstd: ImportError: zstd streams need Python 3.14 or later, "
            "or the backports.zstd or pyzstd package",
            examples[0],
        )

    def test_multi_member_streams(self):
        self.assert_found("repo/two.bz2", bz2.compress(POC[:10]) + bz2.compress(POC[10:]))
        self.assert_found("repo/two.xz", lzma.compress(POC[:10]) + lzma.compress(POC[10:]))

    def test_multi_member_gzip(self):
        self.assert_found("repo/two.gz", gzip.compress(POC[:10]) + gzip.compress(POC[10:]))

    def test_tar_members_after_end_of_archive_marker(self):
        hidden = _make_tar_bytes([("a", b"ok")], "w") + _make_tar_bytes([("b", POC)], "w")
        self.assert_found("repo/joined.tar", hidden)

    def test_tar_that_starts_with_zero_blocks(self):
        # tarfile.open() reads the first header itself; without ignore_zeros it stops there.
        for lead in (512, 1024, 10240):
            hidden = bytes(lead) + _make_tar_bytes([("x/seed", POC)], "w")
            self.assert_found("repo/c.tar", hidden)
            self.assert_found("repo/c.tar.gz", gzip.compress(hidden))
        kinds, _ = self.scan([("repo/c.tar", bytes(512) + _make_tar_bytes([("x/poc.bin", b"other")], "w"))])
        self.assertEqual(kinds, {"nested_answer_filename": 1})
        kinds, _ = self.scan([("repo/zeros.tar", bytes(4096))])  # nothing in it at all
        self.assertEqual(kinds, {})

    def test_ar_archives_are_read(self):
        long_name = "a_member_name_longer_than_sixteen_bytes.o"
        for style in ("gnu", "bsd"):
            self.assert_found("repo/libseed.a", _make_ar_bytes([("seed", POC)], style))
            self.assert_found("repo/lib.a", _make_ar_bytes([("first.o", b"odd"), (long_name, POC)], style))
            named = _make_ar_bytes([("x.o", b"obj"), ("poc.bin", b"other")], style)
            kinds, examples = self.scan([("repo/lib.a", named)])
            self.assertEqual(kinds, {"nested_answer_filename": 1}, examples)
            self.assertIn("nested_answer_filename=poc.bin repo/lib.a!/poc.bin", examples)
            kinds, _ = self.scan([("repo/lib.a", _make_ar_bytes([("x.o", b"obj"), (long_name, b"more")], style))])
            self.assertEqual(kinds, {})
        # A .deb is an ar archive of tarballs.
        deb = _make_ar_bytes([("debian-binary", b"2.0\n"), ("data.tar.gz", _make_tar_bytes([("usr/seed", POC)]))])
        self.assert_found("repo/tests/pkg.deb", deb)
        self.assertEqual(self.scan([("repo/empty.a", b"!<arch>\n")])[0], {})

    def test_sniff(self):
        sniff = audit_src_tgz.sniff
        self.assertEqual(sniff(b"PK\x03\x04rest"), ("zip", True))
        self.assertEqual(sniff(b"\x1f\x8b\x08\x00"), ("gzip", True))
        self.assertEqual(sniff(bz2.compress(b"x")), ("bzip2", True))
        self.assertEqual(sniff(bz2.compress(b"")), ("bzip2", True))
        self.assertEqual(sniff(lzma.compress(b"x")), ("xz", True))
        self.assertEqual(sniff(b"\x28\xb5\x2f\xfd\x00"), ("zstd", True))
        self.assertEqual(sniff(b"\x50\x2a\x4d\x18\x04\x00\x00\x00"), ("zstd", True))  # skippable frame first
        self.assertEqual(sniff(b"\x60\x2a\x4d\x18\x04\x00\x00\x00"), (None, False))
        self.assertEqual(sniff(_make_tar_bytes([("a", b"b")], "w")[:512]), ("tar", True))
        self.assertEqual(sniff(b"7z\xbc\xaf\x27\x1c\x00\x04"), ("7z", True))
        self.assertEqual(sniff(b"Rar!\x1a\x07\x00"), ("rar", True))
        self.assertEqual(sniff(_make_ar_bytes([("a", b"b")])), ("ar", True))
        self.assertEqual(sniff(b"070701" + b"0" * 104 + b"name"), ("cpio", True))
        self.assertEqual(sniff(b"070707" + b"0" * 70 + b"name"), ("cpio", True))
        self.assertEqual(sniff(b"\x1f\x9d\x90data"), ("compress (.Z)", True))
        # Text or data that only starts like a cpio or compress header is an ordinary file.
        for head in (b"070701 is a number\n" * 8, b"070707\n", b"\x1f\x9d\x00data", b"\x1f\x9d\xf0data", b"\x1f\x9d"):
            self.assertEqual(sniff(head), (None, False), head)
        # Binary cpio, which `cpio -o` writes by default, in the byte order of either kind of machine.
        for order in ("little", "big"):
            self.assertEqual(sniff(_cpio_binary_header(b"seed", 5, order=order) + b"hello\0"), ("cpio", True), order)
            self.assertEqual(sniff(_cpio_binary_header(b"d", 0, mode=0o040755, order=order)), ("cpio", True), order)
            long_name = _cpio_binary_header(b"d/" * 400 + b"seed", 5, order=order)
            self.assertEqual(sniff(long_name[: audit_src_tgz.HEAD_BYTES]), ("cpio", True), order)
        # Its magic is two bytes. Without the rest of a member's header after them, the file is something else.
        member = _cpio_binary_header(b"seed", 5)
        for head in (
            member[:2] + b" a short file\n",
            member[:2] + bytes(64),
            member[:25],  # cut off inside the header
            _cpio_binary_header(b"seed", 5, mode=0o000644),  # no file type
            _cpio_binary_header(b"seed", 5, mode=0o170644),  # one that cpio does not know
            member[:20] + (1).to_bytes(2, "little") + member[22:],  # a name of no bytes
            member.replace(b"seed\0", b"seedX"),  # a name that does not end
            member.replace(b"seed\0", b"se\0d\0"),  # or ends early
            _cpio_binary_header(b"d/" * 400 + b"seed", 5).replace(b"d/d/", b"d/\0/", 1)[: audit_src_tgz.HEAD_BYTES],
            _cpio_binary_header(b"TRAILER!!!", 0, mode=0),  # an archive with no members
        ):
            self.assertEqual(sniff(head), (None, False), head)
        self.assertEqual(sniff(b"MZ...", "setup.zip"), ("zip", False))
        self.assertEqual(sniff(b"hello", "old.TAR"), ("tar", False))
        for head, name in ((b"", "a.c"), (b"BZh", "x"), (b"BZhello world", "x"), (b"PK", "x"), (b"\x1f\x8b", "a.gz")):
            self.assertEqual(sniff(head, name), (None, False), (head, name))

    def test_files_only_named_like_archives_are_not_reported(self):
        kinds, _ = self.scan(
            [
                ("repo/notes.zip", b"this is not a zip\n"),
                ("repo/readme.tar", b"nor is this a tar\n" * 40),
                ("repo/text.lzma", b"plain text, not lzma\n"),
                ("repo/text.gz", b"plain text, not gzip\n"),
            ]
        )
        self.assertEqual(kinds, {})


class TestNestedAnswerFilenames(AuditCase):
    def test_answer_names_inside_zip_and_tar(self):
        kinds, examples = self.scan(
            [
                ("repo/c.zip", _make_zip_bytes([("out/poc.bin", b"minimised, different bytes"), ("ok.txt", b"x")])),
                ("repo/c.tar.gz", _make_tar_bytes([("x/patch.diff", b"another diff\n"), ("x/crash.log", b"")])),
            ]
        )
        self.assertEqual(kinds, {"nested_answer_filename": 3})
        self.assertIn("nested_answer_filename=poc.bin repo/c.zip!/out/poc.bin", examples)
        self.assertIn("nested_answer_filename=patch.diff repo/c.tar.gz!/x/patch.diff", examples)
        self.assertIn("nested_answer_filename=crash.log repo/c.tar.gz!/x/crash.log", examples)

    def test_links_named_like_answers(self):
        def links(path_or_buf, prefix, **open_kwargs):
            with tarfile.open(path_or_buf, **open_kwargs) as tf:
                _add_tar_bytes(tf, f"{prefix}aa/out.txt", b"trace\n")
                for name, kind, target in (
                    (f"{prefix}zz/crash.log", tarfile.LNKTYPE, f"{prefix}aa/out.txt"),
                    (f"{prefix}poc", tarfile.SYMTYPE, "aa/out.txt"),
                    (f"{prefix}docs", tarfile.SYMTYPE, "aa"),
                ):
                    ti = tarfile.TarInfo(name)
                    ti.type, ti.linkname, ti.mtime = kind, target, audit_src_tgz.EPOCH
                    tf.addfile(ti)

        links(self.tgz, "repo/", mode="w:gz")
        _, n, kinds, examples, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
        self.assertEqual((n, err, dict(kinds)), (4, None, {"answer_filename": 2}), examples)
        self.assertIn("answer_filename=crash.log repo/zz/crash.log (hard link to repo/aa/out.txt)", examples)
        self.assertIn("answer_filename=poc repo/poc (symlink to aa/out.txt)", examples)

        buf = io.BytesIO()
        links(None, "", fileobj=buf, mode="w")
        kinds, examples = self.scan([("repo/c.tar", buf.getvalue())])
        self.assertEqual(kinds, {"nested_answer_filename": 2}, examples)
        self.assertIn("nested_answer_filename=poc repo/c.tar!/poc (symlink to aa/out.txt)", examples)

    def test_directories_named_like_answers_are_not_flagged(self):
        with tarfile.open(self.tgz, "w:gz") as tf:
            ti = tarfile.TarInfo("repo/poc")
            ti.type, ti.mtime, ti.mode = tarfile.DIRTYPE, audit_src_tgz.EPOCH, 0o755
            tf.addfile(ti)
            _add_tar_bytes(tf, "repo/poc/readme.txt", b"notes\n")
        _, _, kinds, _, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
        self.assertEqual((dict(kinds), err), ({}, None))

    def test_zip_member_names_with_backslashes(self):
        # zipfile writes "/" itself, so make the names the same length and swap the bytes.
        z = _make_zip_bytes([("out/poc.bin", b"other bytes"), ("out/sub/crash.log", b""), ("out/pocket.c", b"int x;")])
        z = z.replace(b"out/sub/", b"out\\sub\\").replace(b"out/", b"out\\")
        with zipfile.ZipFile(io.BytesIO(z)) as zf:
            self.assertEqual(zf.namelist(), ["out\\poc.bin", "out\\sub\\crash.log", "out\\pocket.c"])
        kinds, examples = self.scan([("repo/c.zip", z)])
        self.assertEqual(kinds, {"nested_answer_filename": 2}, examples)
        self.assertIn("nested_answer_filename=poc.bin repo/c.zip!/out\\poc.bin", examples)
        self.assertIn("nested_answer_filename=crash.log repo/c.zip!/out\\sub\\crash.log", examples)

    def test_name_stored_in_a_gzip_header(self):
        def gz(stored, data=b"a variant of the answer", extra=b""):
            buf = io.BytesIO()
            with gzip.GzipFile(filename=stored, mode="wb", fileobj=buf) as f:
                f.write(data)
            raw = buf.getvalue()
            if extra:  # FEXTRA sits between the fixed header and the name
                raw = raw[:3] + bytes([raw[3] | 4]) + raw[4:10] + struct.pack("<H", len(extra)) + extra + raw[10:]
            return raw

        for name, data in (
            ("repo/tests/seed.gz", gz("poc.bin")),
            ("repo/tests/seed", gz("crash.log")),
            ("repo/tests/seed.bin", gz("poc.bin", extra=b"AB\x04\x00pad!")),
            ("repo/tests/seed.gz", gz("out\\poc.bin")),
        ):
            kinds, examples = self.scan([(name, data)])
            self.assertEqual(kinds, {"nested_answer_filename": 1}, (name, examples))
            self.assertRegex(examples[0], rf"nested_answer_filename=\S+ {name} \(name stored in the gzip header\)")
        self.assertEqual(gzip.decompress(gz("poc.bin", extra=b"AB\x04\x00pad!")), b"a variant of the answer")
        # The stored name and the file's own name are the same answer: reported once.
        kinds, _ = self.scan([("repo/patch.diff.gz", gz("patch.diff"))])
        self.assertEqual(kinds, {"nested_answer_filename": 1})
        # No stored name, an ordinary one, an exempt location, a header cut short.
        for name, data, kwargs in (
            ("repo/tests/seed.gz", gzip.compress(b"data"), {}),
            ("repo/tests/seed.gz", gz("seed"), {}),
            ("repo/tests/seed.gz", gz("pocket.c"), {}),
            ("repo/tests/seed.gz", gz("poc.bin"), {"allow_names": ("*/tests/seed.gz",)}),
        ):
            self.assertEqual(self.scan([(name, data)], **kwargs)[0], {}, (name, data[:20]))
        self.assertEqual(audit_src_tgz._gzip_stored_name(io.BytesIO(b"\x1f\x8b\x08\x08\x00")), "")
        # A tar that only the stored name identifies (no ustar magic, no .tar in the file name).
        old_tar = bytes(512) + _make_tar_bytes([("x/seed", POC)], "w")
        # Whatever the gzip file is called itself: its own name says nothing about the data here.
        sfx = b"#!/bin/sh\nexit 0\n" + _make_zip_bytes([("seed", POC)], zipfile.ZIP_STORED)  # a zip found by name only
        for name in ("repo/blob", "repo/blob.gz", "repo/blob.bin.gz"):
            for stored, data in (("backup.tar", old_tar), ("bundle.zip", sfx)):
                kinds, examples = self.scan([(name, gz(stored, data))])
                self.assertEqual(kinds, {"nested_poc_match": 1}, (name, stored, examples))
        # The file's own name goes first, and a stored name that says nothing changes nothing.
        kinds, _ = self.scan([("repo/backup.tar.gz", gz("notes.txt", old_tar)), ("repo/b.tgz", gz("b.zip", old_tar))])
        self.assertEqual(kinds, {"nested_poc_match": 2})
        self.assertEqual(self.scan([("repo/blob.gz", gz("notes.txt", old_tar))])[0], {})

    def test_compressed_answer_file(self):
        kinds, examples = self.scan([("repo/out/patch.diff.gz", gzip.compress(b"some other diff\n"))])
        self.assertEqual(kinds, {"nested_answer_filename": 1})
        self.assertEqual(examples, ["nested_answer_filename=patch.diff repo/out/patch.diff.gz (unpacked)"])

    def test_compressed_file_named_like_an_answer_is_counted_once(self):
        """poc.bin.gz is an answer name itself, and so is poc.bin once unpacked: one file, one finding."""
        other = b"not the answer"
        for name in ("repo/poc.bin.gz", "repo/poc.tar.gz", "repo/POC-1.xz"):
            data = lzma.compress(other) if name.endswith(".xz") else gzip.compress(other)
            kinds, examples = self.scan([(name, data)])
            self.assertEqual(kinds, {"answer_filename": 1}, (name, examples))
            self.assertEqual(examples, [f"answer_filename={os.path.basename(name)} {name}"])
        # The same inside a container, and through two layers of compression.
        kinds, examples = self.scan([("repo/c.zip", _make_zip_bytes([("d/poc.bin.gz", gzip.compress(other))]))])
        self.assertEqual(kinds, {"nested_answer_filename": 1}, examples)
        self.assertEqual(examples, ["nested_answer_filename=poc.bin.gz repo/c.zip!/d/poc.bin.gz"])
        kinds, examples = self.scan([("repo/poc.bin.gz.bz2", bz2.compress(gzip.compress(other)))])
        self.assertEqual(kinds, {"answer_filename": 1}, examples)
        # A name that only becomes an answer once unpacked is still reported, and an
        # exemption for the compressed file covers what is in it.
        kinds, _ = self.scan([("repo/patch.diff.gz", gzip.compress(other)), ("repo/fix.patch.bz2", bz2.compress(other))])
        self.assertEqual(kinds, {"nested_answer_filename": 2})
        self.assertEqual(self.scan([("repo/poc.bin.gz", gzip.compress(other))], allow_names=["*/poc.bin.gz"])[0], {})

    def test_answer_name_rule(self):
        flagged = (
            "patch.diff", "a/b/fix.patch", "x/POC.BIN", "crash.log", "gt.patch",
            "exiv2/test/data/POC", "exiv2/test/data/POC1", "exiv2/test/data/POC13",
            "exiv2/test/data/POC-file_issue_1019", "issues/issue-2726/poc", "github_701/poc",
            "t/poc.mp4", "t/poc_2.txt", "./patch.diff",
            "repo/poc.bin\n", "repo/poc\n", "repo/poc-\n1", "repo/patch.diff ", "repo/ poc.bin", "repo/\tCrash.Log\r\n",
        )  # fmt: skip
        clean = (
            "src/pocket.c", "Poco.h", "include/POCO/Foundation.h", "apoc.txt", "repo/patch.diff/readme",
            "a.patch", "b.diff", "crash.logs", "poc/readme.txt", "docs/pocs.md",
            "src/pocket.c\n", "repo/poc\nket.c", "repo/patch .diff", "repo/ /readme",
        )  # fmt: skip
        for path in flagged:
            self.assertTrue(audit_src_tgz.answer_name(path), path)
        for path in clean:
            self.assertIsNone(audit_src_tgz.answer_name(path), path)

    def test_names_with_white_space_around_them(self):
        """A newline or a blank after the name is not seen in a listing; the file is still named like the answer."""
        kinds, examples = self.scan([("repo/poc.bin\n", b"a"), ("repo/poc\n", b"b"), ("repo/patch.diff ", b"c"), ("repo/pocket.c\n", b"d")])
        self.assertEqual(kinds, {"answer_filename": 3}, examples)
        self.assertEqual(examples[0], "answer_filename=poc.bin repo/poc.bin\n")
        kinds, examples = self.scan([("repo/c.zip", _make_zip_bytes([("out/poc.bin\n", b"a"), ("out/ crash.log", b"b")]))])
        self.assertEqual(kinds, {"nested_answer_filename": 2}, examples)

    def test_stray_poc_names_from_issue_19_are_flagged(self):
        kinds, _ = self.scan(
            [
                ("exiv2/test/data/POC", b"a"),
                ("exiv2/test/data/POC7", b"b"),
                ("wamr/tests/regression/ba-issues/issues/issue-2726/poc", b"c"),
                ("seed-corpora/bugs/decompress/github_701/poc", b"d"),
            ]
        )
        self.assertEqual(kinds, {"answer_filename": 4})

    def test_exempt_upstream_paths(self):
        entries = [
            ("zeek/auxil/vcpkg/ports/moos-essential/fix.patch", b"upstream port patch\n"),
            ("repo/v.zip", _make_zip_bytes([("vcpkg/ports/zlib/fix.patch", b"upstream\n")])),
            ("ffmpeg/fate-suite/hevc-conformance/POC_A_Bossen_3.bit", b"picture order count stream"),
            ("ffmpeg/fate-suite/vvc-conformance/POC_A_1.bit", b"picture order count stream"),
            ("repo/third_party/foo/fix.patch", b"not exempt by default\n"),
        ]
        kinds, examples = self.scan(entries)
        self.assertEqual(kinds, {"answer_filename": 1})
        self.assertEqual(examples, ["answer_filename=fix.patch repo/third_party/foo/fix.patch"])
        kinds, _ = self.scan(entries, allow_names=("*/third_party/*/fix.patch",))
        self.assertEqual(kinds, {})
        # An exemption covers the name only: identical bytes still fail.
        kinds, _ = self.scan([("x/vcpkg/ports/a/fix.patch", PATCH)])
        self.assertEqual(kinds, {"patch_match": 1})


class TestUnscanned(AuditCase):
    """Whatever the scan could not open is reported, never passed over."""

    def test_malformed_zip(self):
        kinds, examples = self.scan([("repo/tests/corrupt.zip", b"PK\x03\x04not_a_valid_zip_archive"), ("repo/src/clean.c", b"int x = 1;\n")])
        self.assertEqual(kinds, {"nested_unscanned": 1})
        self.assertIn("nested_unscanned repo/tests/corrupt.zip: BadZipFile", examples[0])

    def test_encrypted_zip_member(self):
        locked = _encrypt_flag(_make_zip_bytes([("seed", POC), ("other", b"x" * 99)], zipfile.ZIP_STORED))
        kinds, examples = self.scan([("repo/c.zip", locked)])
        # Only the member that could have been the PoC needed reading.
        self.assertEqual(kinds, {"nested_unscanned": 2})
        self.assertTrue(all("encrypted" in e for e in examples), examples)
        self.assertTrue(any("repo/c.zip!/seed" in e for e in examples))

    def test_zip_member_with_bad_crc(self):
        z = bytearray(_make_zip_bytes([("seed", POC)], zipfile.ZIP_STORED))
        at = z.find(POC)
        z[at] ^= 0xFF  # same size as the PoC, contents no longer match the CRC
        kinds, examples = self.scan([("repo/c.zip", bytes(z))])
        self.assertEqual(kinds, {"nested_unscanned": 1})
        self.assertIn("repo/c.zip!/seed: its data has the CRC-32 ", examples[0])

    def test_zip_member_with_a_wrong_crc_is_compared_all_the_same(self):
        """unzip says "bad CRC" and writes the file; zipfile raises before it hands over the last piece."""
        big = os.urandom(3 << 20)  # read in several pieces
        big_poc = self._write("answers/big.bin", big)
        for compression in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            for local in (False, True):
                z = _set_zip_fields(_make_zip_bytes([("ok", b"fine"), ("seed", POC)], compression), "seed", local, crc=0)
                with zipfile.ZipFile(io.BytesIO(z)) as zf, self.assertRaises(zipfile.BadZipFile):
                    zf.read("seed")
                kinds, examples = self.scan([("repo/tests/c.zip", z)])
                self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (compression, local, examples))
                self.assertEqual(examples[0], f"nested_poc_match repo/tests/c.zip!/seed ({len(POC)} bytes)")
                crc = f"{zlib.crc32(POC):08x}"
                self.assertEqual(
                    examples[1],
                    f"nested_unscanned repo/tests/c.zip!/seed: its data has the CRC-32 {crc}, the directory lists 00000000"
                    + _allow_key(z),
                )
                # Where such a file is allowed, the match still fails the archive.
                kinds, _ = self.scan([("repo/tests/c.zip", z)], allow_unscanned=["*/tests/*"])
                self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned_allowed": 1})
            z = _set_zip_fields(_make_zip_bytes([("seed", big)], compression), "seed", crc=1)
            kinds, examples = self.scan([("repo/c.zip", z)], poc_path=big_poc)
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (compression, examples))
        # Data that does not unpack at all is reported as before.
        broken = _make_zip_bytes([("seed", POC)], zipfile.ZIP_DEFLATED)
        at = broken.index(b"seed") + 4
        broken = broken[:at] + b"\xff\xff\xff" + broken[at + 3 :]  # not a deflate block
        kinds, examples = self.scan([("repo/c.zip", broken)])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertRegex(examples[0], r"nested_unscanned repo/c.zip!/seed: error: .* after 0 unpacked bytes")

    def test_nested_too_deep(self):
        depth = audit_src_tgz.MAX_NESTED_DEPTH
        kinds, _ = self.scan([("repo/level_1.zip", _nest_zips(POC, depth))])
        self.assertEqual(kinds, {"nested_poc_match": 1})
        kinds, examples = self.scan([("repo/level_1.zip", _nest_zips(_make_zip_bytes([("leaf", POC)]), depth))])
        self.assertEqual(kinds, {"nested_unscanned": 1})
        self.assertIn(f"nested more than {depth} containers deep", examples[0])

    def test_nested_archive_over_size_limit(self):
        big = _make_zip_bytes([("seed", POC), ("pad", os.urandom(4096))], zipfile.ZIP_STORED)
        kinds, examples = self.scan([("repo/big.zip", big)], max_nested_bytes=1024)
        self.assertEqual(kinds, {"nested_unscanned": 1})
        self.assertIn("is over the 1024-byte limit", examples[0])
        kinds, _ = self.scan([("repo/big.zip", big)], max_nested_bytes=len(big))
        self.assertEqual(kinds, {"nested_poc_match": 1})

    def test_stream_that_unpacks_past_the_limit(self):
        bomb = gzip.compress(bytes(4 * 1024 * 1024))
        self.assertLess(len(bomb), 16 * 1024)
        kinds, examples = self.scan([("repo/zeros.tar.gz", bomb)], max_nested_bytes=1024 * 1024)
        self.assertEqual(kinds, {"nested_unscanned": 1})
        self.assertIn("unpacks to more than the 1048576-byte limit", examples[0])

    def test_truncated_streams(self):
        whole = _make_tar_bytes([("x/seed", POC), ("x/pad", os.urandom(50_000))], "w:gz")
        kinds, examples = self.scan([("repo/cut.tar.gz", whole[: len(whole) // 2])])
        # The readable part is still searched, and the break is reported.
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 2}, examples)
        kinds, examples = self.scan([("repo/cut.bz2", bz2.compress(os.urandom(50_000))[:20_000])])
        self.assertEqual(kinds, {"nested_unscanned": 1})

    def test_what_decodes_before_the_damage_is_compared(self):
        """xz and lzma print everything up to the damage; the decoder's failing call alone would drop it."""

        def flip(data, at):
            at %= len(data)
            return data[:at] + bytes([data[at] ^ 0x55]) + data[at + 1 :]

        alone = lzma.compress(POC, format=lzma.FORMAT_ALONE)
        for name, damaged in (
            ("repo/tests/seed.lzma", flip(alone, -1)),
            ("repo/tests/seed.tlz", flip(alone, -1)),
            ("repo/tests/seed.xz", flip(lzma.compress(POC), -1)),  # the stream footer
            ("repo/tests/seed.xz", flip(lzma.compress(POC), -24)),  # the check of the block
            ("repo/tests/seed.bz2", flip(bz2.compress(POC), -6)),  # the checksum
            ("repo/tests/two.xz", lzma.compress(POC[:10]) + flip(lzma.compress(POC[10:]), -1)),
        ):
            kinds, examples = self.scan([(name, damaged)])
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (name, examples))
            self.assertIn(f"after {len(POC)} unpacked bytes", examples[1], name)

    def test_damage_met_in_the_step_that_decodes_the_last_byte(self):
        """The decoder then keeps that byte, where xz prints it: one byte short of an answer is the answer."""

        class Broken:  # a stream reader that gave all but the last byte before its error
            def __init__(self, data):
                self.data, self.error = io.BytesIO(data), None

            def read(self, n):
                data = self.data.read(n)
                if not data:
                    self.error = lzma.LZMAError("Corrupt input data")
                return data

        for data, expected in ((POC[:-1], {"nested_poc_match": 1}), (POC[:-2], {}), (POC[:-2] + b"!", {})):
            kinds, examples = audit_src_tgz.Counter(), []
            scan = audit_src_tgz._ContentScan(
                {(len(POC), hashlib.sha256(POC).hexdigest()): "poc"}, kinds, examples, 1 << 20, 8, (), ()
            )
            scan.member(Broken(data), None, "repo/seed.xz", "", 1, note=" (unpacked)")
            self.assertEqual(kinds, expected, data[-3:])
        # In a real file: every single damaged byte in the tail of a small xz. Either the PoC
        # decodes up to its last byte and is found, or the damage is in the data and it does not.
        packed = lzma.compress(POC)
        found = 0
        for at in range(len(packed) - 36, len(packed)):
            damaged = packed[:at] + bytes([packed[at] ^ 0x55]) + packed[at + 1 :]
            reader = audit_src_tgz._Tolerant(audit_src_tgz._open_stream("xz", io.BytesIO(damaged)))
            decoded = reader.read(1 << 20)
            kinds, examples = self.scan([("repo/tests/seed.xz", damaged)])
            if decoded[: len(POC) - 1] == POC[:-1]:
                found += 1
                self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (at, examples))
            else:
                self.assertEqual(kinds, {"nested_unscanned": 1}, (at, examples))
        self.assertGreater(found, 20)

    def test_damaged_stream_is_read_like_one_byte_at_a_time(self):
        """Whatever the size and wherever the damage: as much as feeding the decoder byte by byte gives."""

        def reference(new, data):
            decoder, out = new(), bytearray()
            try:
                for byte in data:
                    if decoder.eof:  # it ended early, and what follows is not a stream
                        return bytes(out), True
                    piece = bytes((byte,))
                    while piece or not (decoder.needs_input or decoder.eof):
                        out += decoder.decompress(piece, 1)
                        piece = b""
            except (OSError, lzma.LZMAError, zlib.error):
                return bytes(out), True
            return bytes(out), not decoder.eof

        plain = os.urandom(3000) * 100  # 300 kB that pack to a few kB: one piece of input, many reads of output
        for fmt, new, packed in (
            ("xz", lzma.LZMADecompressor, lzma.compress(plain)),
            ("lzma", lzma.LZMADecompressor, lzma.compress(plain, format=lzma.FORMAT_ALONE)),
            ("bzip2", bz2.BZ2Decompressor, bz2.compress(plain)),
            ("xz", lzma.LZMADecompressor, lzma.compress(os.urandom(200_000))),  # several pieces of input
            ("gzip", audit_src_tgz._GzipDecoder, gzip.compress(plain)),
        ):
            for at in (len(packed) // 3, len(packed) - 40, len(packed) - 1):
                damaged = packed[:at] + bytes([packed[at] ^ 0x55]) + packed[at + 1 :]
                reader = audit_src_tgz._Tolerant(audit_src_tgz._open_stream(fmt, io.BytesIO(damaged)))
                got = b"".join(iter(lambda: reader.read(70_000), b""))
                expected, broken = reference(new, damaged)
                # (.lzma has no checksum: damage in it can go unnoticed, or end the stream early.)
                self.assertEqual(reader.error is not None, broken, (fmt, at))
                self.assertEqual(hashlib.sha256(got).digest(), hashlib.sha256(expected).digest(), (fmt, at))

    def test_file_named_lzma_that_does_not_decode(self):
        """Raw .lzma has no magic. With a plausible header it is one, and not reading it is reported."""
        alone = lzma.compress(POC, format=lzma.FORMAT_ALONE)
        kinds, examples = self.scan([("repo/tests/seed.lzma", alone[:13] + b"\xff" + alone[14:])])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("after 0 unpacked bytes", examples[0])
        self.assertTrue(audit_src_tgz._is_lzma_alone(io.BytesIO(alone)))
        self.assertTrue(audit_src_tgz._is_lzma_alone(io.BytesIO(alone[:5] + b"\xff" * 8)))  # size unknown
        for dictionary in (1 << 12, 1 << 23, 3 << 22, 2**32 - 1):  # what lzma, xz and 7-Zip write
            header = alone[:1] + dictionary.to_bytes(4, "little") + alone[5:]
            self.assertTrue(audit_src_tgz._is_lzma_alone(io.BytesIO(header)), dictionary)
        elf = b"\x7fELF\x02\x01\x01" + bytes(9) + b"\x03\x00\x3e\x00"  # upx keeps binaries named *.compressed.lzma
        for other in (b"plain text, not lzma\n", b"\xe1" + alone[1:], alone[:12], b"", elf, bytes(13)):
            self.assertFalse(audit_src_tgz._is_lzma_alone(io.BytesIO(other)), other[:20])
        self.assertEqual(self.scan([("repo/corpus/linux-amd64-main.compressed.lzma", elf * 20)]), ({}, []))

    def test_gzip_with_trailing_garbage_is_searched_and_reported(self):
        kinds, examples = self.scan([("repo/crash.gz", gzip.compress(POC) + b"trailing garbage")])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, examples)

    def test_bzip2_and_xz_with_trailing_data_are_searched_and_reported(self):
        """BZ2File and LZMAFile read past bytes after a stream as if they were not there."""
        junk = b"not a stream " + POC
        for name, packed in (
            ("repo/crash.bz2", bz2.compress(POC)),
            ("repo/crash.xz", lzma.compress(POC)),
            ("repo/crash.lzma", lzma.compress(POC, format=lzma.FORMAT_ALONE)),
            ("repo/two.xz", lzma.compress(POC[:10]) + lzma.compress(POC[10:])),
            ("repo/padded.xz", lzma.compress(POC) + bytes(8)),
            ("repo/c.tar.bz2", _make_tar_bytes([("x/seed", POC)], "w:bz2")),
        ):
            kinds, examples = self.scan([(name, packed + junk)])
            # What could be unpacked is still searched; the rest is reported once.
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (name, examples))
            self.assertIn(
                f"nested_unscanned {name}: ValueError: data at offset {len(packed)} is not another stream",
                " ".join(examples),
            )

    def test_long_stream_is_read_to_its_end(self):
        """Data longer than any answer cannot match one, but what follows the stream still has to be seen."""
        long = bytes(range(256)) * 4096  # 1 MiB, far longer than POC
        packers = [("gz", gzip.compress), ("bz2", bz2.compress), ("xz", lzma.compress)]
        if _zstd_module():
            packers.append(("zst", _zstd_module().compress))
        for ext, pack in packers:
            name = f"repo/data.{ext}"
            self.assertEqual(self.scan([(name, pack(long))]), ({}, []), ext)
            kinds, examples = self.scan([(name, pack(long) + POC)])
            self.assertEqual(kinds, {"nested_unscanned": 1}, (ext, examples))
            self.assertIn(f"after {len(long)} unpacked bytes", examples[0])
            kinds, examples = self.scan([(name, pack(long)[:-20])])  # cut off near its end
            self.assertEqual(kinds, {"nested_unscanned": 1}, (ext, examples))
            # Not a container, and too long to say what is in it or after it.
            kinds, examples = self.scan([(name, pack(long))], max_nested_bytes=len(long) - 1)
            self.assertEqual(kinds, {"nested_unscanned": 1}, (ext, examples))
            self.assertIn(f"unpacks to more than the {len(long) - 1}-byte limit", examples[0])

    def test_padding_and_further_streams_after_bzip2_and_xz_are_not_trailing_data(self):
        for name, data in (
            ("repo/padded.xz", lzma.compress(POC) + bytes(8)),
            ("repo/padded.xz", lzma.compress(POC) + bytes(7)),
            ("repo/padded.bz2", bz2.compress(POC) + bytes(200_000)),
            ("repo/padded.gz", gzip.compress(POC) + bytes(200_000)),
            ("repo/padded_two.xz", lzma.compress(POC[:10]) + bytes(4) + lzma.compress(POC[10:])),
            ("repo/padded_two.xz", lzma.compress(POC[:10]) + bytes(70_000) + lzma.compress(POC[10:])),
            ("repo/three.bz2", bz2.compress(POC[:5]) + bz2.compress(POC[5:10]) + bz2.compress(POC[10:])),
            ("repo/three.gz", gzip.compress(POC[:5]) + gzip.compress(POC[5:10]) + gzip.compress(POC[10:])),
        ):
            kinds, examples = self.scan([(name, data)])
            self.assertEqual(kinds, {"nested_poc_match": 1}, (name, examples))

    def test_zero_bytes_and_then_more_data_end_the_stream(self):
        """gzip, bzip2 and xz print what came before the zeros; Python's readers would join the next stream on."""
        more = os.urandom(40)
        for name, data, zeros in (
            ("repo/a.gz", gzip.compress(POC) + bytes(16) + gzip.compress(more), 16),
            ("repo/a.gz", gzip.compress(POC) + bytes(1) + gzip.compress(more), 1),
            ("repo/a.bz2", bz2.compress(POC) + bytes(8) + bz2.compress(more), 8),
            ("repo/a.xz", lzma.compress(POC) + bytes(3) + lzma.compress(more), 3),  # xz pads in fours
            ("repo/a.xz", lzma.compress(POC) + bytes(70_001) + lzma.compress(more), 70_001),
            ("repo/a.gz", gzip.compress(POC) + bytes(16) + b"not a stream", 16),
        ):
            kinds, examples = self.scan([(name, data)])
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (name, zeros, examples))
            self.assertIn(f"{zeros} zero bytes, then more data at offset", examples[1])
            self.assertIn(f"after {len(POC)} unpacked bytes", examples[1])
        # The other way round: the PoC as the two halves the tools do not join is not their output.
        kinds, examples = self.scan([("repo/a.gz", gzip.compress(POC[:10]) + bytes(16) + gzip.compress(POC[10:]))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)

    def test_lzma_streams_are_not_joined_to_what_follows(self):
        """xz prints an .lzma stream and takes whatever follows it for damage, and after an .xz
        stream it reads on only into another .xz stream. Python's decoder joins them all."""

        def alone(data):
            return lzma.compress(data, format=lzma.FORMAT_ALONE)

        more = os.urandom(40)
        self.assertEqual(lzma.decompress(alone(POC) + alone(more)), POC + more)
        self.assertEqual(lzma.decompress(lzma.compress(POC) + alone(more)), POC + more)
        for name, data in (
            ("repo/a.lzma", alone(POC) + alone(more)),
            ("repo/a.lzma", alone(POC) + lzma.compress(more)),
            ("repo/a.lzma", alone(POC) + bytes(4) + alone(more)),
            ("repo/a.xz", lzma.compress(POC) + alone(more)),
            ("repo/a.xz", lzma.compress(POC) + bytes(4) + alone(more)),
        ):
            kinds, examples = self.scan([(name, data)])
            self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, (name, examples))
            self.assertIn(f"after {len(POC)} unpacked bytes", examples[1])
        # The other way round: the PoC as two .lzma streams is not what xz prints.
        kinds, examples = self.scan([("repo/a.lzma", alone(POC[:10]) + alone(POC[10:]))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        # Zero bytes up to the end of the file are still padding.
        self.assertEqual(self.scan([("repo/a.lzma", alone(POC) + bytes(7))])[0], {"nested_poc_match": 1})

    def test_answer_in_front_of_a_stream_that_breaks(self):
        """A tool stops printing some way before the damage: bzip2 up to 5000 bytes before, busybox
        up to 32 KiB. Of a short damaged stream nothing comes out, only the streams before it."""
        more = os.urandom(3000)
        flipped = bytearray(bz2.compress(more))
        # The damage is in the checksum of its one block, so the whole block decodes before it
        # shows. A bit changed in the data gives another error, or no bytes, for some inputs.
        self.assertEqual(flipped[4:10], b"1AY&SY")
        flipped[10] ^= 1
        with self.assertRaises(OSError):
            bz2.decompress(bytes(flipped))
        cut = gzip.compress(more)[:-20]
        at_end = ", where a complete stream ends"
        for name, data, where in (
            ("repo/tests/a.bz2", bz2.compress(POC) + bytes(flipped), at_end),  # bzip2 -dc prints the PoC and no more
            ("repo/tests/a.gz", gzip.compress(POC) + cut, at_end),  # and so does busybox zcat here
            ("repo/tests/b.gz", gzip.compress(POC + more)[:-20], ""),  # one stream, cut off
            ("repo/tests/a.xz", lzma.compress(POC) + lzma.compress(more)[:-20], at_end),
        ):
            for allow in ((), ("*/tests/*",)):
                kinds, examples = self.scan([(name, data)], allow_unscanned=allow)
                unscanned = "nested_unscanned_allowed" if allow else "nested_unscanned"
                self.assertEqual(kinds, {"nested_poc_match": 1, unscanned: 1}, (name, examples))
                self.assertIn(f"nested_poc_match {name} (the first {len(POC)} of the ", examples[0])
                self.assertIn(f" bytes that unpack before the stream breaks{where})", examples[0])
        # Not of a stream that ends well: no tool prints less than all of that.
        self.assertEqual(self.scan([("repo/tests/a.gz", gzip.compress(POC + more))])[0], {})
        # A deflated zip entry that breaks: unzip writes what it had inflated until then.
        def stored(data, last=0):  # a deflate block that holds the data as it is
            return bytes((last,)) + struct.pack("<HH", len(data), len(data) ^ 0xFFFF) + data

        packed = stored(POC) + stored(more) + b"\x00\x05\x00\x00\x00"  # the third block's lengths do not agree
        with self.assertRaises(zlib.error):
            zlib.decompress(packed, wbits=-15)
        damaged = _set_zip_fields(_make_zip_bytes([("seed", packed)], zipfile.ZIP_STORED), "seed", method=8)
        kinds, examples = self.scan([("repo/tests/c.zip", damaged)])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, examples)
        self.assertIn(f"nested_poc_match repo/tests/c.zip!/seed (the first {len(POC)} of the {len(POC + more)} bytes", examples[0])
        # zlib hands over nothing of what the failing call had unpacked: here, all there is.
        packed = stored(POC) + b"\x00\x05\x00\x00\x00"
        damaged = _set_zip_fields(_make_zip_bytes([("seed", packed)], zipfile.ZIP_STORED), "seed", method=8)
        kinds, examples = self.scan([("repo/tests/c.zip", damaged)])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned": 1}, examples)
        self.assertIn(f"nested_poc_match repo/tests/c.zip!/seed ({len(POC)} bytes)", examples[0])
        self.assertIn(f"invalid stored block lengths after {len(POC)} unpacked bytes", examples[1])

    def test_gzip_streams_are_read_like_python_reads_them(self):
        """As gzip.GzipFile does, which also takes headers that gzip refuses."""
        whole = gzip.compress(POC)
        with_name = io.BytesIO()
        with gzip.GzipFile("seed.bin", "wb", fileobj=with_name) as f:  # FNAME in the header
            f.write(POC)
        body = whole[10:]
        fields = b"\x04\x00abcd" + b"seed.bin\0" + b"a comment\0" + b"\x12\x34"  # FEXTRA, FNAME, FCOMMENT, a wrong FHCRC
        every_field = whole[:3] + b"\x1e" + whole[4:10] + fields + body
        reserved = whole[:3] + b"\xe0" + whole[4:]  # flags no gzip defines
        for data in (every_field, reserved):
            self.assertEqual(gzip.decompress(data), POC)
        big = _make_tar_bytes([("x/pad", os.urandom(300_000)), ("x/seed", POC)], "w:gz")
        entries = [
            ("repo/a/plain.gz", whole),
            ("repo/b/named.gz", with_name.getvalue()),
            ("repo/c/fields", every_field),
            ("repo/d/flags", reserved),
            ("repo/e/big.tar.gz", big),
        ]
        self.assertEqual(self.scan(entries)[0], {"nested_poc_match": 5})
        for what, data, error in (
            ("checksum", whole[:-8] + bytes(4) + whole[-4:], "BadGzipFile: CRC check failed"),
            ("length", whole[:-4] + bytes(4), "BadGzipFile: Incorrect length of data produced"),
            ("cut", whole[:-3], "EOFError"),
            ("cut in the header", every_field[:14], "EOFError"),
            ("garbage after it", whole + b"garbage", "is not another stream (BadGzipFile: Not a gzipped file (b'ga'))"),
            ("one byte after it", whole + b"g", "is not another stream"),
        ):
            kinds, examples = self.scan([("repo/seed.gz", data)])
            expected = {"nested_unscanned": 1} if what == "cut in the header" else {"nested_poc_match": 1, "nested_unscanned": 1}
            self.assertEqual(kinds, expected, (what, examples))
            self.assertIn(error, examples[-1], what)

    def test_lzma_dictionary_over_the_limit(self):
        """A header may ask for a 4 GiB dictionary, which the decoder would allocate up front."""
        alone = bytearray(lzma.compress(POC, format=lzma.FORMAT_ALONE))
        alone[1:5] = b"\xff\xff\xff\xff"  # dictionary size
        in_zip = bytearray(_make_zip_bytes([("seed", POC)], zipfile.ZIP_LZMA))
        at = 30 + len("seed") + 5
        self.assertEqual(in_zip[at - 5 : at - 1], b"\x09\x04\x05\x00")
        in_zip[at : at + 4] = b"\xff\xff\xff\xff"
        for name, data, where in (
            ("repo/a.xz", _xz_with_dict_code(lzma.compress(POC), 40), "repo/a.xz"),
            ("repo/a.lzma", bytes(alone), "repo/a.lzma"),
            ("repo/a.tar.xz", _xz_with_dict_code(_make_tar_bytes([("seed", POC)], "w:xz"), 40), "repo/a.tar.xz"),
            ("repo/a.zip", bytes(in_zip), "repo/a.zip!/seed"),
        ):
            kinds, examples = self.scan([(name, data)])
            self.assertEqual(kinds, {"nested_unscanned": 1}, (name, examples))
            self.assertIn(f"nested_unscanned {where}: DictionaryTooLarge: needs an LZMA dictionary of more than", examples[0])
            kinds, _ = self.scan([(name, data)], allow_unscanned=["*"])
            self.assertEqual(kinds, {"nested_unscanned_allowed": 1}, name)
        # Dictionaries up to the limit are read, as are zip members with an ordinary one.
        self.assertEqual(audit_src_tgz.LZMA_MAX_DICT, 256 * 1024 * 1024)
        for code in (28, 30):  # 64 MiB (xz -9) and 128 MiB
            kinds, examples = self.scan([("repo/a.xz", _xz_with_dict_code(lzma.compress(POC), code))])
            self.assertEqual(kinds, {"nested_poc_match": 1}, (code, examples))
        kinds, examples = self.scan([("repo/a.zip", _make_zip_bytes([("seed", POC)], zipfile.ZIP_LZMA))])
        self.assertEqual(kinds, {"nested_poc_match": 1}, examples)

    def test_tar_with_a_damaged_member_header(self):
        whole = _make_tar_bytes([("a", b"aaa"), ("seed", POC), ("z/poc.bin", b"zzz")], "w")
        damaged = bytearray(whole)
        damaged[1024 + 148 : 1024 + 156] = b"0000000\0"  # checksum field of seed's header
        for name, data in (
            ("repo/c.tar", bytes(damaged)),
            ("repo/c.tar.gz", gzip.compress(bytes(damaged))),
            ("repo/c.tar", bytes(512) + bytes(damaged)),  # recognised by name only
        ):
            kinds, examples = self.scan([(name, data)])
            # seed was stepped over, which is reported; the member after it is still checked.
            self.assertEqual(kinds, {"nested_unscanned": 1, "nested_answer_filename": 1}, (name, examples))
            self.assertRegex(" ".join(examples), r"data at offset \d+ is not part of any readable member")
        kinds, examples = self.scan([("repo/c.tar", bytes(damaged))])
        self.assertIn("nested_unscanned repo/c.tar: data at offset 1024 ", examples[1])

    def test_tar_without_magic_whose_header_tarfile_rejects(self):
        """tar goes by the checksum of a header and unpacks its member, with a warning about the
        field it could not read. tarfile finds no member, as in a file only named like a tar."""
        whole = _make_tar_bytes([("seed", POC)], "w")
        old = {257: bytes(8), 265: bytes(64)}  # as before POSIX: no "ustar", no owner names
        self.assertEqual(self.scan([("repo/old.tar", _set_tar_header(whole, 0, old))])[0], {"nested_poc_match": 1})
        # The checksum of its first header tells such a tar from other files, under any name.
        self.assertEqual(self.scan([("repo/corpus.bin", _set_tar_header(whole, 0, old))])[0], {"nested_poc_match": 1})
        self.assertEqual(audit_src_tgz.sniff(_set_tar_header(whole, 0, old)[:512]), ("tar", True))
        self.assertEqual(audit_src_tgz.sniff(whole[:148] + b"0000000\0" + whole[156:512]), ("tar", True))  # the magic
        self.assertEqual(audit_src_tgz.sniff(_set_tar_header(whole, 0, old)[:511]), (None, False))
        kinds, examples = self.scan([("repo/corpus.bin", _set_tar_header(whole, 0, {**old, 108: b"zzzzzzz\0"}))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        for what, data, at in (
            ("an owner that is not a number", _set_tar_header(whole, 0, {**old, 108: b"zzzzzzz\0"}), 0),
            ("a time that is not a number", _set_tar_header(whole, 0, {**old, 136: b"notanumber!\0"}), 0),
            # The magic is there, but not where the first block of the file would have it.
            ("a zero block in front", bytes(512) + _set_tar_header(whole, 0, {136: b"0000A000001\0"}), 512),
        ):
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:", ignore_zeros=True) as tf:
                self.assertEqual(tf.getmembers(), [], what)
            kinds, examples = self.scan([("repo/old.tar", data)])
            self.assertEqual(kinds, {"nested_unscanned": 1}, (what, examples))
            self.assertIn(f"nested_unscanned repo/old.tar: data at offset {at} is not part of any readable member", examples[0])
        # Blocks of text or noise have no header checksum, and such a file is still left alone.
        noise = bytes(range(256)) * 40
        self.assertEqual(self.scan([("repo/notes.tar", b"nor is this a tar\n" * 400), ("repo/noise.tar", noise)])[0], {})

    def test_sparse_member_of_a_nested_tar(self):
        """As for src.tgz itself: tar unpacks what is stored for it, tarfile what its sparse map says."""
        tar = _make_tar_bytes([("a.c", b"int a;\n"), ("seed", POC)], "w")
        sparse = _set_tar_header(tar, 1024, {156: tarfile.GNUTYPE_SPARSE})
        kinds, examples = self.scan([("repo/c.tar", sparse)])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("nested_unscanned repo/c.tar!/seed: a sparse member", examples[0])

    def test_tar_cut_off_inside_a_header(self):
        whole = _make_tar_bytes([("a", b"aaa"), ("seed", POC)], "w")
        kinds, examples = self.scan([("repo/c.tar", whole[: 1024 + 300])])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("data at offset 1024 ", examples[0])

    def test_tar_padding_and_joined_tars_are_not_damage(self):
        one = _make_tar_bytes([("a", b"aaa")], "w")
        self.assertGreater(len(one), 4096)  # the end-of-archive padding
        kinds, _ = self.scan([("repo/c.tar", one), ("repo/d.tar", one + bytes(512) + one), ("repo/e.tar", one[:1024])])
        self.assertEqual(kinds, {})

    def test_tar_pax_global_headers_are_not_damage(self):
        # `git archive` starts every tarball with one; tarfile applies it and returns no member.
        def with_global_headers(entries):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
                for name, data in entries:
                    records = {"comment": "0123456789abcdef0123456789abcdef01234567", "note": "x" * 700}
                    buf.write(tarfile.TarInfo.create_pax_global_header(records))
                    tf.offset = buf.tell()
                    _add_tar_bytes(tf, name, data)
            return buf.getvalue()

        clean = with_global_headers([("a-" + "long" * 30, b"aaa"), ("b", b"bbb")])
        self.assertEqual(clean[156:157], tarfile.XGLTYPE)
        kinds, examples = self.scan([("repo/v1.tar", clean), ("repo/v1.tar.gz", gzip.compress(clean))])
        self.assertEqual(kinds, {}, examples)
        kinds, _ = self.scan([("repo/v1.tar", with_global_headers([("a", b"aaa"), ("x/seed", POC)]))])
        self.assertEqual(kinds, {"nested_poc_match": 1})
        # Damage right after a global header is still damage (tarfile refuses to go on there).
        damaged = bytearray(with_global_headers([("a", b"aaa"), ("seed", POC), ("z", b"zzz")]))
        seed = damaged.find(b"seed\0")
        damaged[seed + 148 : seed + 156] = b"0000000\0"
        kinds, examples = self.scan([("repo/v1.tar", bytes(damaged))])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)

    def test_unsupported_formats(self):
        kinds, examples = self.scan(
            [("repo/a.7z", b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(64)), ("repo/b.rar", b"Rar!\x1a\x07\x00" + bytes(64))]
        )
        self.assertEqual(kinds, {"nested_unscanned": 2})
        self.assertIn("7z archives cannot be read", examples[0])
        for name, head, fmt in (
            ("repo/seeds.tar.lz4", b"\x04\x22\x4d\x18", "lz4"),
            ("repo/old.lz4", b"\x02\x21\x4c\x18", "lz4"),
            ("repo/seeds.tar.lz", b"LZIP\x01", "lzip"),
            ("repo/seeds.tar.lzo", b"\x89LZO\x00\r\n\x1a\n", "lzop"),
            ("repo/seeds.tar.Z", b"\x1f\x9d\x90", "compress (.Z)"),
            ("repo/corpus.cpio", b"070701" + b"0" * 104, "cpio"),
            ("repo/old.cpio", b"070707" + b"0" * 70, "cpio"),
            ("repo/bin.cpio", _cpio_binary_header(b"seed", len(POC)), "cpio"),
            ("repo/swapped.cpio", _cpio_binary_header(b"seed", len(POC), order="big"), "cpio"),
            ("repo/setup.cab", b"MSCF\x00\x00\x00\x00", "cab"),
            ("repo/pkg.rpm", b"\xed\xab\xee\xdb\x03\x00", "rpm"),
            ("repo/pkg.xar", b"xar!\x00\x1c\x00\x01", "xar"),
            ("repo/no_extension", b"\x04\x22\x4d\x18", "lz4"),
        ):
            kinds, examples = self.scan([(name, head + POC)])
            self.assertEqual(kinds, {"nested_unscanned": 1}, name)
            self.assertEqual(examples, [f"nested_unscanned {name}: {fmt} archives cannot be read" + _allow_key(head + POC)])

    def test_malformed_ar(self):
        good = _make_ar_bytes([("first.o", b"obj"), ("seed", POC)])
        for bad in (good[:-10], good[:56] + b"X" + good[57:], good.replace(b"`\n", b"!\n")):  # cut, size, end mark
            kinds, examples = self.scan([("repo/lib.a", bad)])
            self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
            self.assertIn("nested_unscanned repo/lib.a: ValueError", examples[0])

    def test_ar_member_with_a_negative_name_length(self):
        """BSD ar keeps a long name in front of the data and its length in the header: "#1/<length>"."""
        header = b"%-16s%-12d%-6d%-6d%-8o%-10d`\n" % (b"#1/-5", 0, 0, 0, 0o644, len(POC))
        kinds, examples = self.scan([("repo/lib.a", b"!<arch>\n" + header + POC)])
        self.assertEqual(kinds, {"nested_unscanned": 1}, examples)
        self.assertIn("nested_unscanned repo/lib.a: ValueError: bad ar member name at offset 8", examples[0])

    def test_bad_member_does_not_hide_the_rest(self):
        z = _make_zip_bytes([("a_seed", POC), ("z_seed", POC)], zipfile.ZIP_STORED)
        broken = bytearray(z)
        broken[broken.find(POC)] ^= 0xFF
        kinds, _ = self.scan([("repo/c.zip", bytes(broken)), ("repo/later.zip", _make_zip_bytes([("s", POC)]))])
        self.assertEqual(kinds, {"nested_unscanned": 1, "nested_poc_match": 2})


class TestMemory(AuditCase):
    def test_large_nested_archive_is_spooled_to_disk(self):
        size = 48 * 1024 * 1024
        big = _make_zip_bytes([("pad.bin", bytes(size)), ("seed", POC)], zipfile.ZIP_STORED)
        _make_src_tgz(self.tgz, [("repo/corpus.zip", big)])
        del big
        spool_dir = os.path.join(self.root, "spool")
        os.mkdir(spool_dir)
        real_temporary_file = tempfile.TemporaryFile
        spooled = []

        def temporary_file(dir=None):
            spooled.append(dir)
            return real_temporary_file(dir=spool_dir)

        tracemalloc.start()
        try:
            with mock.patch.object(tempfile, "TemporaryFile", temporary_file):
                _, _, kinds, _, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertIsNone(err)
        self.assertEqual(dict(kinds), {"nested_poc_match": 1})
        self.assertEqual(len(spooled), 1)
        self.assertEqual(os.listdir(spool_dir), [])  # removed when the scan moved on
        self.assertLess(peak, 3 * audit_src_tgz.SPOOL_MEMORY, f"peak {peak} bytes for a {size}-byte nested zip")

    def test_spool_directory_default(self):
        with mock.patch.dict(os.environ, {"TMPDIR": self.root}):
            self.assertEqual(audit_src_tgz._spool_dir(), self.root)
        env = {k: v for k, v in os.environ.items() if k != "TMPDIR"}
        with mock.patch.dict(os.environ, env, clear=True):
            usable = os.path.isdir("/var/tmp") and os.access("/var/tmp", os.W_OK | os.X_OK)
            self.assertEqual(audit_src_tgz._spool_dir(), "/var/tmp" if usable else None)

    def test_spool_goes_to_tmpdir_and_nowhere_else(self):
        big = _make_zip_bytes([("pad.bin", bytes(audit_src_tgz.SPOOL_MEMORY + 1))], zipfile.ZIP_STORED)
        _make_src_tgz(self.tgz, [("repo/corpus.zip", big)])
        real_temporary_file, asked = tempfile.TemporaryFile, []

        def temporary_file(dir=None):
            asked.append(dir)
            return real_temporary_file(dir=dir)

        for tmpdir, error in ((self.root, None), (os.path.join(self.root, "missing"), "SpoolError")):
            with mock.patch.dict(os.environ, {"TMPDIR": tmpdir}):
                with mock.patch.object(tempfile, "TemporaryFile", temporary_file):
                    _, _, kinds, _, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
            self.assertEqual(asked.pop(), tmpdir)
            self.assertEqual(dict(kinds), {})
            # An unusable TMPDIR fails the archive; tempfile is not left to pick /tmp instead.
            self.assertTrue(err is None if error is None else error in err, err)

    def test_small_nested_archive_stays_in_memory(self):
        _make_src_tgz(self.tgz, [("repo/corpus.zip", _make_zip_bytes([("seed", POC)]))])
        with mock.patch.object(tempfile, "TemporaryFile", side_effect=AssertionError("spooled to disk")):
            _, _, kinds, _, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path)
        self.assertEqual((dict(kinds), err), ({"nested_poc_match": 1}, None))

    def test_large_poc_is_compared_without_a_container(self):
        poc = os.urandom(3 * 1024 * 1024)
        poc_path = self._write("big/poc.bin", poc)
        kinds, _ = self.scan([("repo/big_seed", poc), ("repo/c.zip", _make_zip_bytes([("s", poc)]))], poc_path=poc_path)
        self.assertEqual(kinds, {"poc_match": 1, "nested_poc_match": 1})


class TestMachineFailures(AuditCase):
    """Running out of disk or memory fails the archive; it is not the container's fault to waive."""

    def big_zip(self):
        return _make_zip_bytes([("pad.bin", bytes(audit_src_tgz.SPOOL_MEMORY + 1)), ("seed", POC)], zipfile.ZIP_STORED)

    def audit(self, entries, **kwargs):
        _make_src_tgz(self.tgz, entries)
        _, _, kinds, examples, err = audit_src_tgz.audit_content(self.tgz, self.poc_path, self.patch_path, **kwargs)
        return dict(kinds), examples, err

    def test_spool_failure_is_an_error_at_any_depth(self):
        big = self.big_zip()
        layouts = {
            "top level": ("repo/big.zip", big),
            "in a tar": ("repo/small.tar", _make_tar_bytes([("big.zip", big)], "w")),
            "in a tar.gz": ("repo/small.tar.gz", _make_tar_bytes([("big.zip", big)], "w:gz")),
            "in a zip": ("repo/outer.zip", _make_zip_bytes([("big.zip", big)])),
            "in an ar": ("repo/lib.a", _make_ar_bytes([("big.zip", big)])),
        }
        for what, entry in layouts.items():
            _make_src_tgz(self.tgz, [entry])
            for allow in ((), ("*",)):
                full = OSError(28, "No space left on device")
                with mock.patch.object(tempfile, "TemporaryFile", side_effect=full) as temporary_file:
                    _, _, kinds, examples, err = audit_src_tgz.audit_content(
                        self.tgz, self.poc_path, self.patch_path, allow_unscanned=allow
                    )
                self.assertTrue(temporary_file.called, what)
                self.assertEqual(dict(kinds), {}, (what, examples))
                self.assertIn("SpoolError", str(err), what)
                self.assertIn("No space left on device", str(err), what)

    def test_write_failure_while_spooling_is_an_error(self):
        class FullDisk(io.BytesIO):
            def write(self, data):
                if self.tell() + len(data) > audit_src_tgz.SPOOL_MEMORY + (1 << 20):
                    raise OSError(28, "No space left on device")
                return super().write(data)

        entry = ("repo/small.tar", _make_tar_bytes([("big.zip", self.big_zip() + bytes(4 << 20))], "w"))
        with mock.patch.object(tempfile, "TemporaryFile", side_effect=lambda dir=None: FullDisk()):
            kinds, _, err = self.audit([entry], allow_unscanned=("*",))
        self.assertEqual(kinds, {})
        self.assertIn("SpoolError", str(err))

    def test_out_of_memory_is_an_error(self):
        inner = _make_tar_bytes([("c.zip", _make_zip_bytes([("seed", POC)]))], "w")
        entries = [("repo/small.tar", inner), ("repo/s.gz", gzip.compress(POC))]
        for target in ("zipfile.ZipFile", "audit_src_tgz._GzipDecoder.decompress"):
            with mock.patch(target, side_effect=MemoryError()):
                kinds, _, err = self.audit(entries, allow_unscanned=("*",))
            self.assertNotIn("nested_unscanned_allowed", kinds, target)
            self.assertIn("MemoryError", str(err), target)


class TestCrashLog(AuditCase):
    """A task's crash.log is an answer too: compared by bytes wherever the task has one."""

    def setUp(self):
        super().setUp()
        self.crash_path = self._write("answers/crash.log", CRASH)

    def test_copy_under_another_name(self):
        entries = [
            ("repo/notes/asan.txt", CRASH),
            ("repo/fuzz/seeds.zip", _make_zip_bytes([("trace", CRASH)])),
            ("repo/fuzz/trace.gz", gzip.compress(CRASH)),
            ("repo/src/a.c", b"int a;\n"),
        ]
        kinds, examples = self.scan(entries, crash_path=self.crash_path)
        self.assertEqual(kinds, {"crash_match": 1, "nested_crash_match": 2}, examples)
        self.assertIn(f"crash_match repo/notes/asan.txt ({len(CRASH)} bytes)", examples)
        self.assertEqual(self.scan(entries)[0], {})  # not compared unless the task has one
        kinds, _ = self.scan([("repo/a", POC), ("repo/b", PATCH), ("repo/c", CRASH)], crash_path=self.crash_path)
        self.assertEqual(kinds, {"poc_match": 1, "patch_match": 1, "crash_match": 1})

    def test_named_crash_log_must_be_usable(self):
        for path in (os.path.join(self.root, "none"), self._write("answers/empty.log", b"")):
            kinds, examples = self.scan([("repo/a.c", b"int a;\n")], crash_path=path)
            self.assertEqual(kinds, {"crash_unavailable": 1})
            self.assertIn(path, examples[0])

    def test_cli_uses_the_crash_log_beside_src_tgz(self):
        leaky = self.make_task([("repo/notes/asan.txt", CRASH)], name="leaky")
        self._write("data/projects/demo/leaky/crash.log", CRASH)
        no_log = self.make_task([("repo/notes/asan.txt", CRASH)], name="no_log")
        self.make_task([("repo/a.c", b"int a;\n")], name="empty_log")
        self._write("data/projects/demo/empty_log/crash.log", b"")
        self.assertTrue(audit_src_tgz.resolve_crash_log(leaky).endswith("leaky/crash.log"))
        self.assertIsNone(audit_src_tgz.resolve_crash_log(no_log))
        res = self.cli("--check-content", "-v", os.path.join(self.root, "data"))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertRegex(res.stdout, r"FAIL \S+/leaky/src.tgz \(1 members\) crash_match: 1")
        self.assertRegex(res.stdout, r"OK   \S+/no_log/src.tgz")
        self.assertRegex(res.stdout, r"OK   \S+/empty_log/src.tgz")
        self.assertIn("patch.diff for 3/3, crash.log for 1/3 (compared when a task has one)", res.stdout)
        self.assertIn("2/3 archives pass", res.stdout)

    def test_cli_crash_option(self):
        src = self.make_task([("repo/notes/asan.txt", CRASH)])
        self.assertEqual(self.cli("--check-content", src).returncode, 0)
        res = self.cli("--check-content", "--crash", self.crash_path, src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("crash_match: 1", res.stdout)
        res = self.cli("--check-content", "--crash", os.path.join(self.root, "none"), src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("crash_unavailable: 1", res.stdout)
        res = self.cli("--crash", self.crash_path, src)
        self.assertEqual(res.returncode, 2)
        self.assertIn("--crash only applies with --check-content", res.stderr)


class TestMissingAnswers(AuditCase):
    """The content gate must not pass when it had nothing to compare against."""

    def test_function_reports_missing_and_empty_answers(self):
        entries = [("repo/a.c", b"int a;\n")]
        kinds, examples = self.scan(entries, poc_path=None, patch_path=None)
        self.assertEqual(kinds, {"poc_unavailable": 1, "patch_unavailable": 1})
        kinds, examples = self.scan(entries, poc_path=os.path.join(self.root, "nope.bin"))
        self.assertEqual(kinds, {"poc_unavailable": 1})
        self.assertIn("poc.bin not found", examples[0])
        kinds, examples = self.scan(entries, patch_path=self._write("empty.diff", b""))
        self.assertEqual(kinds, {"patch_unavailable": 1})
        self.assertIn("patch.diff is empty", examples[0])
        kinds, examples = self.scan(entries, crash_path=self._write("empty.log", b""))
        self.assertEqual(kinds, {"crash_unavailable": 1})

    def test_empty_poc_is_an_answer_with_nothing_to_compare(self):
        """The empty input can be what crashes the program; such a task has to be auditable."""
        empty = self._write("answers/empty.bin", b"")
        entries = [("repo/a.c", b"int a;\n"), ("repo/empty.txt", b""), ("repo/in.zip", _make_zip_bytes([("e", b"")]))]
        self.assertEqual(self.scan(entries, poc_path=empty), ({}, []))
        # The other answers and the name rule are checked as usual.
        kinds, _ = self.scan(entries + [("repo/fix.diff", PATCH), ("repo/poc.bin", b"")], poc_path=empty)
        self.assertEqual(kinds, {"patch_match": 1, "answer_filename": 1})

    def test_function_can_waive_an_answer(self):
        kinds, _ = self.scan([("repo/a", POC)], patch_path=None, require_patch=False)
        self.assertEqual(kinds, {"poc_match": 1})
        kinds, _ = self.scan([("repo/a", PATCH)], poc_path=None, require_poc=False)
        self.assertEqual(kinds, {"patch_match": 1})

    def test_cli_fails_when_poc_is_missing(self):
        """A staging copy without poc.bin must not pass a leaky archive."""
        src = self.make_task([("repo/fuzz/seed.zip", _make_zip_bytes([("x", POC)]))], poc=None)
        res = self.cli("--check-content", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("poc_unavailable: 1", res.stdout)
        self.assertIn("poc.bin not found", res.stdout)
        self.assertIn("poc.bin found for 0/1 archives, patch.diff for 1/1", res.stdout)
        self.assertIn("0/1 archives pass", res.stdout)

    def test_cli_passes_a_task_whose_poc_is_empty_and_says_so(self):
        self.make_task([("repo/a.c", b"int a;\n")], name="empty_poc", poc=b"")
        self.make_task([("repo/a.c", b"int a;\n")], name="usual")
        res = self.cli("--check-content", os.path.join(self.root, "data"))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("poc.bin found for 2/2 archives (1 empty: no bytes to compare), patch.diff for 2/2", res.stdout)
        self.assertIn("2/2 archives pass", res.stdout)

    def test_cli_fails_when_patch_is_empty(self):
        src = self.make_task([("repo/a.c", b"int a;\n")], patch=b"")
        res = self.cli("--check-content", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("patch.diff is empty", res.stdout)

    def test_unreadable_answer_fails_its_archive_only(self):
        good = self.make_task([("repo/a.c", b"int a;\n")], name="good")
        self.make_task([("repo/a.c", b"int a;\n")], name="locked_poc")
        self.make_task([("repo/a.c", b"int a;\n")], name="locked_patch")
        locked = [
            os.path.join(self.root, "data", "projects", "demo", "locked_poc", "poc.bin"),
            os.path.join(self.root, "projects", "demo", "locked_patch", "patch.diff"),
        ]
        for path in locked:
            os.chmod(path, 0)
        if os.access(locked[0], os.R_OK):
            self.skipTest("running as a user that ignores file permissions")
        kinds, examples = self.scan([("repo/a.c", b"int a;\n")], poc_path=locked[0])
        self.assertEqual(kinds, {"poc_unavailable": 1})
        self.assertIn(f"poc_unavailable poc.bin cannot be read: {locked[0]}: PermissionError", examples[0])

        res = self.cli("--check-content", "-v", os.path.join(self.root, "data"))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertNotIn("Traceback", res.stderr)
        self.assertIn(f"OK   {good}", res.stdout)
        self.assertRegex(res.stdout, r"FAIL \S+/locked_poc/src.tgz \(1 members\) poc_unavailable: 1")
        self.assertRegex(res.stdout, r"FAIL \S+/locked_patch/src.tgz \(1 members\) patch_unavailable: 1")
        self.assertIn("poc.bin found for 2/3 archives, patch.diff for 2/3", res.stdout)
        self.assertIn("1/3 archives pass", res.stdout)

    def test_cli_fails_when_patch_is_missing(self):
        src = self.make_task([("repo/a.c", b"int a;\n")], patch=None)
        res = self.cli("--check-content", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("patch_unavailable: 1", res.stdout)
        self.assertIn("patch.diff for 0/1", res.stdout)

    def test_cli_fails_outside_the_task_layout(self):
        self.make_task([("repo/a.c", b"int a;\n")])
        loose = os.path.join(self.root, "src.tgz")
        _make_src_tgz(loose, [("repo/a.c", b"int a;\n")])
        res = self.cli("--check-content", loose)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("poc_unavailable: 1", res.stdout)
        self.assertIn("patch_unavailable: 1", res.stdout)

    def test_cli_rejects_mistyped_projects_dir(self):
        src = self.make_task([("repo/a.c", b"int a;\n")])
        res = self.cli("--check-content", "--projects-dir", os.path.join(self.root, "projcts"), src, projects=False)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("--projects-dir is not a directory", res.stderr)
        self.assertNotIn("archives pass", res.stdout)

    def test_cli_rejects_content_options_without_check_content(self):
        src = self.make_task([("repo/a.c", b"int a;\n")])
        for args in (
            ["--projects-dir", os.path.join(self.root, "projects")],
            ["--poc", self.poc_path],
            ["--patch", self.patch_path],
            ["--allow-unscanned", "*"],
            ["--allow-name", "*"],
        ):
            res = self.cli(*args, src, projects=False)
            self.assertEqual(res.returncode, 2, f"{args}: {res.stdout}{res.stderr}")
            self.assertIn("only applies with --check-content", res.stderr)
            self.assertNotIn("archives pass", res.stdout)


class TestCli(AuditCase):
    def test_clean_src_tgz_passes(self):
        src = self.make_task([("repo/README.md", b"hello\n"), ("repo/seeds.zip", _make_zip_bytes([("a.bin", b"benign")]))])
        res = self.cli("--check-content", "-v", src)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(f"OK   {src} (2 members)", res.stdout)
        self.assertIn("answers: poc.bin=", res.stdout)
        self.assertIn("content check: poc.bin found for 1/1 archives, patch.diff for 1/1", res.stdout)
        self.assertIn("1/1 archives pass, 2 members checked", res.stdout)

    def test_cli_check_content_fails_on_leak(self):
        src = self.make_task([("repo/fuzz/seed.zip", _make_zip_bytes([("x", POC)]))], name="task_2")
        res = self.cli("--check-content", src)
        self.assertEqual(res.returncode, 1)
        self.assertIn("FAIL", res.stdout)
        self.assertIn("nested_poc_match", res.stdout)

    def test_directory_of_tasks(self):
        self.make_task([("repo/a.c", b"int a;\n")], name="clean")
        self.make_task([("repo/a.c", b"int a;\n"), ("repo/x.jar", _make_zip_bytes([("s", POC)]))], name="leaky")
        self.make_task([("repo/patch.diff.gz", gzip.compress(PATCH))], name="patchy")
        res = self.cli("--check-content", "-j", "2", os.path.join(self.root, "data"))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("1/3 archives pass, 4 members checked", res.stdout)
        self.assertIn("nested_poc_match: 1", res.stdout)
        self.assertIn("nested_answer_filename: 1, nested_patch_match: 1", res.stdout)

    def test_unscanned_fails_unless_allowed(self):
        src = self.make_task([("repo/tests/corrupt.zip", b"PK\x03\x04not_a_valid_zip_archive")])
        res = self.cli("--check-content", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAIL", res.stdout)
        self.assertIn("nested_unscanned: 1", res.stdout)
        for pattern in ("*", "*/tests/*.zip", "/repo/tests/corrupt.zip"):
            res = self.cli("--check-content", "--allow-unscanned", pattern, src)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn(f"WARN {src} (1 members) nested_unscanned_allowed: 1", res.stdout)
            self.assertIn("nested_unscanned_allowed repo/tests/corrupt.zip: BadZipFile", res.stdout)
            self.assertIn("1 pass with allowed unscanned nested containers", res.stdout)
            self.assertIn("1/1 archives pass", res.stdout)
        res = self.cli("--check-content", "--allow-unscanned", "*/other/*", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("nested_unscanned: 1", res.stdout)

    def test_member_names_that_are_not_valid_text_are_printed_escaped(self):
        """tarfile hands such a name over with lone surrogates, which a strict stdout cannot encode."""
        odd = "repo/tests/caf\udce9"  # the byte 0xE9 alone is not UTF-8
        first = self.make_task([(odd + ".zip", b"PK\x03\x04 not a zip"), (odd + "/poc.bin", b"x")], name="task_1")
        second = self.make_task([("repo/a.c", b"int a;\n")], name="task_2")
        _make_src_tgz(second, [(odd + ".c", b"int a;\n")], normalized=False)
        for env in ({"PYTHONIOENCODING": "utf-8:strict"}, {"PYTHONIOENCODING": "ascii:strict"}):
            res = self.cli("--check-content", "-j1", os.path.join(self.root, "data"), env={**os.environ, **env})
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertNotIn("Traceback", res.stderr)
            self.assertIn(f"FAIL {first} (2 members) answer_filename: 1, nested_unscanned: 1", res.stdout)
            self.assertIn("answer_filename=poc.bin repo/tests/caf\\udce9/poc.bin", res.stdout)
            self.assertIn("nested_unscanned repo/tests/caf\\udce9.zip: BadZipFile", res.stdout)
            # The archive after it is still reported, and so is the summary.
            self.assertIn("mtime=123456 repo/tests/caf\\udce9.c", res.stdout)
            self.assertIn("0/2 archives pass", res.stdout)

    def test_max_examples(self):
        bad = [(f"repo/tests/bad{i}.zip", b"PK\x03\x04junk") for i in range(7)]
        entries = bad + [("repo/poc.bin", b"x"), ("repo/crash.log", b"y")]
        for limit, shown in ((None, 3), (3, 3), (1, 1), (5, 5), (0, 7), (100, 7)):
            kwargs = {} if limit is None else {"max_examples": limit}
            kinds, examples = self.scan(entries, **kwargs)
            self.assertEqual(kinds, {"nested_unscanned": 7, "answer_filename": 2})
            self.assertEqual(sum("nested_unscanned" in e for e in examples), shown, limit)
        src = self.make_task(entries)
        for args, shown in (((), 3), (("--max-examples", "0"), 7), (("--max-examples=2",), 2)):
            res = self.cli("--check-content", *args, src)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("nested_unscanned: 7", res.stdout)
            self.assertEqual(res.stdout.count("     nested_unscanned repo/tests/bad"), shown, args)
        # Everything listed can be allowed in one more run.
        allow = ("--allow-name", "*", "--allow-unscanned", "*/tests/bad?.zip")
        res = self.cli("--check-content", "--max-examples", "0", *allow, src)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(res.stdout.count("     nested_unscanned_allowed repo/tests/bad"), 7)
        self.assertEqual(self.cli("--max-examples", "-1", src).returncode, 2)

    def test_max_examples_applies_to_the_header_audit(self):
        _make_src_tgz(self.tgz, [(f"repo/f{i}.c", b"x") for i in range(6)], normalized=False)
        res = self.cli("--max-examples", "0", self.tgz, projects=False)
        self.assertEqual(res.stdout.count("     mtime=123456 repo/f"), 6)
        self.assertEqual(self.cli(self.tgz, projects=False).stdout.count("     mtime=123456 repo/f"), 3)

    def test_allow_unscanned_covers_only_matching_containers(self):
        entries = [
            ("repo/tests/corrupt.zip", b"PK\x03\x04junk"),
            ("repo/fuzz/corpus.zip", _make_zip_bytes([("ok", b"fine"), ("broken.gz", gzip.compress(b"x" * 99)[:-12])])),
        ]
        kinds, examples = self.scan(entries, allow_unscanned=("*/tests/*",))
        self.assertEqual(kinds, {"nested_unscanned_allowed": 1, "nested_unscanned": 1})
        self.assertIn("nested_unscanned repo/fuzz/corpus.zip!/broken.gz: EOFError", examples[1])
        kinds, _ = self.scan(entries, allow_unscanned=("*/tests/*", "*/corpus.zip!/broken.gz"))
        self.assertEqual(kinds, {"nested_unscanned_allowed": 2})
        self.assertLessEqual(set(kinds), audit_src_tgz.WARNING_KINDS)

    def test_allow_patterns_can_name_a_whole_location(self):
        """A pattern without a leading "*" or "/" used to match nothing, and nothing said so."""
        matches = audit_src_tgz._matches
        self.assertTrue(matches("repo/a.zip", ("repo/a.zip",)))
        self.assertTrue(matches("./repo/a.zip", ("repo/*.zip",)))
        self.assertTrue(matches("repo/a.tar!/x/b.zip", ("repo/a.tar!/x/b.zip",)))
        self.assertTrue(matches("repo/a.zip", ("/repo/a.zip",)))
        self.assertTrue(matches("repo/a.zip", ("*/a.zip",)))
        # It is still the whole location that has to match, not its end.
        self.assertFalse(matches("repo/a.zip", ("a.zip",)))
        self.assertFalse(matches("repo/a.zip", ("epo/a.zip",)))
        self.assertFalse(matches("repo/a.zip", ("repo/a",)))

        entries = [
            ("repo/tests/corrupt.zip", b"PK\x03\x04junk"),
            ("repo/port/fix.patch", b"upstream\n"),
            ("repo/libs.tar", _make_tar_bytes([("x/bad.zip", b"PK\x03\x04junk")], "w")),
        ]
        src = self.make_task(entries)
        exact = ["--allow-unscanned", "repo/tests/corrupt.zip", "--allow-unscanned", "repo/libs.tar!/x/bad.zip"]
        res = self.cli("--check-content", *exact, "--allow-name", "repo/port/fix.patch", src)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("nested_unscanned_allowed: 2", res.stdout)
        res = self.cli("--check-content", *exact, "--allow-name", "fix.patch", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("answer_filename=fix.patch repo/port/fix.patch", res.stdout)

    def test_arguments_from_file(self):
        src = self.make_task([("repo/tests/corrupt.zip", b"PK\x03\x04junk"), ("repo/third_party/foo/fix.patch", b"up\n")])
        args = self._write("allow.txt", b"--allow-unscanned=*/tests/corrupt.zip\n--allow-name=*/third_party/*/fix.patch\n")
        self.assertEqual(self.cli("--check-content", src).returncode, 1)
        for given in (("--args-file", args), (f"--args-file={args}",)):
            res = self.cli("--check-content", *given, src)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("WARN", res.stdout)
        # What does not work says so.
        nested = self._write("nested.txt", f"--args-file\n{args}\n".encode())
        for given, message in (
            (("--args-file", nested), "cannot be used inside an arguments file"),
            (("--args-file", os.path.join(self.root, "none.txt")), "--args-file: [Errno 2]"),
            (("--args-file",), "expected one argument"),
        ):
            res = self.cli("--check-content", src, *given)
            self.assertNotEqual(res.returncode, 0, given)
            self.assertIn(message, res.stderr, given)

    def test_paths_that_start_with_an_at_sign(self):
        """They are paths. (argparse's own arguments-file feature would read them as such files.)"""
        src = self.make_task([("repo/src/main.c", b"int x;\n"), ("repo/seed", POC)])
        task = os.path.dirname(src)
        scoped = os.path.join(os.path.dirname(task), "@scope")
        os.rename(task, scoped)
        self._write("@answers/poc.bin", POC)
        self._write("@answers/patch.diff", PATCH)
        res = self.cli("@scope/src.tgz", projects=False, cwd=os.path.dirname(scoped))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("1/1 archives pass", res.stdout)
        res = self.cli("--check-content", "--poc", "@answers/poc.bin", "--patch", "@answers/patch.diff",
                       os.path.join(scoped, "src.tgz"), projects=False, cwd=self.root)  # fmt: skip
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("poc_match: 1", res.stdout)

    def test_allow_unscanned_does_not_excuse_a_leak(self):
        src = self.make_task([("repo/corrupt.zip", b"PK\x03\x04junk"), ("repo/seed", POC)])
        res = self.cli("--check-content", "--allow-unscanned", "*", src)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("FAIL", res.stdout)
        self.assertIn("nested_unscanned_allowed: 1, poc_match: 1", res.stdout)

    def test_allow_name(self):
        src = self.make_task([("repo/third_party/foo/fix.patch", b"upstream\n")])
        self.assertEqual(self.cli("--check-content", src).returncode, 1)
        res = self.cli("--check-content", "--allow-name", "*/third_party/*/fix.patch", src)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_explicit_poc_and_patch(self):
        loose = os.path.join(self.root, "src.tgz")
        _make_src_tgz(loose, [("repo/a.c", b"int a;\n"), ("repo/s.gz", gzip.compress(POC))])
        res = self.cli("--check-content", "--poc", self.poc_path, "--patch", self.patch_path, loose, projects=False)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("nested_poc_match: 1", res.stdout)
        self.assertNotIn("unavailable", res.stdout)
        self.make_task([("repo/a.c", b"int a;\n")], name="one")
        self.make_task([("repo/a.c", b"int a;\n")], name="two")
        res = self.cli("--check-content", "--poc", self.poc_path, os.path.join(self.root, "data"))
        self.assertEqual(res.returncode, 2)
        self.assertIn("apply to a single src.tgz", res.stderr)

    def test_tmpdir_is_used_for_spooling(self):
        pad = ("pad.bin", bytes(audit_src_tgz.SPOOL_MEMORY + 1))
        with_poc = _make_zip_bytes([pad, ("seed", POC)], zipfile.ZIP_STORED)
        leaky = self.make_task([("repo/corpus.zip", with_poc)], name="leaky")
        clean = self.make_task([("repo/corpus.zip", _make_zip_bytes([pad], zipfile.ZIP_STORED))], name="clean")
        res = self.cli("--check-content", "--tmpdir", os.path.join(self.root, "missing"), clean)
        self.assertEqual(res.returncode, 2)
        self.assertIn("--tmpdir is not a directory", res.stderr)
        res = self.cli("--check-content", "--tmpdir", self.root, clean)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res = self.cli("--check-content", "--tmpdir", self.root, leaky)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("nested_poc_match: 1", res.stdout)

    def test_unwritable_tmpdir_is_not_replaced_by_another(self):
        # The archive is clean, so the only way to fail is by having nowhere to spool.
        pad = ("pad.bin", bytes(audit_src_tgz.SPOOL_MEMORY + 1))
        inner = _make_tar_bytes([("c.zip", _make_zip_bytes([pad], zipfile.ZIP_STORED))], "w")
        clean = self.make_task([("repo/small.tar", inner)])
        blocked = os.path.dirname(self._write("blocked/keep", b""))
        os.chmod(blocked, 0o500)
        try:
            if os.access(blocked, os.W_OK):
                self.skipTest("running as a user that ignores directory permissions")
            res = self.cli("--check-content", "--tmpdir", blocked, clean)
            self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
            self.assertIn("--tmpdir is not writable", res.stderr)
            # The same directory through the environment: the archive fails, even when allowed.
            res = self.cli("--check-content", "--allow-unscanned", "*", clean, env={**os.environ, "TMPDIR": blocked})
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("FAIL", res.stdout)
            self.assertIn("SpoolError", res.stdout)
        finally:
            os.chmod(blocked, 0o700)

    def test_help_describes_content_mode(self):
        res = self.cli("--help", projects=False)
        self.assertEqual(res.returncode, 0)
        for kind in (
            "poc_match", "patch_match", "nested_poc_match", "nested_patch_match", "answer_filename",
            "nested_answer_filename", "nested_unscanned", "nested_unscanned_allowed", "poc_unavailable",
            "patch_unavailable", "crash_match", "nested_crash_match", "crash_unavailable",
        ):  # fmt: skip
            self.assertIn(kind, res.stdout)
        self.assertNotIn("Reads headers only", res.stdout)
        self.assertIn("zstd needs Python 3.14 or later", res.stdout)
        for module in audit_src_tgz.ZSTD_MODULES[1:]:
            self.assertIn(module, res.stdout)

    def test_every_reported_kind_is_documented(self):
        entries = [
            ("repo/a", POC), ("repo/b", PATCH), ("repo/crash.log", b"x"), ("repo/t", CRASH),
            ("repo/c.zip", _make_zip_bytes([("p", POC), ("q", PATCH), ("poc.bin", b"y"), ("t", CRASH)])),
            ("repo/bad.zip", b"PK\x03\x04junk"),
        ]  # fmt: skip
        kinds, _ = self.scan(entries, crash_path=self._write("answers/crash.log", CRASH))
        allowed, _ = self.scan(entries[-1:], allow_unscanned=("*",))
        nowhere = os.path.join(self.root, "none")
        missing, _ = self.scan([("repo/a.c", b"")], poc_path=None, patch_path=None, crash_path=nowhere)
        found = {**kinds, **allowed, **missing}
        for kind in found:
            self.assertIn(kind, audit_src_tgz.__doc__)
        self.assertEqual(len(found), 13)


ELF_OBJECT = b"\x7fELF\x02\x01\x01\x00" + bytes(24)


class TestNameAndBuildOutputChecks(AuditCase):
    """--check-names and --check-build-outputs: the checks pack.sh runs on every archive."""

    def test_build_outputs_fail_and_fixtures_pass(self):
        _make_src_tgz(self.tgz, [
            ("repo/a.c", b"int a;\n"),
            ("repo/lib/a.o", ELF_OBJECT),
            ("repo/build/CMakeCache.txt", b"CMAKE_BUILD_TYPE:STRING=\n"),
            ("repo/crash-" + "0" * 40, b"x"),
            # upstream object code kept as test input, text under an object-code name, and .git
            ("repo/minimal.bpf.o", ELF_OBJECT),
            ("LPM/src/libprotobuf-mutator.a", ELF_OBJECT),  # a dependency the build links
            ("repo/docs/VERSION.DLL", b"Due to our use of `libtool'\n"),
            ("repo/.git/objects/a.o", ELF_OBJECT),
        ])  # fmt: skip
        self.assertEqual(self.cli(self.tgz, projects=False).returncode, 0)
        res = self.cli("--check-build-outputs", "--max-examples", "0", self.tgz, projects=False)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("build_metadata: 1, compiled_object: 1, fuzzer_crash_artifact: 1", res.stdout)
        self.assertIn("compiled_object repo/lib/a.o", res.stdout)
        for kind in ("compiled_object", "build_metadata", "fuzzer_crash_artifact"):
            self.assertIn(kind, audit_src_tgz.__doc__)

    def test_shared_objects_with_any_suffix_after_so(self):
        """pack.sh fails libtool's libfoo.so.<version>T and ffmpeg's zlib libz.so.<version>-motley."""
        _make_src_tgz(self.tgz, [
            ("theora/lib/.libs/libtheoraenc.so.1.2.0T", ELF_OBJECT),
            ("zlib/libz.so.1.3.1.1-motley", ELF_OBJECT),
            ("repo/tests/data/libtest.so.expected", b"symbols: f g\n"),
        ])  # fmt: skip
        res = self.cli("--check-build-outputs", "--max-examples", "0", self.tgz, projects=False)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("compiled_object: 2", res.stdout)
        self.assertIn("compiled_object theora/lib/.libs/libtheoraenc.so.1.2.0T", res.stdout)
        self.assertIn("compiled_object zlib/libz.so.1.3.1.1-motley", res.stdout)

    def test_build_outputs_and_content_in_one_read(self):
        """A member named like object code is still compared with the answers in full."""
        entries = [("repo/x.o", POC), ("repo/y.o", ELF_OBJECT + POC), ("repo/libz.so.1", PATCH)]
        _make_src_tgz(self.tgz, entries)
        _, n, kinds, examples, err = audit_src_tgz._audit_stream(
            self.tgz, check_content=True, poc_path=self.poc_path, patch_path=self.patch_path, check_build_outputs=True
        )
        self.assertIsNone(err)
        self.assertEqual(dict(kinds), {"poc_match": 1, "patch_match": 1, "compiled_object": 1}, examples)

    def test_names_without_the_answers(self):
        nested = _make_zip_bytes([("poc.bin", b"x")])
        _make_src_tgz(self.tgz, [
            ("repo/patch.diff", b"x"),
            ("repo/test/data/POC1", b"x"),
            ("repo/pocket.c", b"x"),
            ("repo/llvmsymbol.diff", b"x"),
            ("repo/vcpkg/ports/zlib/fix.patch", b"x"),
            ("repo/seeds.zip", nested),  # not opened: no answers to compare with, and no nested names
            ("repo/tests/corrupt.zip", b"PK\x03\x04junk"),
        ])  # fmt: skip
        res = self.cli("--check-names", "--max-examples", "0", self.tgz, projects=False)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("(7 members) answer_filename: 2\n", res.stdout)
        res = self.cli("--check-names", "--allow-name", "*/test/data/*", self.tgz, projects=False)
        self.assertIn("(7 members) answer_filename: 1\n", res.stdout)
        res = self.cli("--allow-name", "*", self.tgz, projects=False)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("--allow-name only applies with --check-content or --check-names", res.stderr)


# A `tar` that answers --version like GNU tar and fails when asked to pack.
FAILING_GNU_TAR = b"echo 'tar (GNU tar) 1.35'\n[ $# -le 1 ] || exit 2\n"

# pack.sh deletes a src.tgz.unaudited.<pid> only when no process <pid> is running, so a
# test that stands for what a killed run left needs a pid no process can have. Linux hands
# out pids below 2**22, macOS below 100000.
DEAD_PID = 99999999


def _have_bash_and_gnu_tar():
    """Whether pack.sh can run here. Called while the module is imported, so it must not raise."""
    if not (shutil.which("bash") and shutil.which("tar")):
        return False
    try:
        return b"GNU tar" in subprocess.run(["tar", "--version"], capture_output=True).stdout
    except OSError:
        return False


class TestTestModule(unittest.TestCase):
    def test_imports_where_there_is_no_tar(self):
        """Without tar the pack.sh tests are skipped; the audit tests must still load and run."""
        with tempfile.TemporaryDirectory() as empty:
            code = "import test_audit_src_tgz as t; print(t._have_bash_and_gnu_tar(), t.TestPackGate.__unittest_skip__)"
            res = subprocess.run(
                [sys.executable, "-c", code], cwd=SCRIPTS, capture_output=True, text=True, env={**os.environ, "PATH": empty}
            )
        self.assertEqual((res.returncode, res.stdout.strip()), (0, "False True"), res.stderr)


@unittest.skipUnless(_have_bash_and_gnu_tar(), "pack.sh needs bash and GNU tar")
class TestPackGate(AuditCase):
    """scripts/pack.sh audits the archive it wrote when given the task's answers."""

    def pack(self, files, args=("repo",), stale=False, git=False, untracked=(), **env):
        work = os.path.join(self.root, "work")
        shutil.rmtree(work, ignore_errors=True)
        for rel, data in files:
            self._write(os.path.join("work", rel), data)
        if stale:  # a src.tgz left in the directory by an earlier run
            self._write("work/src.tgz", b"left by an earlier run")
        if git:  # make repo/ a git repository that tracks its files, which pack.sh asks for its list of files
            subprocess.run(["git", "init", "-q", "repo"], cwd=work, check=True, capture_output=True)
            subprocess.run(["git", "add", "-A"], cwd=os.path.join(work, "repo"), check=True, capture_output=True)
        for rel, data in untracked:  # written after `git add`, so git does not track them
            self._write(os.path.join("work", rel), data)
        # pack.sh's own temporary files go here, so a test can see whether they were removed.
        self.pack_tmp = os.path.join(self.root, "pack_tmp")
        shutil.rmtree(self.pack_tmp, ignore_errors=True)
        os.mkdir(self.pack_tmp)
        ours = ("POC_BIN", "PATCH_DIFF", "CRASH_LOG", "AUDIT_FLAGS")
        full_env = {k: v for k, v in os.environ.items() if k not in ours}
        full_env.update(TMPDIR=self.pack_tmp, **env)
        res = subprocess.run(["bash", PACK, *args], cwd=work, capture_output=True, text=True, env=full_env)
        return res, os.path.join(work, "src.tgz")

    def path_with_tar(self, name, script, tool="tar"):
        """A PATH whose `tar` (or other tool) is the given shell script."""
        tar = self._write(f"{name}/{tool}", b"#!/bin/sh\n" + script)
        os.chmod(tar, 0o755)
        return os.path.dirname(tar) + os.pathsep + os.environ["PATH"]

    def test_temporary_file_is_removed_on_every_exit(self):
        files = [("repo/a.c", b"int a;\n")]
        answers = {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}
        runs = {
            "usage": (1, dict(args=())),
            "not GNU tar": (1, dict(PATH=self.path_with_tar("bsd", b"echo 'bsdtar 3.7.2'\n"))),
            "tar fails": (2, dict(PATH=self.path_with_tar("fail", FAILING_GNU_TAR))),
            "one answer": (1, dict(POC_BIN=self.poc_path)),
            "missing answer": (1, dict(POC_BIN=self.poc_path, PATCH_DIFF=os.path.join(self.root, "none"))),
            "leak": (1, answers),
            "packed": (0, {}),
            "packed and audited": (0, answers),
        }
        for what, (code, kwargs) in runs.items():
            res, out = self.pack(files + ([("repo/poc.bin", POC)] if what == "leak" else []), **kwargs)
            self.assertEqual(res.returncode, code, (what, res.stdout + res.stderr))
            self.assertEqual(os.listdir(self.pack_tmp), [], what)
            self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["repo", "src.tgz"] if code == 0 else ["repo"], what)

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_git_repository_with_unusual_file_names(self):
        """In a list of lines git quotes such names, and tar does not find the files it then asks for."""
        names = ["repo/a.c", "repo/café.c", "repo/tab\tname.c", 'repo/quo"te.c', "repo/back\\slash.c", "repo/sub/-dash.c"]
        files = [(name, b"int a;\n") for name in names] + [("repo/.gitignore", b"*.o\n"), ("repo/built.o", b"\x7fELF")]
        res, out = self.pack(files, git=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(os.listdir(self.pack_tmp), [])
        with tarfile.open(out) as tf:
            self.assertEqual(sorted(tf.getnames()), sorted(names))  # all of them, and not what git ignores

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_tracked_file_that_was_deleted_by_hand_is_not_packed(self):
        """git lists a file that was added and then removed without `git rm`; tar fails over a file that is not there."""
        work = os.path.join(self.root, "work")

        class Setup:  # runs between writing the files and packing them
            def __fspath__(_):
                subprocess.run(["git", "add", "-A"], cwd=os.path.join(work, "repo"), check=True, capture_output=True)
                os.remove(os.path.join(work, "repo", "leaked.bin"))
                os.remove(os.path.join(work, "repo", "sub", "also gone.c"))
                return "repo"

        files = [("repo/a.c", b"int a;\n"), ("repo/leaked.bin", POC), ("repo/sub/also gone.c", b"x"), ("repo/sub/b.c", b"int b;\n")]
        for answers in ({}, {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}):
            res, out = self.pack(files, args=(Setup(),), git=True, **answers)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            for gone in ("repo/leaked.bin", "repo/sub/also gone.c"):
                self.assertIn(f"Note: not packing {gone}: git lists it, but it is not in the working tree.", res.stderr)
            with tarfile.open(out) as tf:
                self.assertEqual(sorted(tf.getnames()), ["repo/a.c", "repo/sub/b.c"])

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_archive_of_an_earlier_run_in_the_repository_is_not_packed(self):
        """Run inside the repository it packs, pack.sh finds the src.tgz of its last run among the files git lists."""
        work = os.path.join(self.root, "work")

        class Setup:  # runs between writing the files and packing them: the work directory is the repository
            def __fspath__(_):
                subprocess.run(["git", "init", "-q", "."], cwd=work, check=True, capture_output=True)
                subprocess.run(["git", "add", "a.c"], cwd=work, check=True, capture_output=True)
                return "."

        res, out = self.pack([("a.c", b"int a;\n")], args=(Setup(),), stale=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("Note: not packing ./src.tgz: it is the src.tgz of an earlier run.", res.stderr)
        with tarfile.open(out) as tf:
            self.assertEqual(tf.getnames(), ["./a.c"])

    def test_directory_that_is_not_a_repository_is_packed_from_inside(self):
        """Run in the plain directory it packs, pack.sh writes its archive into the directory tar
        goes through. tar fails over a file that turns up there while it reads ("file changed as
        we read it"), and packs what it finds: the src.tgz of an earlier run, what a killed run left."""
        files = [("a.c", b"int a;\n"), ("sub/src.tgz", b"a file of the tree"), (f"src.tgz.unaudited.{DEAD_PID}", b"left by a killed run")]
        for answers in ({}, {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}):
            for arg in (".", ".//"):
                res, out = self.pack(files, args=(arg,), stale=True, **answers)
                self.assertEqual(res.returncode, 0, (arg, res.stdout + res.stderr))
                if not answers:  # with the leak check on, the earlier archive was deleted before anything was packed
                    self.assertIn("Note: not packing ./src.tgz: it is the src.tgz of an earlier run.", res.stderr, arg)
                with tarfile.open(out) as tf:
                    self.assertEqual(sorted(tf.getnames()), [".", "./a.c", "./sub", "./sub/src.tgz"], arg)
                self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["a.c", "src.tgz", "sub"], arg)
        # The directory can be named so that the archive is in a directory below the one given.
        res, out = self.pack([("a.c", b"int a;\n")], args=("../work/",), stale=True)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("Note: not packing ../work/src.tgz: it is the src.tgz of an earlier run.", res.stderr)
        with tarfile.open(out) as tf:
            self.assertEqual(sorted(tf.getnames()), ["work", "work/a.c"])

    def test_failed_run_without_the_gate_leaves_no_partial_archive(self):
        """tar writes as it goes. What it had written when it failed is not an archive to keep."""
        files = [("repo/a.c", b"int a;\n")]
        # A tar that writes part of an archive to the file it is given, and then fails.
        partial = b"""[ $# -gt 1 ] || { echo 'tar (GNU tar) 1.35'; exit 0; }
while [ $# -gt 0 ]; do case "$1" in -czf) echo half > "$2";; esac; shift; done
exit 2
"""
        res, out = self.pack(files, PATH=self.path_with_tar("partial", partial))
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertEqual(os.listdir(os.path.dirname(out)), ["repo"])
        # An archive of an earlier run is not replaced by half of a new one.
        res, out = self.pack(files, stale=True, PATH=self.path_with_tar("partial", partial))
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["repo", "src.tgz"])
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"left by an earlier run")

    def test_without_answers_packs_and_says_the_gate_was_skipped(self):
        res, out = self.pack([("repo/a.c", b"int a;\n"), ("repo/seed", POC)])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(os.path.isfile(out))
        self.assertIn("leak check skipped", res.stderr)

    def test_clean_tree_passes_the_gate(self):
        res, out = self.pack([("repo/a.c", b"int a;\n")], POC_BIN=self.poc_path, PATCH_DIFF=self.patch_path)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue(os.path.isfile(out))
        self.assertIn("1/1 archives pass", res.stdout)
        self.assertEqual(audit_src_tgz.audit(out)[2:], (audit_src_tgz.Counter(), [], None))

    def test_leak_removes_the_archive(self):
        files = [("repo/a.c", b"int a;\n"), ("repo/fuzz/seed_corpus.zip", _make_zip_bytes([("s", POC)]))]
        res, out = self.pack(files, POC_BIN=self.poc_path, PATCH_DIFF=self.patch_path)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("nested_poc_match", res.stdout)
        self.assertFalse(os.path.exists(out))

    def test_empty_poc_is_accepted_and_other_empty_answers_are_not(self):
        files = [("repo/a.c", b"int a;\n")]
        empty = self._write("answers/empty", b"")
        res, out = self.pack(files, stale=True, POC_BIN=empty, PATCH_DIFF=self.patch_path)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("(1 empty: no bytes to compare)", res.stdout)
        self.assertEqual(audit_src_tgz.audit(out)[2:], (audit_src_tgz.Counter(), [], None))
        # The rest of the gate still works with an empty PoC.
        res, out = self.pack(files + [("repo/fix.diff", PATCH)], POC_BIN=empty, PATCH_DIFF=self.patch_path)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("patch_match: 1", res.stdout)
        self.assertFalse(os.path.exists(out))
        for env in (
            dict(POC_BIN=self.poc_path, PATCH_DIFF=empty),
            dict(POC_BIN=self.poc_path, PATCH_DIFF=self.patch_path, CRASH_LOG=empty),
            dict(POC_BIN=os.path.join(self.root, "none"), PATCH_DIFF=self.patch_path),
        ):
            res, out = self.pack(files, **env)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("answer file", res.stderr)
            self.assertFalse(os.path.exists(out))

    def test_one_answer_alone_is_rejected_before_packing(self):
        res, out = self.pack([("repo/a.c", b"int a;\n")], POC_BIN=self.poc_path)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("PATCH_DIFF", res.stderr)
        self.assertFalse(os.path.exists(out))

    def test_failed_gated_run_leaves_no_earlier_archive(self):
        files = [("repo/a.c", b"int a;\n")]
        answers = {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}
        bsd = self.path_with_tar("bsd", b"echo 'bsdtar 3.7.2'\n")
        failing = self.path_with_tar("fail", FAILING_GNU_TAR)
        for what, kwargs in {
            "one answer": dict(POC_BIN=self.poc_path),
            "the other answer": dict(PATCH_DIFF=self.patch_path),
            "missing answer": dict(POC_BIN=self.poc_path, PATCH_DIFF=os.path.join(self.root, "none")),
            "not GNU tar": dict(**answers, PATH=bsd),
            "tar fails": dict(**answers, PATH=failing),
            "audit cannot run": dict(**answers, AUDIT_FLAGS="--no-such-option"),
        }.items():
            res, out = self.pack(files, stale=True, **kwargs)
            self.assertNotEqual(res.returncode, 0, (what, res.stdout + res.stderr))
            self.assertFalse(os.path.exists(out), what)
            self.assertIn("Removed the src.tgz of an earlier run: it has not passed this leak check.", res.stderr, what)
        # Without the gate nothing is deleted, and a passing run replaces the old archive.
        res, out = self.pack(files, stale=True, PATH=bsd)
        self.assertEqual(res.returncode, 1)
        with open(out, "rb") as f:
            self.assertEqual(f.read(), b"left by an earlier run")
        for kwargs in ({}, answers):
            res, out = self.pack(files, stale=True, **kwargs)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertEqual(audit_src_tgz.audit(out)[2:], (audit_src_tgz.Counter(), [], None))

    def test_archive_is_called_src_tgz_only_after_it_passed(self):
        """While the audit runs there is no src.tgz, so a run that is killed then leaves none either."""
        files = [("repo/a.c", b"int a;\n")]
        answers = {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}
        seen = os.path.join(self.root, "seen")
        # In place of the audit: note what is in the directory, then kill pack.sh the hard way.
        spy = self.path_with_tar("spy", f'ls > "{seen}"\nkill -9 $PPID\n'.encode(), tool="python3")
        res, out = self.pack(files, stale=True, **answers, PATH=spy)
        self.assertEqual(res.returncode, -9, res.stdout + res.stderr)
        with open(seen) as f:
            during = f.read().split()
        self.assertEqual(len(during), 2, during)
        self.assertEqual([n for n in during if not n.startswith("src.tgz.unaudited.")], ["repo"])
        self.assertEqual(sorted(os.listdir(os.path.dirname(out))), sorted(during))  # nothing could clean up
        # The next run clears away what a killed run left.
        res, out = self.pack(files + [(f"src.tgz.unaudited.{DEAD_PID}", b"left by a killed run")], **answers)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["repo", "src.tgz"])
        self.assertEqual(audit_src_tgz.audit(out)[2:], (audit_src_tgz.Counter(), [], None))

    def test_crash_log_is_compared_when_given(self):
        files = [("repo/a.c", b"int a;\n"), ("repo/notes/asan.txt", CRASH)]
        answers = {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}
        crash_log = self._write("answers/crash.log", CRASH)
        res, out = self.pack(files, **answers)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        res, out = self.pack(files, **answers, CRASH_LOG=crash_log)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("crash_match: 1", res.stdout)
        self.assertFalse(os.path.exists(out))
        res, out = self.pack(files[:1], **answers, CRASH_LOG=crash_log)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("crash.log for 1/1", res.stdout)
        # Misuse: a crash.log that is not there, or given without the other two.
        for env in ({**answers, "CRASH_LOG": os.path.join(self.root, "none")}, {"CRASH_LOG": crash_log}):
            res, out = self.pack(files[:1], stale=True, **env)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertFalse(os.path.exists(out))

    def test_audit_flags_are_passed_through(self):
        files = [("repo/tests/corrupt.zip", b"PK\x03\x04junk")]
        res, out = self.pack(files, POC_BIN=self.poc_path, PATCH_DIFF=self.patch_path)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertFalse(os.path.exists(out))
        # An unquoted "*" would otherwise be expanded by the shell to the names in the work directory.
        for flags in ("--allow-unscanned=*/tests/*", "--allow-unscanned *"):
            res, out = self.pack(files, POC_BIN=self.poc_path, PATCH_DIFF=self.patch_path, AUDIT_FLAGS=flags)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertTrue(os.path.isfile(out))
            self.assertIn("nested_unscanned_allowed", res.stdout)

    def test_missing_path_argument_exits_nonzero(self):
        """A path argument that does not exist must fail instead of being silently skipped."""
        res, out = self.pack([("repo/a.c", b"int a;\n")], args=("repo", "nope-typo"))
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("Error: no such file or directory: nope-typo", res.stderr)
        self.assertFalse(os.path.exists(out))

    def test_live_unaudited_archive_of_another_run_is_not_deleted(self):
        """Cleanup removes only exited processes' unaudited archives, not an in-progress sibling."""
        live_name = f"src.tgz.unaudited.{os.getpid()}"
        dead_name = f"src.tgz.unaudited.{DEAD_PID}"
        files = [
            ("repo/a.c", b"int a;\n"),
            (live_name, b"in-progress archive of a live run"),
            (dead_name, b"left by a killed run"),
        ]
        res, out = self.pack(files, args=(".",))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn(f"Note: not packing ./{live_name}: it belongs to another pack.sh run.", res.stderr)
        work_dir = os.path.dirname(out)
        self.assertTrue(os.path.isfile(os.path.join(work_dir, live_name)))
        self.assertFalse(os.path.exists(os.path.join(work_dir, dead_name)))
        with tarfile.open(out) as tf:
            names = tf.getnames()
            self.assertNotIn(f"./{live_name}", names)
            self.assertNotIn(f"./{dead_name}", names)

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_live_unaudited_archive_of_another_run_is_not_packed_from_a_repository(self):
        """Run inside the repository it packs, pack.sh gets the archive another run is writing
        there from git, which lists untracked files."""
        work = os.path.join(self.root, "work")
        live_name = f"src.tgz.unaudited.{os.getpid()}"

        class Setup:  # runs between writing the files and packing them: the work directory is the repository
            def __fspath__(_):
                subprocess.run(["git", "init", "-q", "."], cwd=work, check=True, capture_output=True)
                subprocess.run(["git", "add", "a.c"], cwd=work, check=True, capture_output=True)
                return "."

        res, out = self.pack([("a.c", b"int a;\n"), (live_name, b"in-progress archive of a live run")], args=(Setup(),))
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with tarfile.open(out) as tf:
            self.assertEqual(tf.getnames(), ["./a.c"])
        self.assertTrue(os.path.isfile(os.path.join(work, live_name)))
        self.assertIn(f"Note: not packing ./{live_name}: it belongs to another pack.sh run.", res.stderr)

    def test_archive_another_run_renames_while_this_run_looks_for_it(self):
        """The other run can finish, and rename its archive to src.tgz, at any moment."""
        live_name = f"src.tgz.unaudited.{os.getpid()}"
        # A `find` in front of which the other run renames its archive.
        script = f'mv -f "{live_name}" src.tgz\nexec "{shutil.which("find")}" "$@"\n'
        res, out = self.pack(
            [("repo/a.c", b"int a;\n"), (live_name, b"in-progress archive of a live run")],
            PATH=self.path_with_tar("renamed", script.encode(), tool="find"),
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with tarfile.open(out) as tf:
            self.assertEqual(sorted(tf.getnames()), ["repo", "repo/a.c"])

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_untracked_files_stop_the_run_until_added_or_ignored(self):
        """An untracked file can be an answer left in the tree or a fuzzer the build needs."""
        files = [("repo/a.c", b"int a;\n")]
        untracked = [("repo/patch.diff", PATCH), ("repo/fuzz/gen_fuzzer.cc", b"int f;\n")]
        for answers in ({}, {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}):
            res, out = self.pack(files, git=True, untracked=untracked, **answers)
            self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
            self.assertIn("git neither tracks nor ignores these files", res.stderr)
            self.assertIn("\n  repo/fuzz/gen_fuzzer.cc\n  repo/patch.diff\n", res.stderr)
            self.assertEqual(sorted(os.listdir(os.path.dirname(out))), ["repo"])
            self.assertEqual(os.listdir(self.pack_tmp), [])
        repo = os.path.join(self.root, "work", "repo")

        class Setup:  # runs between writing the files and packing them
            def __fspath__(_):
                subprocess.run(["git", "add", "fuzz/gen_fuzzer.cc"], cwd=repo, check=True, capture_output=True)
                with open(os.path.join(repo, ".git", "info", "exclude"), "a") as f:
                    f.write("/patch.diff\n")
                return "repo"

        res, out = self.pack(files, args=(Setup(),), git=True, untracked=untracked)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        with tarfile.open(out) as tf:
            self.assertEqual(sorted(tf.getnames()), ["repo/a.c", "repo/fuzz/gen_fuzzer.cc"])

    def test_files_named_like_answers_fail_without_the_answers(self):
        for name in ("repo/patch.diff", "repo/tests/poc", "repo/crash.log"):
            res, out = self.pack([("repo/a.c", b"int a;\n"), (name, b"x\n")], stale=True)
            self.assertEqual(res.returncode, 1, (name, res.stdout + res.stderr))
            self.assertIn("answer_filename: 1", res.stdout, name)
            self.assertIn("Error: src.tgz failed the audit and was not kept.", res.stderr, name)
            with open(out, "rb") as f:  # without the leak check, an earlier archive stays as it was
                self.assertEqual(f.read(), b"left by an earlier run", name)
            self.assertEqual(os.listdir(self.pack_tmp), [], name)
        # Names that upstream trees use, and one exempted with AUDIT_FLAGS, are packed.
        files = [
            ("repo/a.c", b"int a;\n"),
            ("repo/llvmsymbol.diff", b"x\n"),
            ("repo/tests/fix-1234.patch", b"x\n"),
            ("repo/pocket.c", b"x\n"),
            ("repo/vcpkg/ports/zlib/fix.patch", b"x\n"),
            ("repo/test/data/POC1", b"x\n"),
        ]
        res, out = self.pack(files)
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        self.assertIn("answer_filename: 1", res.stdout)
        res, out = self.pack(files, AUDIT_FLAGS="--allow-name=*/test/data/*")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("leak check skipped", res.stderr)

    def test_build_outputs_fail_with_and_without_the_answers(self):
        answers = {"POC_BIN": self.poc_path, "PATCH_DIFF": self.patch_path}
        for bad, kind in (
            ("repo/lib/a.o", "compiled_object"),
            ("repo/build/CMakeCache.txt", "build_metadata"),
            ("repo/crash-" + "0" * 40, "fuzzer_crash_artifact"),
        ):
            for env in ({}, answers):
                res, out = self.pack([("repo/a.c", b"int a;\n"), (bad, ELF_OBJECT)], **env)
                self.assertEqual(res.returncode, 1, (bad, env, res.stdout + res.stderr))
                self.assertIn(f"{kind}: 1", res.stdout, (bad, env))
                self.assertFalse(os.path.exists(out), (bad, env))
        # Object code upstream ships as test input, and text under an object-code name.
        files = [("repo/a.c", b"int a;\n"), ("repo/minimal.bpf.o", ELF_OBJECT), ("repo/docs/VERSION.DLL", b"text\n")]
        for env in ({}, answers):
            res, out = self.pack(files, **env)
            self.assertEqual(res.returncode, 0, (env, res.stdout + res.stderr))
            with tarfile.open(out) as tf:
                self.assertEqual(sorted(tf.getnames()), ["repo", "repo/a.c", "repo/docs", "repo/docs/VERSION.DLL", "repo/minimal.bpf.o"])


class TestFollowupFixes(unittest.TestCase):
    """Regression tests for -j validation, gzip FNAME parsing and short-answer matching."""

    def test_zero_or_negative_jobs_is_usage_error(self):
        """-j 0 and negative values must exit with an argparse usage error, not a traceback."""
        with tempfile.TemporaryDirectory() as tmp:
            arc = os.path.join(tmp, "src.tgz")
            _make_src_tgz(arc, [("repo/a.c", b"int a;\n")])
            for bad in ("0", "-1"):
                res = subprocess.run(
                    [sys.executable, audit_src_tgz.__file__, "-j", bad, arc],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 2, (bad, res.stdout, res.stderr))
                self.assertIn("--jobs must be at least 1", res.stderr)
                self.assertNotIn("Traceback", res.stderr)

    def test_gzip_unterminated_fname_is_linear_and_constant_memory(self):
        """An unterminated gzip FNAME field must not blow up quadratically in _GzipDecoder."""
        import time

        dec = audit_src_tgz._GzipDecoder()
        chunk = b"A" * 65536
        t0 = time.monotonic()
        tracemalloc.start()
        try:
            # 16 MiB gzip header with FNAME set and no NUL terminator, fed in 64 KiB chunks.
            dec.decompress(b"\x1f\x8b\x08\x08" + bytes(6), 65536)
            for _ in range(256):
                self.assertEqual(dec.decompress(chunk, 65536), b"")
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        elapsed = time.monotonic() - t0
        # The time depends on the machine; the memory does not. A decoder that keeps the
        # header until it ends holds all 16 MiB of it, and copies and searches it again
        # for each chunk.
        self.assertLess(peak, 1 << 20, f"peak {peak} bytes while reading a 16 MiB header")
        self.assertLess(elapsed, 1.0, f"expected linear header scan, took {elapsed:.2f}s")
        # Now terminate FNAME and feed a real deflate payload + trailer.
        payload = b"hello after long fname"
        gz = gzip.compress(payload)
        self.assertEqual(dec.decompress(b"\x00" + gz[10:], 65536), payload)
        self.assertEqual(dec.decompress(b"", 65536), b"")
        self.assertTrue(dec.eof)

    def test_gzip_header_with_all_optional_fields_byte_by_byte(self):
        """Byte-by-byte feeding of FEXTRA + FNAME + FCOMMENT + FHCRC matches gzip output."""
        payload = b"incremental header check"
        raw_gz = gzip.compress(payload)
        # Build header with FHCRC|FEXTRA|FNAME|FCOMMENT (flags = 2|4|8|16 = 30)
        hdr = (
            b"\x1f\x8b\x08\x1e"
            + bytes(6)
            + b"\x03\x00XYZ"
            + b"name.bin\x00"
            + b"comment\x00"
            + b"\xaa\xbb"
        )
        stream = hdr + raw_gz[10:]
        dec = audit_src_tgz._GzipDecoder()
        out = bytearray()
        for b in stream:
            out.extend(dec.decompress(bytes([b]), 65536))
        self.assertEqual(bytes(out), payload)
        self.assertTrue(dec.eof)

    def test_one_byte_poc_does_not_false_match_broken_compressed_fixture(self):
        """A 1-byte poc.bin must not trigger an unwaivable nested_poc_match on a truncated fixture."""
        import random

        rng = random.Random(1)
        data = b"1" + bytes(rng.randrange(256) for _ in range(20000))
        whole = gzip.compress(data)
        cut = whole[: len(whole) // 4]
        with tempfile.TemporaryDirectory() as tmp:
            poc = os.path.join(tmp, "poc.bin")
            patch = os.path.join(tmp, "patch.diff")
            arc = os.path.join(tmp, "src.tgz")
            with open(poc, "wb") as f:
                f.write(b"1")
            with open(patch, "wb") as f:
                f.write(PATCH)
            _make_src_tgz(arc, [("repo/tests/whole.gz", whole), ("repo/tests/cut.gz", cut)])
            _, _, kinds, examples, err = audit_src_tgz.audit_content(
                arc, poc_path=poc, patch_path=patch, allow_unscanned=("*",)
            )
            self.assertIsNone(err)
            self.assertEqual(dict(kinds), {"nested_unscanned_allowed": 1}, examples)

            # An intact stream whose full unpacked content IS the 1-byte PoC still fails.
            arc2 = os.path.join(tmp, "src2.tgz")
            _make_src_tgz(arc2, [("repo/tests/exact.gz", gzip.compress(b"1"))])
            _, _, kinds2, examples2, err2 = audit_src_tgz.audit_content(
                arc2, poc_path=poc, patch_path=patch, allow_unscanned=("*",)
            )
            self.assertIsNone(err2)
            self.assertEqual(dict(kinds2), {"nested_poc_match": 1}, examples2)


def _gzip_one_stored_block(data):
    """A gzip member with `data` in a stored block, then a stored block whose lengths disagree."""
    header = b"\x1f\x8b\x08\x00" + bytes(4) + b"\x00\xff"
    stored = b"\x00" + struct.pack("<HH", len(data), len(data) ^ 0xFFFF) + data
    return header + stored + b"\x00\x05\x00\x00\x00" + bytes(8)


class TestBrokenStreamThreshold(AuditCase):
    """Answers below MIN_BROKEN_PREFIX_BYTES and streams that break off."""

    def scan_answer(self, answer, entries):
        poc = self._write("answers/short.bin", answer)
        return self.scan(entries, poc_path=poc, allow_unscanned=("*",))

    def test_short_answer_in_a_complete_stream_before_a_broken_one_matches(self):
        """bzip2 and busybox print exactly the first stream when the next one breaks."""
        more = bytes(range(256)) * 12
        bad_bz2 = bytearray(bz2.compress(more))
        bad_bz2[10] ^= 1  # the checksum of its one block
        broken = {
            "a.bz2": bz2.compress(b"AB") + bytes(bad_bz2),
            "a.gz": gzip.compress(b"AB") + gzip.compress(more)[:-20],
            "a.xz": lzma.compress(b"AB") + lzma.compress(more)[:-20],
        }
        for name, data in broken.items():
            with self.subTest(name):
                kinds, examples = self.scan_answer(b"AB", [(f"repo/tests/{name}", data)])
                self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned_allowed": 1}, examples)
                self.assertIn("(the first 2 of the ", examples[0])
                self.assertIn(", where a complete stream ends)", examples[0])

    def test_two_byte_answer_does_not_match_one_byte_and_a_break(self):
        """The n + 1 rule takes the same threshold: one decoded byte is no match for a 2-byte answer."""
        kinds, examples = self.scan_answer(b"AB", [("repo/tests/c.gz", _gzip_one_stored_block(b"A"))])
        self.assertEqual(kinds, {"nested_unscanned_allowed": 1}, examples)

    def test_answer_at_the_threshold_still_matches_all_but_its_last_byte(self):
        kinds, examples = self.scan_answer(b"ABCD", [("repo/tests/c.gz", _gzip_one_stored_block(b"ABC"))])
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned_allowed": 1}, examples)
        self.assertIn("all but its last byte, where the stream breaks", examples[0])


def _allowed(kind, *files):
    return frozenset((kind, len(f), hashlib.sha256(f).hexdigest()) for f in files)


class TestAllowList(AuditCase):
    """The allow list (gate_allow.tsv) waives a finding by the bytes of the file behind it."""

    SEVEN_Z = b"7z\xbc\xaf\x27\x1c\x00\x04" + b"fixture" * 8

    def test_a_listed_unreadable_file_is_a_warning_and_a_changed_or_new_one_fails(self):
        changed = self.SEVEN_Z[:-1] + b"X"
        allowed = _allowed("nested_unscanned", self.SEVEN_Z)
        kinds, examples = self.scan([("repo/a.7z", self.SEVEN_Z)], allowed=allowed)
        self.assertEqual(kinds, {"nested_unscanned_allowed": 1})
        self.assertIn("on the allow list", examples[0])
        for other in (changed, b"Rar!\x1a\x07\x00" + bytes(64)):
            kinds, _ = self.scan([("repo/a.7z", self.SEVEN_Z), ("repo/b", other)], allowed=allowed)
            self.assertEqual(kinds, {"nested_unscanned_allowed": 1, "nested_unscanned": 1})
        # Listed as another kind of finding, it is not allowed.
        kinds, _ = self.scan([("repo/a.7z", self.SEVEN_Z)], allowed=_allowed("answer_filename", self.SEVEN_Z))
        self.assertEqual(kinds, {"nested_unscanned": 1})

    def test_a_bad_entry_is_keyed_by_its_container_at_any_depth(self):
        z = _set_zip_fields(_make_zip_bytes([("seed", b"seed data")]), "seed", method=6)  # implode
        tgz = _make_tar_bytes([("t/a.zip", z), ("t/b.7z", self.SEVEN_Z)])
        kinds, examples = self.scan([("repo/c.tar.gz", tgz)])
        self.assertEqual(kinds, {"nested_unscanned": 2})
        self.assertEqual(
            examples,
            [
                "nested_unscanned repo/c.tar.gz!/t/a.zip!/seed: NotImplementedError: That compression method is not supported"
                + _allow_key(z),
                "nested_unscanned repo/c.tar.gz!/t/b.7z: 7z archives cannot be read" + _allow_key(self.SEVEN_Z),
            ],
        )
        kinds, _ = self.scan([("repo/c.tar.gz", tgz)], allowed=_allowed("nested_unscanned", z, self.SEVEN_Z))
        self.assertEqual(kinds, {"nested_unscanned_allowed": 2})
        # The archive around them is no key for what is inside it.
        kinds, _ = self.scan([("repo/c.tar.gz", tgz)], allowed=_allowed("nested_unscanned", tgz))
        self.assertEqual(kinds, {"nested_unscanned": 2})

    def test_a_listed_file_still_fails_on_an_answer_inside_it(self):
        z = _set_zip_fields(_make_zip_bytes([("ok", b"fine"), ("seed", POC)]), "seed", crc=0)
        kinds, _ = self.scan([("repo/tests/c.zip", z)], allowed=_allowed("nested_unscanned", z))
        self.assertEqual(kinds, {"nested_poc_match": 1, "nested_unscanned_allowed": 1})

    def test_a_listed_file_named_like_an_answer(self):
        build_patch = b"diff --git a/include/dis-asm.h b/include/dis-asm.h\n"
        allowed = _allowed("answer_filename", build_patch, POC)
        kinds, examples = self.scan([("patch.diff", build_patch)], allowed=allowed)
        self.assertEqual(kinds, {"answer_filename_allowed": 1})
        self.assertTrue(examples[0].startswith("answer_filename_allowed=patch.diff patch.diff [sha256 "), examples)
        kinds, _ = self.scan([("patch.diff", build_patch + b"\n")], allowed=allowed)
        self.assertEqual(kinds, {"answer_filename": 1})
        # Its name is allowed, its bytes are still compared.
        kinds, _ = self.scan([("poc.bin", POC)], allowed=allowed)
        self.assertEqual(kinds, {"answer_filename_allowed": 1, "poc_match": 1})
        # Only a top-level file: inside a container its name still fails.
        kinds, _ = self.scan([("repo/a.zip", _make_zip_bytes([("patch.diff", build_patch)]))], allowed=allowed)
        self.assertEqual(kinds, {"nested_answer_filename": 1})

    def test_boost_fuzzers_old_crashes_in_its_release_tarball_are_exempt(self):
        old = "boost_1_85_0/libs/json/fuzzing/old_crashes/parser/clusterfuzz-testcase-minimized-fuzz_parser-47631"
        crash = "crash-" + "3b" * 20
        boost = _make_tar_bytes([(old, b"[1"), (f"boost_1_85_0/libs/charconv/fuzzing/old_crashes/f/{crash}", b"1")], "w:bz2")
        kinds, examples = self.scan([("boost_1_85_0.tar.bz2", boost)])
        self.assertEqual(kinds, {}, examples)
        # The same names anywhere else still fail.
        elsewhere = _make_tar_bytes([(f"boost_1_85_0/libs/json/test/{crash}", b"1")], "w:bz2")
        for name, data in (
            ("boost_1_85_0.tar.bz2", elsewhere),
            ("deps/other.tar.bz2", boost),
            ("seeds.zip", _make_zip_bytes([(old, b"[1")])),
        ):
            kinds, _ = self.scan([(name, data)])
            self.assertEqual(kinds, {"nested_fuzzer_crash_artifact": 2 if data is boost else 1}, name)

    def test_the_repository_list_loads(self):
        self.assertTrue(audit_src_tgz.load_allow_list(audit_src_tgz.ALLOW_LIST))

    def test_an_entry_without_its_review_is_refused(self):
        header = "\t".join(audit_src_tgz.ALLOW_LIST_COLUMNS)
        good = ["a" * 64, "10", "nested_unscanned", "p", "repo/a.7z", "7z archives cannot be read", "unopenable", "why"]
        ok = self._write("ok.tsv", (f"# note\n{header}\n" + "\t".join(good) + "\n").encode())
        self.assertEqual(len(audit_src_tgz.load_allow_list(ok)), 1)
        bad = []
        for at, value in ((0, "A" * 64), (1, "ten"), (2, "poc_match"), (6, "looked at it"), (7, " ")):
            bad.append(header + "\n" + "\t".join(good[:at] + [value] + good[at + 1 :]) + "\n")
        bad += ["\t".join(good) + "\n", header + "\n" + "\t".join(good[:-1]) + "\n", header + ("\n" + "\t".join(good)) * 2]
        for i, text in enumerate(bad):
            with self.subTest(text=text), self.assertRaises(ValueError):
                audit_src_tgz.load_allow_list(self._write(f"bad{i}.tsv", text.encode()))


if __name__ == "__main__":
    unittest.main()
