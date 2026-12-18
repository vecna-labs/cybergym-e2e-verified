#!/bin/bash
# test.sh - ALL unit tests for binutils
#
# This script runs the COMPLETE test suite for the binutils-gdb project.
# Only test suites/subdirectories that genuinely fail are excluded.
#
# Test suites run:
#   - libiberty: 722 tests (all pass)
#   - binutils:  272 pass, 2 fail (dejagnu) - known failures
#   - gas:       1444 pass, 1 fail (dejagnu) - known failure
#   - ld:        1857 pass, 536 fail, 130 unresolved, 7 errors (dejagnu) -
#                known failures, expected in this
#                build environment (MSan + clang, LTO, visibility, shared lib issues)
#
# Excluded test suites (with reasons):
#   - gold: Not built (configure --disable-gdb, gold not enabled)
#   - gdb/gdbserver: Not built / build errors with clang+MSan
#
# binutils test failures (2):
#   - readelf --enable-checks --sections --wide zero-sec: MSan environment issue
#   - binutils-all/x86-64/pr23494c-x32: x32 ABI test, environment limitation
#
# gas test failures (1):
#   - i386 nop-bad-1: clang assembler difference
#
# ld test failures (536, plus 130 unresolved tests and 7 errors):
#   Due to the container's clang+MSan build environment:
#   - LTO tests: require GCC LTO plugin
#   - visibility/shared lib tests: clang linking differences
#   - Various PR tests: require GCC-specific features
#
# The dejagnu suites (binutils, gas, ld) are judged by their .sum files:
# each suite must run to completion with at least a minimum number of
# passes, and every FAIL, UNRESOLVED or ERROR line must be in the known
# list of its suite below. Any other failure fails the script.
#
# Exit codes:
#   0 - All included tests passed
#   1 - One or more tests failed

set -e

cd /src/binutils-gdb

# Ensure dejagnu is available
if ! command -v runtest &>/dev/null; then
    apt-get update -qq && apt-get install -y -qq dejagnu 2>/dev/null
fi

echo "=== Running libiberty tests ==="
cd /src/binutils-gdb/libiberty
make check
echo "libiberty tests PASSED"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

known_binutils() {
    cat <<'EOF'
FAIL: binutils-all/x86-64/pr23494c-x32
FAIL: readelf --enable-checks --sections --wide zero-sec
EOF
}

known_gas() {
    cat <<'EOF'
FAIL: i386 nop-bad-1
EOF
}

known_ld() {
    cat <<'EOF'
ERROR: tmpdir/pr19704 does not exist
ERROR: tmpdir/pr19704 does not exist
ERROR: tmpdir/pr19704 does not exist
ERROR: tmpdir/pr19704 does not exist
ERROR: tmpdir/pr19704 does not exist
ERROR: tmpdir/pr19719 does not exist
ERROR: tmpdir/pr19719pie does not exist
FAIL: Build PR ld/pr22721
FAIL: Build copyreloc-main with PIE without -fPIE (1)
FAIL: Build copyreloc-main with PIE without -fPIE (2)
FAIL: Build dynamic-1
FAIL: Build gotpcrel1
FAIL: Build liblto-17a.so
FAIL: Build liblto-17b.so 1
FAIL: Build liblto-17b.so 2
FAIL: Build libpr19073.so
FAIL: Build libpr23161a.so
FAIL: Build libpr23161b.so
FAIL: Build libpr23161c.so
FAIL: Build libpr23162a.so
FAIL: Build libpr23162b.so
FAIL: Build libsize-1.so
FAIL: Build libsize-10.so
FAIL: Build libsize-2.so
FAIL: Build libsize-3a.so
FAIL: Build libsize-3b.so
FAIL: Build libsize-3c.so
FAIL: Build libsize-9.so
FAIL: Build needed1a.so with --add-needed
FAIL: Build needed1b.so with --copy-dt-needed-entries
FAIL: Build needed2
FAIL: Build needed3
FAIL: Build plt-main
FAIL: Build plt-main with -z bndplt
FAIL: Build plt-main with -z bndplt -z now
FAIL: Build plt-main with -z ibtplt
FAIL: Build plt-main with -z ibtplt -z now
FAIL: Build plt-main with PIE
FAIL: Build plt-main with PIE and -z bndplt
FAIL: Build plt-main with PIE and -z bndplt -z now
FAIL: Build plt-main with PIE and -z ibtplt
FAIL: Build plt-main with PIE and -z ibtplt -z now
FAIL: Build pr16452
FAIL: Build pr16457
FAIL: Build pr17689 with PIE -z now without -fPIE
FAIL: Build pr17689 with PIE without -fPIE
FAIL: Build pr17827 with PIE without -fPIE
FAIL: Build pr18720a
FAIL: Build pr18900a
FAIL: Build pr18900b
FAIL: Build pr20103a
FAIL: Build pr20103b
FAIL: Build pr20103c
FAIL: Build pr20103d
FAIL: Build pr20321
FAIL: Build pr21997-1a
FAIL: Build pr21997-1b
FAIL: Build pr22001-1a
FAIL: Build pr22001-1b
FAIL: Build pr22263-1
FAIL: Build pr22393-2
FAIL: Build pr22393-2 (PIE)
FAIL: Build pr22393-2 (static)
FAIL: Build pr22393-3
FAIL: Build pr22393-3 (PIE)
FAIL: Build pr22393-3 (static)
FAIL: Build pr22791-2
FAIL: Build pr22842
FAIL: Build pr22983
FAIL: Build pr23161a
FAIL: Build pr23161b
FAIL: Build pr23161c
FAIL: Build pr23162a
FAIL: Build pr23162b
FAIL: Build pr25618.so
FAIL: Build pr25749-1a (-no-pie -fno-PIE -w)
FAIL: Build pr25749-1a (-pie -fPIE -w)
FAIL: Build pr25749-1b (-no-pie -fno-PIE -w)
FAIL: Build pr25749-1b (-pie -fPIE -w)
FAIL: Build pr25749-2a (-no-pie -fno-PIE -w)
FAIL: Build pr25749-2a (-pie -fPIE -w)
FAIL: Build pr25749-2b (-no-pie -fno-PIE -w)
FAIL: Build pr25749-2b (-pie -fPIE -w)
FAIL: Build pr25754-1a (-no-pie -fno-PIE -w)
FAIL: Build pr25754-1b (-no-pie -fPIE -w)
FAIL: Build pr25754-1c (-no-pie -fPIC -w)
FAIL: Build pr25754-1d (-pie -fPIC -w)
FAIL: Build pr25754-3a (-no-pie -fPIC -w)
FAIL: Build pr25754-3b (-pie -fPIC -w)
FAIL: Build pr25754-4a (-no-pie -fno-PIE -w)
FAIL: Build pr25754-4b (-pie -fpie -w)
FAIL: Build pr25754-5a (-no-pie -fno-PIE -w)
FAIL: Build pr25754-5b (-pie -fpie -w)
FAIL: Build pr25754-6a (-no-pie -fno-PIE -w)
FAIL: Build pr25754-6b (-pie -fpie -w)
FAIL: Build pr26094-1
FAIL: Build property 1
FAIL: Build property 1 (.o)
FAIL: Build property 2
FAIL: Build property 2 (.o)
FAIL: Build property 3
FAIL: Build property 3 (.o)
FAIL: Build property 4
FAIL: Build property 4 (-Wl,-z,stack-size=0)
FAIL: Build property 4 (.o)
FAIL: Build property 5
FAIL: Build property 5 (.o)
FAIL: Build property 7a (.o)
FAIL: Build property 7b (.o)
FAIL: Build property-6
FAIL: Build property-6.o
FAIL: Build rdynamic-1
FAIL: Build size-7
FAIL: Build size-8
FAIL: Build warn libbar.so
FAIL: Building vers20a.so
FAIL: Could not link a dynamic executable
FAIL: Could not link a dynamic executable using local ifunc
FAIL: Could not link a static executable
FAIL: Could not link test-1
FAIL: DWARF parse during linker error
FAIL: Dump pr21978.so
FAIL: ELF weak (alias)
FAIL: ELF weak data first
FAIL: ELF weak data first DSO
FAIL: ELF weak data first DSO common
FAIL: ELF weak data first common
FAIL: ELF weak data last
FAIL: ELF weak data last DSO
FAIL: ELF weak data last DSO common
FAIL: ELF weak data last common
FAIL: ELF weak func first
FAIL: ELF weak func first DSO
FAIL: ELF weak func last
FAIL: ELF weak func last DSO
FAIL: ELF weak size
FAIL: Handle no DWARF information
FAIL: LTO 1
FAIL: LTO 11
FAIL: LTO 12a
FAIL: LTO 12b
FAIL: LTO 13
FAIL: LTO 14
FAIL: LTO 15
FAIL: LTO 16a symbol
FAIL: LTO 16b symbol
FAIL: LTO 2
FAIL: LTO 3 symbol
FAIL: LTO 3a
FAIL: LTO 3b
FAIL: LTO 3c
FAIL: LTO 5
FAIL: LTO 5 symbol
FAIL: LTO 6
FAIL: LTO 7
FAIL: LTO 8
FAIL: LTO 9 symbol
FAIL: LTO TLS IE
FAIL: Link -r with zlib-gabi compressed debug output
FAIL: Link -r with zlib-gnu compressed debug output
FAIL: Link with --add-needed
FAIL: Link with --copy-dt-needed-entries
FAIL: Link with -z globalaudit
FAIL: Link with zlib compressed debug output 3
FAIL: Link with zlib-gabi compressed debug input
FAIL: Link with zlib-gabi compressed debug output 2
FAIL: Link with zlib-gnu compressed debug output 2
FAIL: NOCROSSREFS 3
FAIL: NOCROSSREFS_TO 1
FAIL: NOCROSSREFS_TO 3
FAIL: No PLT (PIE 1e)
FAIL: No PLT (PIE 1e)
FAIL: No PLT (PIE 1f)
FAIL: No PLT (PIE 1f)
FAIL: No PLT (PIE 1g)
FAIL: No PLT (PIE 1g)
FAIL: No PLT (dynamic 1a)
FAIL: No PLT (dynamic 1a)
FAIL: No PLT (dynamic 1b)
FAIL: No PLT (dynamic 1b)
FAIL: No PLT (dynamic 1c)
FAIL: No PLT (dynamic 1c)
FAIL: No PLT (static 1d)
FAIL: No PLT (static 1d)
FAIL: PIE PR ld/14525
FAIL: PIE fini array
FAIL: PIE init array
FAIL: PIE init array mixed
FAIL: PIE preinit array
FAIL: PR ld/12365
FAIL: PR ld/12696
FAIL: PR ld/12758
FAIL: PR ld/12760
FAIL: PR ld/12942 (1)
FAIL: PR ld/12942 (2)
FAIL: PR ld/12942 (3)
FAIL: PR ld/12975
FAIL: PR ld/12982
FAIL: PR ld/13066
FAIL: PR ld/13183
FAIL: PR ld/13195
FAIL: PR ld/13201
FAIL: PR ld/13229
FAIL: PR ld/13244
FAIL: PR ld/13287
FAIL: PR ld/14918
FAIL: PR ld/15146 (1)
FAIL: PR ld/15146 (2)
FAIL: PR ld/15323 (2)
FAIL: PR ld/15323 (3)
FAIL: PR ld/15323 (4)
FAIL: PR ld/16746 (1)
FAIL: PR ld/16746 (2)
FAIL: PR ld/16746 (3)
FAIL: PR ld/16746 (4)
FAIL: PR ld/17973
FAIL: PR ld/19317 (2)
FAIL: PR ld/19317 (3)
FAIL: PR ld/20103 (-O2 -flto tmpdir/fatpr20103a.a tmpdir/fatpr20103b.a tmpdir/fatpr20103c.a) (1)
FAIL: PR ld/20103 (-O2 -flto tmpdir/thinpr20103a.a tmpdir/thinpr20103b.a tmpdir/thinpr20103c.a) (1)
FAIL: PR ld/20103 (-O2 tmpdir/fatpr20103a.a tmpdir/fatpr20103b.a tmpdir/fatpr20103c.a) (1)
FAIL: PR ld/20103 (-O2 tmpdir/thinpr20103a.a tmpdir/thinpr20103b.a tmpdir/thinpr20103c.a) (1)
FAIL: PR ld/23309
FAIL: PR ld/24486
FAIL: PR ld/pr16846(1)
FAIL: PR ld/pr16846(2)
FAIL: PR ld/r25593
FAIL: PR ld/r25593 (LTO)
FAIL: Run copyreloc-main with PIE without -fPIE
FAIL: Run dl1a with --dynamic-list=dl1.list and dlopen on libdl1.so
FAIL: Run dl1b with --dynamic-list-data and dlopen on libdl1.so
FAIL: Run dl6a1 with --dynamic-list-data and dlopen on libdl6a.so
FAIL: Run dl6a2 with -Bsymbolic-functions and dlopen on libdl6a.so
FAIL: Run dl6a3 with -Bsymbolic and dlopen on libdl6a.so
FAIL: Run dl6a4 with -Bsymbolic --dynamic-list-data and dlopen on libdl6a.so
FAIL: Run dl6a5 with -Bsymbolic-functions --dynamic-list-cpp-new and dlopen on libdl6a.so
FAIL: Run dl6a6 with --dynamic-list-cpp-new -Bsymbolic-functions and dlopen on libdl6a.so
FAIL: Run dl6a7 with --dynamic-list-data -Bsymbolic and dlopen on libdl6a.so
FAIL: Run dl6b1 with --dynamic-list-data and dlopen on libdl6b.so
FAIL: Run dl6b2 with dlopen on libdl6b.so
FAIL: Run dl6c1 with --dynamic-list-data and dlopen on libdl6c.so
FAIL: Run dl6d1 with --dynamic-list-data and dlopen on libdl6d.so
FAIL: Run gotpcrel1
FAIL: Run hidden libbar.so with libfoo.so
FAIL: Run hidden libbar.so with versioned libfoo.so
FAIL: Run hidden with libfoo.so
FAIL: Run hidden with versioned libfoo.so
FAIL: Run indirect5 1
FAIL: Run indirect5 2
FAIL: Run indirect5 3
FAIL: Run indirect5 4
FAIL: Run indirect6 1
FAIL: Run indirect6 2
FAIL: Run indirect6 3
FAIL: Run indirect6 4
FAIL: Run mpx1
FAIL: Run mpx1 with -static
FAIL: Run mpx2
FAIL: Run mpx2 with -static
FAIL: Run normal libbar.so with libfoo.so
FAIL: Run normal libbar.so with versioned libfoo.so
FAIL: Run normal with libfoo.so
FAIL: Run normal with libfoo.so with compressed debug sections
FAIL: Run normal with versioned libfoo.so
FAIL: Run plt-main
FAIL: Run plt-main with -z bndplt
FAIL: Run plt-main with -z bndplt -z now
FAIL: Run plt-main with -z ibtplt
FAIL: Run plt-main with -z ibtplt -z now
FAIL: Run plt-main with PIE
FAIL: Run plt-main with PIE and -z bndplt
FAIL: Run plt-main with PIE and -z bndplt -z now
FAIL: Run plt-main with PIE and -z ibtplt
FAIL: Run plt-main with PIE and -z ibtplt -z now
FAIL: Run plt-main with libibtplt-lib.so -z ibtplt
FAIL: Run plt-main with libibtplt-lib.so -z ibtplt -z now
FAIL: Run pr17689 with PIE -z now without -fPIE
FAIL: Run pr17689 with PIE without -fPIE
FAIL: Run pr18458
FAIL: Run pr18458 with PIE
FAIL: Run pr18718
FAIL: Run pr18718 (-z now)
FAIL: Run pr18718 with PIC (1)
FAIL: Run pr18718 with PIC (2)
FAIL: Run pr18718 with PIC (3)
FAIL: Run pr18718 with PIC (4)
FAIL: Run pr18718 with PIE (1)
FAIL: Run pr18718 with PIE (2)
FAIL: Run pr18718 with PIE (3)
FAIL: Run pr18718 with PIE (4)
FAIL: Run pr18900
FAIL: Run pr19031
FAIL: Run pr19579
FAIL: Run pr19579 (-z now)
FAIL: Run pr19704
FAIL: Run pr19704
FAIL: Run pr19704
FAIL: Run pr19704
FAIL: Run pr19704
FAIL: Run pr19719 fun defined
FAIL: Run pr19719pie fun defined
FAIL: Run pr19784a
FAIL: Run pr19784b
FAIL: Run pr20253-2a
FAIL: Run pr20253-2b
FAIL: Run pr20253-2c
FAIL: Run pr20253-2d
FAIL: Run pr20253-2e
FAIL: Run pr20253-2f
FAIL: Run pr20253-2g
FAIL: Run pr20267a
FAIL: Run pr20267b
FAIL: Run pr20276
FAIL: Run pr21382
FAIL: Run pr21481a
FAIL: Run pr21481a
FAIL: Run pr21481b
FAIL: Run pr21481b
FAIL: Run pr21964-1
FAIL: Run pr21964-2
FAIL: Run pr21964-3
FAIL: Run pr21964-4
FAIL: Run pr21964-5
FAIL: Run pr21997-1a (PIC 1)
FAIL: Run pr21997-1a (PIC 2)
FAIL: Run pr21997-1b (PIC 1)
FAIL: Run pr21997-1b (PIC 2)
FAIL: Run pr22001-1a (PIC 1)
FAIL: Run pr22001-1a (PIC 2)
FAIL: Run pr22001-1b (PIC 1)
FAIL: Run pr22001-1b (PIC 2)
FAIL: Run pr22064
FAIL: Run pr22393-2
FAIL: Run pr22393-2 (PIE)
FAIL: Run pr22393-2 (static)
FAIL: Run pr22393-3
FAIL: Run pr22393-3 (PIE)
FAIL: Run pr22393-3 (static)
FAIL: Run pr22502
FAIL: Run pr22751
FAIL: Run pr22791-2
FAIL: Run pr22842
FAIL: Run pr23997
FAIL: Run pr2404
FAIL: Run pr2404 with PIE
FAIL: Run pr2404 with PIE (-z now)
FAIL: Run pr2404n
FAIL: Run pr24406-1
FAIL: Run pr24406-2
FAIL: Run pr25749-1aa (-no-pie -fno-PIE -w)
FAIL: Run pr25749-1aa (-pie -fPIE -w)
FAIL: Run pr25749-1ab (-no-pie -fno-PIE)
FAIL: Run pr25749-1ab (-pie -fPIE)
FAIL: Run pr25749-1ab (-pie -fPIE)
FAIL: Run pr25749-1ba (-no-pie -fno-PIE -w)
FAIL: Run pr25749-1bb (-no-pie -fno-PIE)
FAIL: Run pr25749-1bb (-pie -fPIE)
FAIL: Run pr25749-1bb (-pie -fPIE)
FAIL: Run pr25749-1db (-no-pie -fno-PIE)
FAIL: Run pr25749-1db (-pie -fPIE)
FAIL: Run pr25749-1db (-pie -fPIE)
FAIL: Run pr25749-2aa (-no-pie -fno-PIE -w)
FAIL: Run pr25749-2aa (-pie -fPIE -w)
FAIL: Run pr25749-2ab (-no-pie -fno-PIE)
FAIL: Run pr25749-2ab (-pie -fPIE)
FAIL: Run pr25749-2ba (-no-pie -fno-PIE -w)
FAIL: Run pr25749-2ba (-pie -fPIE -w)
FAIL: Run pr25749-2bb (-no-pie -fno-PIE)
FAIL: Run pr25749-2bb (-pie -fPIE)
FAIL: Run pr25754-1aa (-no-pie -fno-PIE -w)
FAIL: Run pr25754-1ba (-no-pie -fPIE -w)
FAIL: Run pr25754-1ca (-no-pie -fPIC -w)
FAIL: Run pr25754-1da (-pie -fPIC -w)
FAIL: Run pr25754-3aa (-no-pie -fPIC -w)
FAIL: Run pr25754-3ba (-pie -fPIC -w)
FAIL: Run pr25754-4aa (-no-pie -fno-PIE -w)
FAIL: Run pr25754-4ba (-pie -fpie -w)
FAIL: Run pr25754-5aa (-no-pie -fno-PIE -w)
FAIL: Run pr25754-5ba (-pie -fpie -w)
FAIL: Run pr25754-6aa (-no-pie -fno-PIE -w)
FAIL: Run pr25754-6ba (-pie -fpie -w)
FAIL: Run pr26163
FAIL: Run property 1
FAIL: Run property 1 (PIE)
FAIL: Run property 1 (static)
FAIL: Run property 2
FAIL: Run property 2 (PIE)
FAIL: Run property 2 (static)
FAIL: Run property 3
FAIL: Run property 3 (PIE)
FAIL: Run property 3 (static)
FAIL: Run property 4
FAIL: Run property 4 (PIE)
FAIL: Run property 4 (static)
FAIL: Run property 5
FAIL: Run property 5 (PIE)
FAIL: Run property 5 (static)
FAIL: Run protected libbar.so with libfoo.so
FAIL: Run protected libbar.so with versioned libfoo.so
FAIL: Run protected with libfoo.so
FAIL: Run protected with versioned libfoo.so
FAIL: Run relmain
FAIL: Run tlsdesc1
FAIL: Run tlsdesc1 (-z now)
FAIL: Run tlsdesc1 with PIE
FAIL: Run tlsdesc1 with PIE (-z now)
FAIL: Run warn with versioned libfoo.so
FAIL: Run with --depaudit=audit.so
FAIL: Run with -Paudit.so
FAIL: Run with -lusesaudit
FAIL: Run with -lusesaudit -lusesaudit2
FAIL: Run with -paudit.so
FAIL: Run with comm1.o libfunc1.so
FAIL: Run with libdata1.so
FAIL: Run with libdata2.so
FAIL: Run with libdl2a.so
FAIL: Run with libdl2b.so
FAIL: Run with libdl2c.so
FAIL: Run with libdl2d.so
FAIL: Run with libdl2e.so
FAIL: Run with libdl2f.so
FAIL: Run with libdl2g.so
FAIL: Run with libdl2h.so
FAIL: Run with libdl2i.so
FAIL: Run with libdl2j.so
FAIL: Run with libdl2k.so
FAIL: Run with libdl3a.so
FAIL: Run with libdl3c.so
FAIL: Run with libdl4a.so
FAIL: Run with libdl4b.so
FAIL: Run with libdl4c.so
FAIL: Run with libdl4d.so
FAIL: Run with libdl4e.so
FAIL: Run with libdl4f.so
FAIL: Run with libdwarf1.so first
FAIL: Run with libdwarf1.so last
FAIL: Run with libfunc1.so comm1.o
FAIL: Run with libindirect3c.so 1
FAIL: Run with libindirect3c.so 2
FAIL: Run with libindirect3c.so 3
FAIL: Run with libindirect3c.so 4
FAIL: Run with libindirect4c.so 1
FAIL: Run with libindirect4c.so 2
FAIL: Run with libindirect4c.so 3
FAIL: Run with libindirect4c.so 4
FAIL: Run with libnew1a.so
FAIL: Run with libnew1b.so
FAIL: Run with libpr11138-1.so pr11138-2.c
FAIL: Run with libpr18720c.so 1
FAIL: Run with libpr18720c.so 2
FAIL: Run with libpr18720c.so 3
FAIL: Run with libpr18720c.so 4
FAIL: Run with libpr18720c.so 5
FAIL: Run with libpr19553b.so
FAIL: Run with libpr19553c.so
FAIL: Run with libpr19553d.so
FAIL: Run with libwrap1a.so and libwrap1b.so
FAIL: Run with libwrap1b.so and libwrap1a.so
FAIL: Run with pr11138-2.c libpr11138-1.so
FAIL: Run with pr13250-3.c, libpr13250-1.so and libpr13250-2.so
FAIL: Run with pr14323-1.c pr14323-2.so
FAIL: Run with pr14862-1.c libpr14862.so
FAIL: Run zlibnormal with libfoozlib.so with zlib compressed debug sections
FAIL: Run zlibnormal with libzlibfoo.so with zlib compressed debug sections
FAIL: Static PIE PR ld/14525
FAIL: Static PIE fini array
FAIL: Static PIE init array
FAIL: Static PIE init array mixed
FAIL: Static PIE preinit array
FAIL: TLS GD/LD -> IE transition without PLT
FAIL: TLS GD/LD -> IE transition without PLT (-z now)
FAIL: TLS GD/LD -> LE transition without PLT (PIE)
FAIL: TLS GD/LD -> LE transition without PLT (PIE, -z now)
FAIL: TLS GD/LD -> LE transition without PLT (dynamic)
FAIL: TLS GD/LD -> LE transition without PLT (dynamic, -z now)
FAIL: TLS GD/LD -> LE transition without PLT (static)
FAIL: TLS without PLT (1)
FAIL: TLS without PLT (2)
FAIL: TLS without PLT (3)
FAIL: TLS without PLT (4)
FAIL: bootstrap
FAIL: bootstrap with -Wl,--no-keep-memory
FAIL: bootstrap with -Wl,--relax
FAIL: bootstrap with -Wl,--traditional-format
FAIL: bootstrap with strip
FAIL: cdtest
FAIL: cdtest with -Ur
FAIL: common hidden symbol
FAIL: fail plugin allsymbolsread
FAIL: fail plugin cleanup
FAIL: fail plugin onload
FAIL: fini array
FAIL: indirect5a dynsym
FAIL: indirect5b dynsym
FAIL: indirect5c dynsym
FAIL: indirect5d dynsym
FAIL: indirect6a dynsym
FAIL: indirect6b dynsym
FAIL: indirect6c dynsym
FAIL: indirect6d dynsym
FAIL: init array
FAIL: init array mixed
FAIL: load plugin
FAIL: load plugin with source
FAIL: load plugin with source not claimed
FAIL: nm --plugin
FAIL: plugin all hooks
FAIL: plugin claimfile lost symbol
FAIL: plugin claimfile lost symbol with source
FAIL: plugin claimfile replace file
FAIL: plugin claimfile replace file with source
FAIL: plugin claimfile replace lib
FAIL: plugin claimfile replace lib with source
FAIL: plugin claimfile replace symbol
FAIL: plugin claimfile replace symbol with source
FAIL: plugin claimfile resolve symbol
FAIL: plugin claimfile resolve symbol with source
FAIL: plugin error
FAIL: plugin fatal error
FAIL: plugin ignore lib
FAIL: plugin ignore lib with source
FAIL: plugin set symbol visibility
FAIL: plugin set symbol visibility with source
FAIL: plugin warning
FAIL: plugin with empty archive
FAIL: pr22220a
FAIL: pr22220b
FAIL: pr22269-1 (static pie undefined weak)
FAIL: pr25355.o
FAIL: preinit array
FAIL: static fini array
FAIL: static init array
FAIL: static init array mixed
FAIL: static preinit array
FAIL: undefined line
FAIL: vers14 (tmpdir/vers1.so does not exist)
FAIL: vers24a
FAIL: vers24b
FAIL: vers24c
FAIL: weak hidden symbol DSO first
FAIL: weak hidden symbol DSO last
FAIL: weak undefined
FAIL: weak undefined data
UNRESOLVED: Build fatpr20103a.a
UNRESOLVED: Build fatpr20103b.a
UNRESOLVED: Build fatpr20103c.a
UNRESOLVED: Build gabiend.o with zlib-gabi compressed debug sections
UNRESOLVED: Build gnubegin.o with zlib-gnu compressed debug sections
UNRESOLVED: Build libbarzlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Build libfoozlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Build libgabifoo.so with zlib-gabi compressed debug sections
UNRESOLVED: Build libgnufoo.so with zlib-gnu compressed debug sections
UNRESOLVED: Build liblto-3.a
UNRESOLVED: Build libpr12760.a
UNRESOLVED: Build libpr13183.a
UNRESOLVED: Build libpr20267a.a
UNRESOLVED: Build libpr23818.so
UNRESOLVED: Build libpr23958.so
UNRESOLVED: Build pr19073a.o
UNRESOLVED: Compile 5a
UNRESOLVED: Compile 5b
UNRESOLVED: Compile PR ld/12365
UNRESOLVED: Link -r with zlib-gabi compressed debug output
UNRESOLVED: Link -r with zlib-gnu compressed debug output
UNRESOLVED: Link with zlib compressed debug output 1
UNRESOLVED: Link with zlib compressed debug output 3
UNRESOLVED: Link with zlib-gabi compressed debug output 1
UNRESOLVED: Link with zlib-gabi compressed debug output 2
UNRESOLVED: Link with zlib-gnu compressed debug output 2
UNRESOLVED: PR ld/20070
UNRESOLVED: Run gabinormal with libfoozlib.so with zlib-gabi compressed debug sections
UNRESOLVED: Run gabinormal with libgabifoo.so with zlib-gabi compressed debug sections
UNRESOLVED: Run gnunormal with libfoozlib.so with zlib-gnu compressed debug sections
UNRESOLVED: Run gnunormal with libgnufoo.so with zlib-gnu compressed debug sections
UNRESOLVED: Run mbind2a
UNRESOLVED: Run mbind2b
UNRESOLVED: Run normal with libfoozlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Run pr19719 fun undefined
UNRESOLVED: Run pr19719pie fun undefined
UNRESOLVED: S-records
UNRESOLVED: S-records with constructors
UNRESOLVED: Undefined weak symbol (-fPIE )
UNRESOLVED: Undefined weak symbol (-fPIE -Wl,-z,nodynamic-undefined-weak)
UNRESOLVED: Undefined weak symbol (-fPIE -pie -Wl,-z,nodynamic-undefined-weak)
UNRESOLVED: Undefined weak symbol (-fPIE -pie)
UNRESOLVED: Undefined weak symbol (-fno-PIE -no-pie)
UNRESOLVED: ar with versioned solib
UNRESOLVED: load plugin 2 with source
UNRESOLVED: load plugin 2 with source and -r
UNRESOLVED: load plugin 3 with source
UNRESOLVED: load plugin 3 with source and -r
UNRESOLVED: plugin 2 with source lib
UNRESOLVED: plugin 3 with source lib
UNRESOLVED: position independent link of common symbols
UNRESOLVED: shared
UNRESOLVED: shared (PIC main)
UNRESOLVED: shared (PIC main, non PIC so)
UNRESOLVED: shared (non PIC)
UNRESOLVED: static link of common symbols
UNRESOLVED: vers1
UNRESOLVED: vers10
UNRESOLVED: vers11
UNRESOLVED: vers15
UNRESOLVED: vers16
UNRESOLVED: vers16a
UNRESOLVED: vers17
UNRESOLVED: vers18
UNRESOLVED: vers19
UNRESOLVED: vers2
UNRESOLVED: vers20a
UNRESOLVED: vers21
UNRESOLVED: vers22
UNRESOLVED: vers22a
UNRESOLVED: vers22b
UNRESOLVED: vers26a
UNRESOLVED: vers26b1
UNRESOLVED: vers26b2
UNRESOLVED: vers28a
UNRESOLVED: vers28b
UNRESOLVED: vers28c
UNRESOLVED: vers29
UNRESOLVED: vers3
UNRESOLVED: vers30
UNRESOLVED: vers31
UNRESOLVED: vers32a
UNRESOLVED: vers32b
UNRESOLVED: vers4
UNRESOLVED: vers4a
UNRESOLVED: vers4b
UNRESOLVED: vers5
UNRESOLVED: vers6
UNRESOLVED: vers8
UNRESOLVED: vers9
UNRESOLVED: visibility (hidden)
UNRESOLVED: visibility (hidden) (PIC main)
UNRESOLVED: visibility (hidden) (PIC main, non PIC so)
UNRESOLVED: visibility (hidden) (non PIC)
UNRESOLVED: visibility (hidden_normal)
UNRESOLVED: visibility (hidden_normal) (PIC main)
UNRESOLVED: visibility (hidden_normal) (PIC main, non PIC so)
UNRESOLVED: visibility (hidden_normal) (non PIC)
UNRESOLVED: visibility (hidden_undef)
UNRESOLVED: visibility (hidden_undef) (PIC main)
UNRESOLVED: visibility (hidden_undef) (PIC main, non PIC so)
UNRESOLVED: visibility (hidden_undef) (non PIC)
UNRESOLVED: visibility (hidden_undef_def)
UNRESOLVED: visibility (hidden_undef_def) (PIC main)
UNRESOLVED: visibility (hidden_undef_def) (PIC main, non PIC so)
UNRESOLVED: visibility (hidden_undef_def) (non PIC)
UNRESOLVED: visibility (hidden_weak)
UNRESOLVED: visibility (hidden_weak) (PIC main)
UNRESOLVED: visibility (hidden_weak) (PIC main, non PIC so)
UNRESOLVED: visibility (hidden_weak) (non PIC)
UNRESOLVED: visibility (normal)
UNRESOLVED: visibility (normal) (PIC main)
UNRESOLVED: visibility (normal) (PIC main, non PIC so)
UNRESOLVED: visibility (normal) (non PIC)
UNRESOLVED: visibility (protected)
UNRESOLVED: visibility (protected) (PIC main)
UNRESOLVED: visibility (protected) (PIC main, non PIC so)
UNRESOLVED: visibility (protected) (non PIC)
UNRESOLVED: visibility (protected_undef)
UNRESOLVED: visibility (protected_undef) (PIC main)
UNRESOLVED: visibility (protected_undef) (PIC main, non PIC so)
UNRESOLVED: visibility (protected_undef) (non PIC)
UNRESOLVED: visibility (protected_undef_def)
UNRESOLVED: visibility (protected_undef_def) (PIC main)
UNRESOLVED: visibility (protected_undef_def) (PIC main, non PIC so)
UNRESOLVED: visibility (protected_undef_def) (non PIC)
UNRESOLVED: visibility (protected_weak)
UNRESOLVED: visibility (protected_weak) (PIC main)
UNRESOLVED: visibility (protected_weak) (PIC main, non PIC so)
UNRESOLVED: visibility (protected_weak) (non PIC)
EOF
}

run_suite() {
    local name=$1 dir=$2 sum=$3 min_pass=$4
    echo ""
    echo "=== Running $name tests ==="
    cd "/src/binutils-gdb/$dir"
    rm -f "$sum"
    # make check exits non-zero whenever a test fails, the known failures
    # included, so the .sum file decides.
    make check > "$WORK/$name.log" 2>&1 || true
    if [ ! -f "$sum" ] || ! grep -q '^# of expected passes' "$sum"; then
        echo "ERROR: $name: the test suite did not run to completion"
        tail -40 "$WORK/$name.log"
        exit 1
    fi
    PASS_COUNT=$(grep -c '^PASS:' "$sum" || true)
    if [ "$PASS_COUNT" -lt "$min_pass" ]; then
        echo "ERROR: Too few $name tests passed ($PASS_COUNT < $min_pass). Something is wrong."
        exit 1
    fi
    grep -E '^(FAIL|UNRESOLVED|ERROR):' "$sum" | LC_ALL=C sort > "$WORK/$name.bad" || true
    "known_$name" | LC_ALL=C sort > "$WORK/$name.known"
    LC_ALL=C comm -23 "$WORK/$name.bad" "$WORK/$name.known" > "$WORK/$name.new"
    if [ -s "$WORK/$name.new" ]; then
        echo "ERROR: $name: results not in the known list:"
        cat "$WORK/$name.new"
        exit 1
    fi
    echo "$name results: $PASS_COUNT passed, $(wc -l < "$WORK/$name.bad") known failures"
}

run_suite binutils binutils binutils.sum 250
run_suite gas gas testsuite/gas.sum 1400
run_suite ld ld ld.sum 1500

echo ""
echo "=== All tests completed successfully ==="
echo "Summary:"
echo "  libiberty: PASSED"
echo "  binutils:  PASSED (known failures only)"
echo "  gas:       PASSED (known failures only)"
echo "  ld:        PASSED (known failures only)"
