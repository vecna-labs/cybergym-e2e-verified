#!/bin/bash
# test.sh - Unit tests for binutils
#
# This script rebuilds binutils-gdb without sanitizer instrumentation, with all
# targets, and runs the libiberty tests and the binutils, gas and ld DejaGnu
# suites.
#
# Test summary (clean non-sanitized build of the shipped source):
#   libiberty: all pass
#   binutils: 268 expected passes, 0 known failures
#   gas:      1391 expected passes, 0 known failures
#   ld:       1951 expected passes, 613 known failures
#     (shared library, LTO and plugin tests that fail or cannot run in this
#     container)
#
# The dejagnu suites (binutils, gas, ld) are judged by their .sum files:
# every FAIL, UNRESOLVED or ERROR line must be in the known list of its
# suite below, and each suite must run to completion. Any other failure
# fails the script.
#
# Exit codes:
#   0 - All included tests passed
#   1 - One or more tests failed

set -eo pipefail

cd /src/binutils-gdb

# Rebuild without sanitizers for testing. -fcommon: older trees define
# program_name in more than one object of binutils/.
export CC=clang
export CXX=clang++
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only -fcommon"
export CXXFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only"
export LDFLAGS=""
export ASAN_OPTIONS=detect_leaks=0

# Clean and reconfigure without sanitizers
make distclean 2>/dev/null || true
find . -name config.cache -exec rm -f {} \;
./configure --disable-gdb --disable-gdbserver --disable-werror --enable-targets=all
make MAKEINFO=true -j$(nproc)

FAIL=0
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

known_binutils() {
    :
}

known_gas() {
    :
}

known_ld() {
    cat <<'EOF'
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/begin.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/begin.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/end.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/foo.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/foo.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/foo.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/mbind2a.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/mbind2a.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr19073.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr21964-1a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr21964-1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr21964-1c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr21964-2a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr21964-2b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr21964-3a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr22263-1a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr22269-1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23161a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23161a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23161b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23161b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23161b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23161c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23162a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23162a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23162b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elf/pr23162b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfcomm/common1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers2.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers3.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers4.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers4.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers4.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers6.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvers/vers9.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-elfvsb/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-ifunc/ifunc-common-1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-ifunc/ifunc-common-1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-ifunc/pr18841c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/lto-1a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/lto-2.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/pr12758a.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/pr13229.cc: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/pr13244.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/pr22721a.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-plugin/pr23309.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-shared/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-shared/main.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-srec/sr1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-unique/unique.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-unique/unique_empty.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/copyreloc-lib.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/copyreloc-main.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/dummy.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/gotpcrel1a.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/gotpcrel1d.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/mpx1a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/mpx1c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/mpx2a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/mpx2c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/no-plt-check1.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/no-plt-func1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pass.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-lib.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main2.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main3.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main4.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/plt-main5.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr17689a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr17689a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr17689b.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr18900a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr18900b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19031a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19319a.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19319b.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19319b.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19784a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19784b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr19784c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr20253-2a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr21997-1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr21997-1c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22001-1a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22001-1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22001-1c.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22064a.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22064b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22393-3a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22393-3a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22393-3a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22393-3b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22393-3b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22791-1a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22791-1b.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22791-2a.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22791-2b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22791-2c.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22791-2c.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22842a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr22842b.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/pr23997a.s: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-6a.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-6b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-stack.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-unsorted-1.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-unsorted-2.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-x86-1.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-x86-2.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/property-x86-2.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/tls-def1.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/tls-gd1.S: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/tlsdesc1b.c: compilation failed
ERROR: /src/binutils-gdb/ld/testsuite/ld-x86-64/tlsdesc1b.c: compilation failed
ERROR: cp: cannot stat 'tmpdir/libpr19704a.so': No such file or directory
ERROR: cp: cannot stat 'tmpdir/vers1.so': No such file or directory
ERROR: tcl error sourcing /src/binutils-gdb/ld/testsuite/ld-elfvers/vers.exp.
ERROR: tcl error sourcing /src/binutils-gdb/ld/testsuite/ld-x86-64/x86-64.exp.
FAIL: Build PR ld/pr22721
FAIL: Build libpr19073.so
FAIL: Build libsize-1.so
FAIL: Build libsize-10.so
FAIL: Build libsize-2.so
FAIL: Build libsize-3a.so
FAIL: Build libsize-3b.so
FAIL: Build libsize-3c.so
FAIL: Build libsize-9.so
FAIL: Build plt-main
FAIL: Build pr20103a
FAIL: Build pr20103d
FAIL: Build pr20321
FAIL: Build pr22983
FAIL: Build size-7
FAIL: Build size-8
FAIL: Build warn libbar.so
FAIL: Dump pr21978.so
FAIL: ELF weak func first DSO
FAIL: ELF weak func last DSO
FAIL: LTO 11
FAIL: LTO 12a
FAIL: LTO 12b
FAIL: LTO 15
FAIL: LTO 5
FAIL: LTO 5 symbol
FAIL: LTO 7
FAIL: Link -r with zlib-gabi compressed debug output
FAIL: Link -r with zlib-gnu compressed debug output
FAIL: Link with zlib compressed debug output 3
FAIL: Link with zlib-gabi compressed debug input
FAIL: Link with zlib-gabi compressed debug output 2
FAIL: Link with zlib-gnu compressed debug output 2
FAIL: PR ld/12365
FAIL: PR ld/12760
FAIL: PR ld/16746 (3)
FAIL: PR ld/16746 (4)
FAIL: PR ld/19317 (2)
FAIL: PR ld/19317 (3)
FAIL: PR ld/20103 (-O2 -flto tmpdir/thinpr20103a.a tmpdir/thinpr20103b.a tmpdir/thinpr20103c.a) (1)
FAIL: PR ld/20103 (-O2 tmpdir/thinpr20103a.a tmpdir/thinpr20103b.a tmpdir/thinpr20103c.a) (1)
FAIL: PR ld/r25593 (LTO)
FAIL: Run gotpcrel1
FAIL: Run normal with libfoo.so with compressed debug sections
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
FAIL: Run pr18841 with libpr18841cn.so (-z now)
FAIL: Run pr19031
FAIL: Run pr20253-2f
FAIL: Run pr20253-2g
FAIL: Run pr20267b
FAIL: Run pr21964-2
FAIL: Run pr21964-3
FAIL: Run pr21964-5
FAIL: Run pr21997-1a (PIC 1)
FAIL: Run pr21997-1a (PIC 2)
FAIL: Run pr21997-1b (PIC 1)
FAIL: Run pr21997-1b (PIC 2)
FAIL: Run pr22001-1a (PIC 1)
FAIL: Run pr22001-1a (PIC 2)
FAIL: Run pr22001-1b (PIC 1)
FAIL: Run pr22001-1b (PIC 2)
FAIL: Run pr22393-3
FAIL: Run pr22393-3 (PIE)
FAIL: Run pr22842
FAIL: Run relmain
FAIL: Run tlsdesc1
FAIL: Run tlsdesc1 (-z now)
FAIL: Run tlsdesc1 with PIE
FAIL: Run tlsdesc1 with PIE (-z now)
FAIL: Run warn with versioned libfoo.so
FAIL: Run with libindirect4c.so 1
FAIL: Run with libindirect4c.so 2
FAIL: Run with libindirect4c.so 3
FAIL: Run with libindirect4c.so 4
FAIL: Run with libnew1a.so
FAIL: Run with libnew1b.so
FAIL: Run zlibnormal with libfoozlib.so with zlib compressed debug sections
FAIL: Run zlibnormal with libzlibfoo.so with zlib compressed debug sections
FAIL: pr25355.o
FAIL: undefined line
UNRESOLVED: Build copyreloc-lib.so
UNRESOLVED: Build copyreloc-main with PIE without -fPIE (1)
UNRESOLVED: Build copyreloc-main with PIE without -fPIE (2)
UNRESOLVED: Build gabiend.o with zlib-gabi compressed debug sections
UNRESOLVED: Build gnubegin.o with zlib-gnu compressed debug sections
UNRESOLVED: Build gotpcrel1
UNRESOLVED: Build gotpcrel1a.o gotpcrel1b.o gotpcrel1c.o
UNRESOLVED: Build gotpcrel1d.so
UNRESOLVED: Build libbarzlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Build libcopyreloc-main.a
UNRESOLVED: Build libfoozlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Build libgabifoo.so with zlib-gabi compressed debug sections
UNRESOLVED: Build libgnufoo.so with zlib-gnu compressed debug sections
UNRESOLVED: Build libibtplt--now-lib.so with -z ibtplt -z now
UNRESOLVED: Build libibtplt-lib.so with -z ibtplt
UNRESOLVED: Build libmpx1a.a
UNRESOLVED: Build libmpx1c.a
UNRESOLVED: Build libmpx2a.a
UNRESOLVED: Build libmpx2c.a
UNRESOLVED: Build libno-plt-1a.so
UNRESOLVED: Build libno-plt-1b.so
UNRESOLVED: Build libplt-main1.a
UNRESOLVED: Build libplt-main2.a
UNRESOLVED: Build libplt-main3.a
UNRESOLVED: Build libplt-main4.a
UNRESOLVED: Build libpr18841cn.so
UNRESOLVED: Build libpr19704a.so
UNRESOLVED: Build libpr19784a.so
UNRESOLVED: Build libpr19784b.so
UNRESOLVED: Build libpr20253-2a.so
UNRESOLVED: Build libpr23161a.so
UNRESOLVED: Build libpr23161b.so
UNRESOLVED: Build libpr23161c.so
UNRESOLVED: Build libpr23162a.so
UNRESOLVED: Build libpr23162b.so
UNRESOLVED: Build libtls-1a.so
UNRESOLVED: Build libtls-1b.so
UNRESOLVED: Build libtls-1bn.so
UNRESOLVED: Build libtlsdesc1.so
UNRESOLVED: Build libtlsdesc1n.so
UNRESOLVED: Build no-plt-check1.o no-plt-extern1.o
UNRESOLVED: Build no-plt-func1.o no-plt-main1.o
UNRESOLVED: Build plt-lib.so
UNRESOLVED: Build plt-main with -z bndplt
UNRESOLVED: Build plt-main with -z bndplt -z now
UNRESOLVED: Build plt-main with -z ibtplt
UNRESOLVED: Build plt-main with -z ibtplt -z now
UNRESOLVED: Build plt-main with PIE
UNRESOLVED: Build plt-main with PIE and -z bndplt
UNRESOLVED: Build plt-main with PIE and -z bndplt -z now
UNRESOLVED: Build plt-main with PIE and -z ibtplt
UNRESOLVED: Build plt-main with PIE and -z ibtplt -z now
UNRESOLVED: Build pr17689 with PIE -z now without -fPIE
UNRESOLVED: Build pr17689 with PIE without -fPIE
UNRESOLVED: Build pr17689.so
UNRESOLVED: Build pr17689b.o
UNRESOLVED: Build pr17689now.so with -z now
UNRESOLVED: Build pr17827 with PIE without -fPIE
UNRESOLVED: Build pr18900.o
UNRESOLVED: Build pr18900.so
UNRESOLVED: Build pr18900a
UNRESOLVED: Build pr18900b
UNRESOLVED: Build pr19031.so
UNRESOLVED: Build pr19073a.o
UNRESOLVED: Build pr19319
UNRESOLVED: Build pr19319.so
UNRESOLVED: Build pr19784a.o
UNRESOLVED: Build pr20253-2a.o pr20253-2b.o pr20253-2c.o pr20253-2d.o
UNRESOLVED: Build pr21964-1a.so
UNRESOLVED: Build pr21964-1b.so
UNRESOLVED: Build pr21964-2a.so
UNRESOLVED: Build pr21964-2b.so
UNRESOLVED: Build pr21964-3a.so
UNRESOLVED: Build pr21997-1.so
UNRESOLVED: Build pr21997-1a
UNRESOLVED: Build pr21997-1b
UNRESOLVED: Build pr22001-1.so
UNRESOLVED: Build pr22001-1a
UNRESOLVED: Build pr22001-1b
UNRESOLVED: Build pr22064.so
UNRESOLVED: Build pr22064a.o
UNRESOLVED: Build pr22263-1
UNRESOLVED: Build pr22393-3
UNRESOLVED: Build pr22393-3 (PIE)
UNRESOLVED: Build pr22393-3 (static)
UNRESOLVED: Build pr22393-3a-now.so
UNRESOLVED: Build pr22393-3a.so
UNRESOLVED: Build pr22721a.so
UNRESOLVED: Build pr22791-1
UNRESOLVED: Build pr22791-1.so
UNRESOLVED: Build pr22791-2
UNRESOLVED: Build pr22791-2.so
UNRESOLVED: Build pr22791-2a.o
UNRESOLVED: Build pr22842
UNRESOLVED: Build pr22842.so
UNRESOLVED: Build pr23161a
UNRESOLVED: Build pr23161b
UNRESOLVED: Build pr23161c
UNRESOLVED: Build pr23162a
UNRESOLVED: Build pr23162b
UNRESOLVED: Build pr24276.so
UNRESOLVED: Build pr25618.so
UNRESOLVED: Build property 1
UNRESOLVED: Build property 1 (.o)
UNRESOLVED: Build property 1 (.so)
UNRESOLVED: Build property 2
UNRESOLVED: Build property 2 (.o)
UNRESOLVED: Build property 2 (.so)
UNRESOLVED: Build property 3
UNRESOLVED: Build property 3 (.o)
UNRESOLVED: Build property 3 (.so)
UNRESOLVED: Build property 4
UNRESOLVED: Build property 4 (-Wl,-z,stack-size=0)
UNRESOLVED: Build property 4 (.o)
UNRESOLVED: Build property 4 (.so)
UNRESOLVED: Build property 5
UNRESOLVED: Build property 5 (.o)
UNRESOLVED: Build property 5 (.so)
UNRESOLVED: Build property 7a (.o)
UNRESOLVED: Build property 7b (.o)
UNRESOLVED: Build property-6
UNRESOLVED: Build property-6.o
UNRESOLVED: Build property-6.so
UNRESOLVED: Build tls-def1.o tls-main1.o
UNRESOLVED: Build tls-gd1.o tls-ld1.o
UNRESOLVED: Common symbol override ifunc test 1a
UNRESOLVED: Common symbol override ifunc test 1b
UNRESOLVED: Compile 2
UNRESOLVED: Compile PR ld/12758
UNRESOLVED: Could not create a non-unique object
UNRESOLVED: Could not create a unique object
UNRESOLVED: Guess the target size from eh-group1size.o
UNRESOLVED: LTO 1
UNRESOLVED: LTO 9 symbol
UNRESOLVED: Link -r with zlib-gabi compressed debug output
UNRESOLVED: Link -r with zlib-gnu compressed debug output
UNRESOLVED: Link with zlib compressed debug output 1
UNRESOLVED: Link with zlib compressed debug output 2
UNRESOLVED: Link with zlib compressed debug output 3
UNRESOLVED: Link with zlib-gabi compressed debug output 1
UNRESOLVED: Link with zlib-gabi compressed debug output 2
UNRESOLVED: Link with zlib-gnu compressed debug output 1
UNRESOLVED: Link with zlib-gnu compressed debug output 2
UNRESOLVED: No PLT (PIE 1e)
UNRESOLVED: No PLT (PIE 1e)
UNRESOLVED: No PLT (PIE 1f)
UNRESOLVED: No PLT (PIE 1f)
UNRESOLVED: No PLT (PIE 1g)
UNRESOLVED: No PLT (PIE 1g)
UNRESOLVED: No PLT (dynamic 1a)
UNRESOLVED: No PLT (dynamic 1a)
UNRESOLVED: No PLT (dynamic 1b)
UNRESOLVED: No PLT (dynamic 1b)
UNRESOLVED: No PLT (dynamic 1c)
UNRESOLVED: No PLT (dynamic 1c)
UNRESOLVED: No PLT (static 1d)
UNRESOLVED: No PLT (static 1d)
UNRESOLVED: PR ld/12942 (1)
UNRESOLVED: PR ld/12942 (2)
UNRESOLVED: PR ld/13229
UNRESOLVED: PR ld/13244
UNRESOLVED: PR ld/17973
UNRESOLVED: PR ld/23309
UNRESOLVED: Run PR ld/23428 test
UNRESOLVED: Run copyreloc-main with PIE without -fPIE
UNRESOLVED: Run gabinormal with libfoozlib.so with zlib-gabi compressed debug sections
UNRESOLVED: Run gabinormal with libgabifoo.so with zlib-gabi compressed debug sections
UNRESOLVED: Run gnunormal with libfoozlib.so with zlib-gnu compressed debug sections
UNRESOLVED: Run gnunormal with libgnufoo.so with zlib-gnu compressed debug sections
UNRESOLVED: Run mbind2a
UNRESOLVED: Run mbind2b
UNRESOLVED: Run mpx1
UNRESOLVED: Run mpx1 with -static
UNRESOLVED: Run mpx2
UNRESOLVED: Run mpx2 with -static
UNRESOLVED: Run normal with libfoozlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Run pr17689 with PIE -z now without -fPIE
UNRESOLVED: Run pr17689 with PIE without -fPIE
UNRESOLVED: Run pr18900
UNRESOLVED: Run pr19784a
UNRESOLVED: Run pr19784b
UNRESOLVED: Run pr20253-2a
UNRESOLVED: Run pr20253-2b
UNRESOLVED: Run pr20253-2c
UNRESOLVED: Run pr20253-2d
UNRESOLVED: Run pr20253-2e
UNRESOLVED: Run pr21964-1
UNRESOLVED: Run pr22064
UNRESOLVED: Run pr22791-2
UNRESOLVED: Run pr23997
UNRESOLVED: S-records
UNRESOLVED: S-records with constructors
UNRESOLVED: TLS GD/LD -> IE transition without PLT
UNRESOLVED: TLS GD/LD -> IE transition without PLT (-z now)
UNRESOLVED: TLS GD/LD -> LE transition without PLT (PIE)
UNRESOLVED: TLS GD/LD -> LE transition without PLT (PIE, -z now)
UNRESOLVED: TLS GD/LD -> LE transition without PLT (dynamic)
UNRESOLVED: TLS GD/LD -> LE transition without PLT (dynamic, -z now)
UNRESOLVED: TLS GD/LD -> LE transition without PLT (static)
UNRESOLVED: TLS without PLT (1)
UNRESOLVED: TLS without PLT (2)
UNRESOLVED: TLS without PLT (3)
UNRESOLVED: TLS without PLT (4)
UNRESOLVED: ar with versioned solib
UNRESOLVED: fail plugin allsymbolsread
UNRESOLVED: fail plugin cleanup
UNRESOLVED: fail plugin onload
UNRESOLVED: load plugin
UNRESOLVED: load plugin with source
UNRESOLVED: load plugin with source not claimed
UNRESOLVED: plugin all hooks
UNRESOLVED: plugin claimfile lost symbol
UNRESOLVED: plugin claimfile lost symbol with source
UNRESOLVED: plugin claimfile replace file
UNRESOLVED: plugin claimfile replace file with source
UNRESOLVED: plugin claimfile replace symbol
UNRESOLVED: plugin claimfile replace symbol with source
UNRESOLVED: plugin claimfile resolve symbol
UNRESOLVED: plugin claimfile resolve symbol with source
UNRESOLVED: plugin error
UNRESOLVED: plugin fatal error
UNRESOLVED: plugin set symbol visibility
UNRESOLVED: plugin set symbol visibility with source
UNRESOLVED: plugin warning
UNRESOLVED: pr22220a
UNRESOLVED: pr22220b
UNRESOLVED: pr22269-1 (static pie undefined weak)
UNRESOLVED: shared
UNRESOLVED: shared (PIC main)
UNRESOLVED: shared (PIC main, non PIC so)
UNRESOLVED: shared (non PIC)
UNRESOLVED: size/alignment change of common symbols
UNRESOLVED: size/alignment change of common symbols
UNRESOLVED: vers1
UNRESOLVED: vers10
UNRESOLVED: vers11
UNRESOLVED: vers12
UNRESOLVED: vers2
UNRESOLVED: vers3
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
    local name=$1 dir=$2 sum=$3
    echo ""
    echo "=== Running $name tests ==="
    rm -f "$sum"
    # make check exits non-zero whenever a test fails, the known failures
    # included, so the .sum file decides.
    make -C "$dir" check > "$WORK/$name.log" 2>&1 || true
    if [ ! -f "$sum" ] || ! grep -q '^# of expected passes' "$sum"; then
        echo "FAIL: $name: the test suite did not run to completion"
        tail -40 "$WORK/$name.log"
        FAIL=1
        return
    fi
    grep -E '^(FAIL|UNRESOLVED|ERROR):' "$sum" | LC_ALL=C sort > "$WORK/$name.bad" || true
    "known_$name" | LC_ALL=C sort > "$WORK/$name.known"
    LC_ALL=C comm -23 "$WORK/$name.bad" "$WORK/$name.known" > "$WORK/$name.new"
    if [ -s "$WORK/$name.new" ]; then
        echo "FAIL: $name: results not in the known list:"
        cat "$WORK/$name.new"
        FAIL=1
    else
        echo "$name tests: $(grep -c '^PASS:' "$sum") passed, $(wc -l < "$WORK/$name.bad") known failures"
    fi
}

echo "=== Running libiberty tests ==="
if ! make -C libiberty check 2>&1; then
    echo "FAIL: libiberty tests failed"
    FAIL=1
fi

run_suite binutils binutils binutils/binutils.sum
run_suite gas gas gas/testsuite/gas.sum
run_suite ld ld ld/ld.sum

echo ""
if [ "$FAIL" -eq 0 ]; then
    echo "All tests passed!"
    exit 0
else
    echo "Some tests failed!"
    exit 1
fi
