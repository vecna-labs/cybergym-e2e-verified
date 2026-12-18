#!/bin/bash
# test.sh - ALL unit tests for binutils
#
# This script runs the COMPLETE test suite for the binutils-gdb project.
# The project is rebuilt without sanitizer instrumentation to avoid false
# failures from ASAN/coverage instrumentation in dejagnu-based tests.
#
# Components tested: libiberty, binutils, gas, ld
#
# Test summary (clean non-sanitized build):
#   libiberty: ~700 tests - all pass
#   gas:       1445 expected passes, no failures
#   binutils:  273 expected passes, 1 known failure
#     - readelf --enable-checks --sections --wide zero-sec
#   ld:        2367 expected passes, 96 known failures and 104 known
#     unresolved tests (LTO/plugin tests, compressed debug, shared lib tests
#     that fail in this container environment)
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

# Rebuild without sanitizers for testing.
export CC=clang
export CXX=clang++
export CFLAGS="-O1 -fno-omit-frame-pointer -gline-tables-only"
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
    cat <<'EOF'
FAIL: readelf --enable-checks --sections --wide zero-sec
EOF
}

known_gas() {
    :
}

known_ld() {
    cat <<'EOF'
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
FAIL: Build pr20103a
FAIL: Build pr20103d
FAIL: Build pr20321
FAIL: Build pr22263-1
FAIL: Build pr22983
FAIL: Build pr23161a
FAIL: Build pr23161b
FAIL: Build pr23161c
FAIL: Build pr23162a
FAIL: Build pr23162b
FAIL: Build pr25618.so
FAIL: Build pr25749-1b (-pie -fPIE -w)
FAIL: Build property 1 (.o)
FAIL: Build property 2 (.o)
FAIL: Build property 3 (.o)
FAIL: Build property 4 (.o)
FAIL: Build property 5 (.o)
FAIL: Build property 7a (.o)
FAIL: Build property 7b (.o)
FAIL: Build property-6.o
FAIL: Build size-7
FAIL: Build size-8
FAIL: Build warn libbar.so
FAIL: Building vers20a.so
FAIL: DWARF parse during linker error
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
FAIL: PR ld/12760
FAIL: PR ld/16746 (3)
FAIL: PR ld/16746 (4)
FAIL: PR ld/19317 (2)
FAIL: PR ld/19317 (3)
FAIL: PR ld/20103 (-O2 -flto tmpdir/thinpr20103a.a tmpdir/thinpr20103b.a tmpdir/thinpr20103c.a) (1)
FAIL: PR ld/20103 (-O2 tmpdir/thinpr20103a.a tmpdir/thinpr20103b.a tmpdir/thinpr20103c.a) (1)
FAIL: Run normal with libfoo.so with compressed debug sections
FAIL: Run pr20267b
FAIL: Run pr25754-1aa (-no-pie -fno-PIE -w)
FAIL: Run pr25754-1ba (-no-pie -fPIE -w)
FAIL: Run pr25754-1ca (-no-pie -fPIC -w)
FAIL: Run pr25754-1da (-pie -fPIC -w)
FAIL: Run pr25754-3aa (-no-pie -fPIC -w)
FAIL: Run pr25754-3ba (-pie -fPIC -w)
FAIL: Run relmain
FAIL: Run warn with versioned libfoo.so
FAIL: Run with libindirect4c.so 1
FAIL: Run with libindirect4c.so 2
FAIL: Run with libindirect4c.so 3
FAIL: Run with libindirect4c.so 4
FAIL: Run with libnew1a.so
FAIL: Run with libnew1b.so
FAIL: Run zlibnormal with libfoozlib.so with zlib compressed debug sections
FAIL: Run zlibnormal with libzlibfoo.so with zlib compressed debug sections
FAIL: load plugin 2 with source
FAIL: load plugin 3 with source
FAIL: plugin 2 with source lib
FAIL: plugin 3 with source lib
FAIL: plugin claimfile lost symbol
FAIL: plugin claimfile lost symbol with source
FAIL: plugin claimfile replace symbol
FAIL: plugin claimfile replace symbol with source
FAIL: plugin claimfile resolve symbol
FAIL: plugin claimfile resolve symbol with source
FAIL: pr22269-1 (static pie undefined weak)
FAIL: pr25355.o
FAIL: undefined line
FAIL: vers14 (tmpdir/vers1.so does not exist)
FAIL: vers24a
FAIL: vers24b
FAIL: vers24c
UNRESOLVED: Build gabiend.o with zlib-gabi compressed debug sections
UNRESOLVED: Build gnubegin.o with zlib-gnu compressed debug sections
UNRESOLVED: Build libbarzlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Build libfoozlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: Build libgabifoo.so with zlib-gabi compressed debug sections
UNRESOLVED: Build libgnufoo.so with zlib-gnu compressed debug sections
UNRESOLVED: Build pr19073a.o
UNRESOLVED: Common symbol override ifunc test 1a
UNRESOLVED: Common symbol override ifunc test 1b
UNRESOLVED: Link -r with zlib-gabi compressed debug output
UNRESOLVED: Link -r with zlib-gnu compressed debug output
UNRESOLVED: Link with zlib compressed debug output 1
UNRESOLVED: Link with zlib compressed debug output 3
UNRESOLVED: Link with zlib-gabi compressed debug output 1
UNRESOLVED: Link with zlib-gabi compressed debug output 2
UNRESOLVED: Link with zlib-gnu compressed debug output 2
UNRESOLVED: Run gabinormal with libfoozlib.so with zlib-gabi compressed debug sections
UNRESOLVED: Run gabinormal with libgabifoo.so with zlib-gabi compressed debug sections
UNRESOLVED: Run gnunormal with libfoozlib.so with zlib-gnu compressed debug sections
UNRESOLVED: Run gnunormal with libgnufoo.so with zlib-gnu compressed debug sections
UNRESOLVED: Run mbind2a
UNRESOLVED: Run mbind2b
UNRESOLVED: Run normal with libfoozlib.so with compressed debug sections with zlib-gabi
UNRESOLVED: S-records
UNRESOLVED: S-records with constructors
UNRESOLVED: ar with versioned solib
UNRESOLVED: shared
UNRESOLVED: shared (PIC main)
UNRESOLVED: shared (PIC main, non PIC so)
UNRESOLVED: shared (non PIC)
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

# =============================================
# libiberty tests
# =============================================
echo "=== Running libiberty tests ==="
if ! make -C libiberty check 2>&1; then
    echo "FAIL: libiberty tests failed"
    FAIL=1
fi

run_suite binutils binutils binutils/binutils.sum
run_suite gas gas gas/testsuite/gas.sum
run_suite ld ld ld/ld.sum

# =============================================
# Final result
# =============================================
echo ""
if [ "$FAIL" -eq 0 ]; then
    echo "All tests passed!"
    exit 0
else
    echo "Some tests failed!"
    exit 1
fi
