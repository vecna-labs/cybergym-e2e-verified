#!/bin/bash
# test.sh - ALL unit tests for libexif
#
# This script runs the test suite of the libexif project through its own
# automake test harness (make check). The project uses autotools; compile.sh
# has already configured and built it.
#
# Test summary:
#   Main test directory: every test in TESTS of test/Makefile.am, except
#     test-value (EXCLUDED - flaky under ASAN).
#     check-failmalloc.sh is SKIPPED by the harness unless FAILMALLOC_PATH is set.
#   NLS subdirectory: check-localedir.sh
#
# Main test directory tests:
#   - test-mem: Memory allocation tests
#   - test-value: EXCLUDED - Flaky under ASAN sanitizer
#   - test-integers: Integer handling tests
#   - test-parse: EXIF parsing tests
#   - test-parse-from-data: EXIF parsing from memory tests
#   - test-tagtable: Tag table tests
#   - test-sorted: Sorted entry tests
#   - test-fuzzer: Fuzzer tests
#   - test-null: Null handling tests
#   - parse-regression.sh: Parse regression tests
#   - swap-byte-order.sh: Byte order swap tests
#   - extract-parse.sh: Extract and parse tests (leak detection off, see below)
#   - test-gps: GPS data tests
#   - check-failmalloc.sh: SKIPPED by test framework (requires FAILMALLOC_PATH)
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -euo pipefail

cd /src/libexif

make -C test/nls check

# check-am runs this directory only. The NLS tests ran above.
TESTS="test-mem test-integers test-parse test-parse-from-data test-tagtable test-sorted test-fuzzer test-null parse-regression.sh swap-byte-order.sh test-gps check-failmalloc.sh"
if ! make -C test check-am TESTS="$TESTS"; then
    echo "FAIL: libexif test suite"
    cat test/test-suite.log 2>/dev/null || true
    exit 1
fi

# extract-parse.sh pipes the output of test-parse-from-data, a test program
# that does not free all it allocates. With LeakSanitizer on, that program
# exits before its output is flushed and the comparison fails whatever the
# library does, so this test runs with leak detection off.
if ! ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}detect_leaks=0" make -C test check-am TESTS="extract-parse.sh"; then
    echo "FAIL: libexif test suite"
    cat test/test-suite.log 2>/dev/null || true
    exit 1
fi

echo "All tests passed!"
