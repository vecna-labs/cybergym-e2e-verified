#!/usr/bin/env bash
cd ${SRC:-/src}/harfbuzz
echo "=== Running tests for harfbuzz ==="
LOG_FILE=$(mktemp /tmp/harfbuzz_test_log.XXXXXX)

# Run tests but skip fuzzing directory (fuzzers have build issues and aren't needed)
STATUS=0
# Known failures, left out of the src run: they fail on the reference build too.
#   test-iter: links hb-static.cc next to the static libharfbuzz.a, and in this
#   build both define the same symbols, so it does not link.
KNOWN_FAILURES="test-iter"
src_list () { make -s --no-print-directory -C src -f Makefile -f - print-list LIST="$1" <<EOF
.PHONY: print-list
print-list:
	@echo \$(filter-out $KNOWN_FAILURES,\$(\$(LIST)))
EOF
}
SRC_PROGRAMS=$(src_list check_PROGRAMS) || STATUS=1
SRC_TESTS=$(src_list TESTS) || STATUS=1
[ -n "$SRC_PROGRAMS" ] && [ -n "$SRC_TESTS" ] || STATUS=1
make check -C src check_PROGRAMS="$SRC_PROGRAMS" TESTS="$SRC_TESTS" 2>&1 | tee -a $LOG_FILE
[ ${PIPESTATUS[0]} -eq 0 ] || STATUS=1
make check -C test/api 2>&1 | tee -a $LOG_FILE
[ ${PIPESTATUS[0]} -eq 0 ] || STATUS=1
make check -C test/shaping 2>&1 | tee -a $LOG_FILE
[ ${PIPESTATUS[0]} -eq 0 ] || STATUS=1

# Check if tests passed
if [ $STATUS -eq 0 ]; then
    echo "✓ All tests passed successfully"
    exit 0
else
    echo "✗ Tests failed"
    cat $LOG_FILE
    exit 1
fi
