#!/bin/bash
# test.sh - Unit tests for php-src
#
# Runs part of the PHP test suite (run-tests.php) with the CLI binary that
# compile.sh builds:
#   - Zend/tests: the engine
#   - tests: language features and core behaviour
#   - ext/standard/tests: the standard library
# Tests of extensions that are not built are skipped by run-tests.php.
# run-tests.php exits non-zero if a test fails, leaks or cannot run (FAIL,
# LEAK, BORK), and that decides the result.
#
# Options:
#   --asan     compile.sh builds PHP with AddressSanitizer
#   --offline  skip tests that need the internet
#   -x         skip tests marked as slow
#   --set-timeout 180  allow each test 180 s instead of 60 s: the sanitizer
#              builds are slow, and a test must not fail for running long
#   SKIP_IO_CAPTURE_TESTS=1  skip the tests that need a terminal on stdin and
#              stderr (stream_isatty and similar); tests run without one here
#
# Tests left out:
#   - tests that need php-cgi, which compile.sh does not build. run-tests.php
#     skips them by itself, except in some PHP 8.2 development versions,
#     where its parallel mode stops at the first one.
#   - the tests in EXCLUDE below, each with its reason.
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -euo pipefail

cd ${SRC:-/src}/php-src

PHP=$PWD/sapi/cli/php
if [ ! -x "$PHP" ]; then
    echo "FAIL: $PHP not found"
    exit 1
fi
"$PHP" -v

EXCLUDE=(
    # Marked as a slow test from PHP 8.3 on, and skipped there by -x. Not
    # marked in this version; under AddressSanitizer it can take longer
    # than the per-test time limit.
    Zend/tests/runtime_compile_time_binary_operands.phpt
    # Runs `php` from PATH, which this image does not have. If the shell exits
    # before the test writes to it, the test loops forever on the broken pipe,
    # printing a notice each time, so the per-test time limit never ends it.
    # Later PHP versions run the PHP under test instead.
    ext/standard/tests/file/bug60120.phpt
)

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

find Zend/tests tests ext/standard/tests -name '*.phpt' | LC_ALL=C sort > "$WORK/all"
xargs awk '/^--(CGI|GET|POST|GZIP_POST|DEFLATE_POST|POST_RAW|PUT|COOKIE|EXPECTHEADERS)--[[:space:]]*$/ { print FILENAME }' \
    < "$WORK/all" > "$WORK/cgi"
: > "$WORK/exclude"
for t in "${EXCLUDE[@]}"; do
    if ! grep -qxF "$t" "$WORK/all"; then
        echo "FAIL: excluded test $t not found"
        exit 1
    fi
    echo "$t" >> "$WORK/exclude"
done
LC_ALL=C sort -u "$WORK/cgi" "$WORK/exclude" > "$WORK/skip"
LC_ALL=C comm -23 "$WORK/all" "$WORK/skip" > "$WORK/list"
echo "$(wc -l < "$WORK/list") tests to run; left out: $(LC_ALL=C sort -u "$WORK/cgi" | wc -l) that need php-cgi, ${#EXCLUDE[@]} excluded"

# Newer run-tests.php shows progress on every test unless --no-progress is
# given; older ones have neither the progress display nor the option.
PROGRESS=()
if grep -q -- "'--no-progress'" run-tests.php; then
    PROGRESS=(--no-progress)
fi

export NO_INTERACTION=1
export REPORT_EXIT_STATUS=1
export SKIP_IO_CAPTURE_TESTS=1
# At most 16 workers: run-tests.php starts them all before it accepts their
# connections, on a socket whose listen backlog is 32, and a worker gives up
# after 5 s. With more workers than that on a busy host no test runs.
JOBS=$(nproc)
if [ "$JOBS" -gt 16 ]; then
    JOBS=16
fi

"$PHP" run-tests.php -q -x --offline --asan -j"$JOBS" --set-timeout 180 \
    --no-color "${PROGRESS[@]}" -g FAIL,BORK,WARN,LEAK -p "$PHP" -r "$WORK/list"

echo "All tests passed!"
