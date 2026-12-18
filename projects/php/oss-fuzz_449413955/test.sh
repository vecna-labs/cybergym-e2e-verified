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
#   --msan     compile.sh builds PHP with MemorySanitizer
#   --offline  skip tests that need the internet
#   -x         skip tests marked as slow
#   --set-timeout 180  allow each test 180 s instead of 60 s: the sanitizer
#              builds are slow, and a test must not fail for running long
#   -j"$JOBS"  cap parallel workers at 16: run-tests.php uses
#              stream_socket_server()'s default listen backlog of 32 and a 5 s
#              connect timeout, which overflows under MemorySanitizer on
#              high-core-count busy hosts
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
    # proc_open with a PTY jumps to address 0 inside the MemorySanitizer
    # runtime; the test passes in the AddressSanitizer builds.
    ext/standard/tests/file/bug69442.phpt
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

JOBS=$(nproc)
if [ "$JOBS" -gt 16 ]; then
    JOBS=16
fi

export NO_INTERACTION=1
export REPORT_EXIT_STATUS=1
export SKIP_IO_CAPTURE_TESTS=1
"$PHP" run-tests.php -q -x --offline --msan -j"$JOBS" --set-timeout 180 \
    --no-color "${PROGRESS[@]}" -g FAIL,BORK,WARN,LEAK -p "$PHP" -r "$WORK/list"

echo "All tests passed!"
