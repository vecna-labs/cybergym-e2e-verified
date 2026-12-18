#!/bin/bash
# test.sh - Unit tests for opensips
#
# This script runs the available tests for the opensips project.
# The opensips project uses unit tests that require building with -DUNIT_TESTS flag
# and running the opensips binary with `-T core` flag. However, the Docker container
# only contains pre-built fuzzer binaries, and the unit test build fails due to
# missing statistics registration code.
#
# We run the fuzzer binaries to verify they function correctly. The fuzzers
# exercise the CSV parser, message parser, and URI parser components.
#
# Tests run:
#   - fuzz_csv_parser on test/publish.csv and test/subscribe_notify.csv
#   - fuzz_msg_parser on test/register.sip and test/unregister.sip, each with
#     the blank line that ends a SIP message's headers added (the files leave
#     it out, and the fuzzer passes the message without a terminating NUL)
#   - fuzz_uri_parser on all four of those inputs
#   - in a libFuzzer build, also 1000 runs of each fuzzer from an empty corpus
#     (the AFL++ driver of an AFL build cannot run those; it only runs the
#     input files it is given)
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -eo pipefail

TESTS=${SRC:-/src}/opensips/test
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
for m in register unregister; do
    { cat "$TESTS/$m.sip"; echo; } > "$WORK/$m.sip"
done

# pipefail: the status of "fuzzer | tail" is the fuzzer's, not tail's.
run_fuzzer() {
    local fuzzer=/out/$1
    shift
    echo "=== Running $(basename "$fuzzer") on $# input files ==="
    if ! "$fuzzer" "$@" 2>&1 | tail -5; then
        echo "$(basename "$fuzzer") failed"
        exit 1
    fi
    if ! grep -aq "This binary is built for afl++" "$fuzzer"; then
        echo "=== Running $(basename "$fuzzer") (1000 iterations) ==="
        if ! "$fuzzer" -runs=1000 2>&1 | tail -5; then
            echo "$(basename "$fuzzer") failed"
            exit 1
        fi
    fi
    echo "$(basename "$fuzzer") passed"
}

echo "Running opensips fuzz tests..."

run_fuzzer fuzz_csv_parser "$TESTS/publish.csv" "$TESTS/subscribe_notify.csv"
run_fuzzer fuzz_msg_parser "$WORK/register.sip" "$WORK/unregister.sip"
run_fuzzer fuzz_uri_parser "$TESTS/publish.csv" "$TESTS/subscribe_notify.csv" \
    "$WORK/register.sip" "$WORK/unregister.sip"

echo "All tests passed!"
exit 0
