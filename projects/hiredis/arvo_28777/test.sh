#!/bin/bash
set -euo pipefail

cd /src/hiredis

echo "Building hiredis test suite..."
make hiredis-test

echo "Verifying test binary was built..."
if [ ! -f hiredis-test ]; then
    echo "ERROR: Test binary was not built"
    exit 1
fi

# Tests that fail here whatever the state of the source. hiredis-test cannot
# skip a single test, so they are tolerated below. Any other failure fails
# this script.
#
# The two RESP3 push tests fail against the redis-server 7 that prepare.sh
# installs: the server sends the invalidation message after the command's
# reply, and the tests expect it before.
KNOWN_FAILS=(
    "We properly handle a NIL invalidation payload"
    "With no handler, PUSH replies come in-band"
)

# "Async connect timeout" connects to an address that must not answer. In a
# container with no network the connect fails at once instead, hiredis-test
# aborts on an assert, and the tests after it do not run. That abort, and no
# other, is tolerated, and only when the probe below finds the address
# unreachable.
BLACKHOLE=192.168.254.254
blackhole_unreachable() {
    local rc=0
    timeout 2 bash -c "exec 3<>/dev/tcp/$BLACKHOLE/6379" 2>/dev/null || rc=$?
    # 124: still connecting when the probe timed out, so there is a route.
    [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]
}

# Run one test command. Succeeds only if it passes, or if everything that
# went wrong is tolerated above.
run_suite() {
    local log rc=0 total last line name known k unexpected=0 count=0
    log=$(mktemp)
    "$@" 2>&1 | tee "$log" || rc=$?
    if [ "$rc" -eq 0 ]; then
        rm -f "$log"
        return 0
    fi

    # Drop the colour codes around PASSED/FAILED.
    sed -i 's/\x1b\[[0-9;]*m//g' "$log"

    while IFS= read -r line; do
        count=$((count + 1))
        name=${line#\#* }
        name=${name%: FAILED}
        known=0
        for k in "${KNOWN_FAILS[@]}"; do
            if [ "$name" = "$k" ]; then
                known=1
            fi
        done
        if [ "$known" -eq 1 ]; then
            echo "KNOWN FAIL (tolerated): $name"
        else
            echo "UNEXPECTED FAIL: $line"
            unexpected=$((unexpected + 1))
        fi
    done < <(grep 'FAILED$' "$log" || true)

    total=$(sed -n 's/^\*\*\* \([0-9][0-9]*\) TESTS FAILED \*\*\*$/\1/p' "$log")
    last=$(grep '^#[0-9]' "$log" | tail -n 1 || true)
    rm -f "$log"

    if [ "$unexpected" -ne 0 ]; then
        echo "ERROR: '$*' had $unexpected unexpected test failures"
        return 1
    fi

    # hiredis-test ran to the end: it exits 1 after "*** N TESTS FAILED ***",
    # and every failure it counted must be one of the lines above.
    if [ "$rc" -eq 1 ] && [ -n "$total" ] && [ "$count" -eq "$total" ]; then
        return 0
    fi

    # hiredis-test aborted in "Async connect timeout" and there is no network.
    if [ "$rc" -eq 134 ] &&
        [[ "$last" =~ ^#[0-9]+\ Async\ connect\ timeout:\ .*test_async_polling.*c-\>err\ ==\ 0 ]] &&
        blackhole_unreachable; then
        echo "KNOWN ABORT (tolerated): Async connect timeout needs a network;" \
            "the tests after it did not run"
        return 0
    fi

    echo "ERROR: '$*' exited with status $rc and no usable test summary"
    return 1
}

# The project's own test.sh starts a private redis-server and runs
# hiredis-test against it over TCP, a Unix socket and an inherited fd.
# stdbuf makes hiredis-test write each result as it happens, so nothing is
# lost if it aborts.
#
# hiredis-test is not also run against the server prepare.sh starts on the
# default port. That would repeat the TCP tests above, and that server cannot
# be relied on: its working directory is the /src that validate.py replaces
# before each stage, so once the throughput tests push it into a background
# save, the save fails and the server refuses every write.
TEST_PREFIX="stdbuf -o0" run_suite ./test.sh

echo "✅ All tests passed (apart from the known failures listed above)"
