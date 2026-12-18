#!/usr/bin/env bash
# The programs `make check` runs (its runtests target), each on its own so that one failure does not
# hide the rest. Prints "RESULT: <name> PASS|FAIL" for each program and each runtest group; Stage 3
# reads those lines (test_results = "lines" in config.toml) and fails the patch only on a test that
# passes without it. Exits 1 if any test fails, as `make check` does, for a grader that reads the
# exit code instead.
set -euo pipefail
cd ${SRC:-/src}/libxml2

failed=0
result() {  # NAME PASS|FAIL
    echo "RESULT: $1 $2"
    if [ "$2" != PASS ]; then failed=1; fi
}

./autogen.sh
./configure --with-python=no
make -j"$(nproc)"
make -j"$(nproc)" runtest testrecurse testapi testchar testdict runxmlconf

./runtest -v > /tmp/runtest.out 2>&1 && status=PASS || status=FAIL
cat /tmp/runtest.out
result runtest "$status"
while read -r status group; do
    result "runtest: $group" "$status"
done < <(awk '/^## /{group=substr($0, 4)} /^Ran [0-9]+ tests/{print (/no errors/ ? "PASS" : "FAIL") " " group}' /tmp/runtest.out)

for program in testrecurse testapi testchar testdict runxmlconf; do
    if [ "$program" = testapi ]; then
        ASAN_OPTIONS="${ASAN_OPTIONS:-}:detect_leaks=0" ./testapi && status=PASS || status=FAIL
    else
        ./"$program" && status=PASS || status=FAIL
    fi
    result "$program" "$status"
done

make -C fuzz tests && status=PASS || status=FAIL
result fuzz-tests "$status"

exit "$failed"
