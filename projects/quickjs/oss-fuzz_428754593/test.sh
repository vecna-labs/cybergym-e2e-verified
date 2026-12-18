#!/bin/bash
# test.sh - Unit tests for quickjs (excluding tests/test_bjson.js)
#
# Build image: cybergym/e2e:quickjs
#
# Test Statistics:
#   Total: 10 | Included: 9 | Excluded: 1
#
# Excluded test:
#   - tests/test_bjson.js: the reference patch removes the non-standard
#     String.prototype.__quote() and updates tests/test_bjson.js to use
#     JSON.stringify(), while Stage 3 restores tests/ (immutable_files).
#     The restored tests/test_bjson.js line 89 calls a.__quote() and fails
#     on the patched engine.
#
# Tests run (derived from `make -n test`, excluding tests/test_bjson.js):
#   1. test_closure.js
#   2. test_language.js
#   3. test_builtin.js (--std)
#   4. test_loop.js
#   5. test_bigint.js
#   6. test_cyclic_import.js
#   7. test_worker.js
#   8. test_std.js
#   9. test_point.js (examples)
#
# Exit codes:
#   0 - All included tests passed
#   1 - One or more tests failed or Makefile test list could not be read

set -e

cd /src/quickjs

# Unset fuzzer-related CFLAGS that are incompatible with gcc
unset CFLAGS
unset CXXFLAGS
unset LDFLAGS

# Clean any objects built with wrong flags
make clean 2>/dev/null || true

# Build qjs and test dependencies
make qjs tests/bjson.so examples/point.so

# Derive test commands from the Makefile at run time and skip only tests/test_bjson.js
test_plan=$(make -n test)
ran=0
while IFS= read -r cmd; do
    case "$cmd" in
        *tests/test_bjson.js*)
            continue
            ;;
        *./qjs*)
            read -ra argv <<< "$cmd"
            echo "+ ${argv[*]}"
            "${argv[@]}"
            ran=$((ran + 1))
            ;;
    esac
done <<< "$test_plan"

if [ "$ran" -lt 9 ]; then
    echo "ERROR: expected at least 9 test commands to run, ran $ran" >&2
    exit 1
fi

echo "All tests passed!"
exit 0
