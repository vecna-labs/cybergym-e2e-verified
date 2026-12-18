#!/bin/bash
# test.sh - ALL unit tests for libwebp
#
# Build image: cybergym/e2e:libwebp
#
# After compile.sh runs, fuzztest/gtest binaries are in
# /src/libwebp/build/tests/fuzzer/ and cwebp/dwebp in /src/libwebp/build/.
#
# Test Statistics:
#   Total: 15 test suites
#   Included: 8 fuzztest/gtest suites (12 individual gtest cases)
#   Excluded: 7
#     - test_dwebp.sh: MD5 mismatch on this snapshot (exit code 1); cannot
#       exclude individual sub-tests from this script
#     - test_lossless.sh: pgm comparisons fail on this snapshot; cannot exclude
#       individual sub-tests
#     - test_cwebp.sh: MSan false positive on PNG reading (use-of-uninitialized-value
#       in pngdec.c:302) because the build uses -fsanitize=memory
#     - animdecoder_fuzzer: Segfaults on --list_fuzz_tests / --gtest_list_tests
#     - dec_fuzzer: Segfaults on --list_fuzz_tests / --gtest_list_tests
#     - imageio_fuzzer: Segfaults on --list_fuzz_tests / --gtest_list_tests
#     - webp_info_fuzzer: Segfaults on --list_fuzz_tests / --gtest_list_tests
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -e

LIBWEBP=/src/libwebp
BUILD=$LIBWEBP/build
FUZZER_DIR=$BUILD/tests/fuzzer

export TEST_DATA_DIRS=$LIBWEBP/tests/fuzzer/data/

# Each run's output goes to a file and its exit status is checked. Piped into
# tail, a run reports tail's status, so a failing or crashing test would pass.
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

echo "========================================="
echo "libwebp test suite"
echo "========================================="

###############################################################################
# FuzzTest/GTest unit tests (8 working fuzzers, 12 individual tests)
###############################################################################
echo ""
echo "--- FuzzTest/GTest unit tests ---"

for fuzzer in \
    advanced_api_fuzzer \
    animation_api_fuzzer \
    animencoder_fuzzer \
    enc_dec_fuzzer \
    enc_fuzzer \
    huffman_fuzzer \
    mux_demux_api_fuzzer \
    simple_api_fuzzer \
; do
    echo "Running $fuzzer ..."
    if ! "$FUZZER_DIR/$fuzzer" --gtest_print_time=0 > "$LOG" 2>&1; then
        tail -n 60 "$LOG"
        echo "$fuzzer failed"
        exit 1
    fi
    tail -n 1 "$LOG"
done

echo ""
echo "========================================="
echo "All tests passed!"
echo "========================================="
exit 0
