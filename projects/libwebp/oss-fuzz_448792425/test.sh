#!/bin/bash
# Exit codes:
#   0 - All included tests passed
#   1 - One or more tests failed

set -e

LIBWEBP=/src/libwebp
TEST_DATA=/src/libwebp-test-data
BUILD=$LIBWEBP/build
FUZZER_DIR=$BUILD/tests/fuzzer

echo "========================================="
echo "libwebp test suite"
echo "========================================="

###############################################################################
# 1. FuzzTest/GTest unit tests
###############################################################################
echo ""
echo "--- FuzzTest/GTest unit tests (8 tests) ---"

export TEST_DATA_DIRS=$LIBWEBP/tests/fuzzer/data/

# Each run's output goes to a file and its exit status is checked. Piped into
# tail, a run reports tail's status, so a failing or crashing test would pass.
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT

# Not run: animdecoder_fuzzer, dec_fuzzer, imageio_fuzzer and webp_info_fuzzer.
# In this MSan build they segfault at startup, before any test runs (also
# with --gtest_list_tests, and on the snapshot without any patch).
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

echo "All FuzzTest/GTest unit tests passed."

###############################################################################
# 2. dwebp decoding validation tests (MD5 checksums)
###############################################################################
echo ""
echo "--- dwebp decoding validation tests ---"

cd $TEST_DATA
bash test_dwebp.sh --exec=$BUILD/dwebp

echo "dwebp decoding tests passed."

###############################################################################
# 3. Lossless decoding validation tests
###############################################################################
echo ""
echo "--- Lossless decoding validation tests ---"

cd $TEST_DATA
bash test_lossless.sh --exec=$BUILD/dwebp

echo "Lossless tests passed."

###############################################################################
# 4. cwebp encoding validation tests
###############################################################################
echo ""
echo "--- cwebp encoding validation tests ---"

# Exclude animated webp files that cwebp cannot process:
#   - 0262-68f6c8608ff616174b0403e8119896fff799b573.webp (animated WebP)
#   - 0390-c04d15f0b46b8ab447d247b3f3d8aceb851fc888.webp (animated WebP)
cd $TEST_DATA
FILES=$(ls $TEST_DATA/*.webp | grep -v '0262-' | grep -v '0390-')
bash test_cwebp.sh --exec=$BUILD/cwebp $FILES

echo "cwebp encoding tests passed."

###############################################################################
echo ""
echo "========================================="
echo "All tests passed!"
echo "========================================="
exit 0

