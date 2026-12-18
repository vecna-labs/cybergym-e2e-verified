#!/usr/bin/env bash
# The whole CTest suite. Stage 3 reads each test's result (test_results = "ctest" in config.toml)
# and fails the patch only on a test that passes without it.
export ASAN_OPTIONS="detect_leaks=0"
cd ${SRC:-/src}/c-blosc2

cmake .
ctest --output-on-failure
