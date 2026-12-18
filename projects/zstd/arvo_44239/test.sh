#!/bin/bash
# test.sh - Unit tests for zstd
#
# Runs part of the zstd test suite (tests/Makefile), built from the sources
# in /src/zstd:
#   - fuzzer: API unit tests, then 200 randomized tests with a fixed seed
#   - zstreamtest: streaming API unit tests, then 200 randomized tests with a
#     fixed seed
#   - make check: CLI tests (playTests.sh without its long tests)
#
# Not run: the benchmarks (fullbench, paramgrill), the 32-bit and valgrind
# variants, and the other targets of `make test`.
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -euo pipefail

cd ${SRC:-/src}/zstd

echo "=== Building test programs ==="
make -C tests -j$(nproc) fuzzer zstreamtest

echo "=== fuzzer: unit tests and randomized tests ==="
./tests/fuzzer -s1 -i200

echo "=== zstreamtest: unit tests and randomized tests ==="
./tests/zstreamtest -s1 -i200

echo "=== CLI tests (make check) ==="
make -C tests check

echo ""
echo "All tests passed!"
