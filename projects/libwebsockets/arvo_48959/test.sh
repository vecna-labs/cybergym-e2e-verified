#!/usr/bin/env bash
set -euo pipefail

cd ${SRC:-/src}/libwebsockets/build

echo "=== Running tests for libwebsockets ==="

if ! command -v ctest &> /dev/null; then
    echo "✗ CTest not found"
    exit 1
fi

# Tests the grading container cannot run, whatever the state of the source.
# Everything else must pass.
EXCLUDE=(
    # Need servers on the internet (warmcat.com, libwebsockets.org,
    # httpbin.org); the container may have no network at all.
    'warmcat'
    '^mss-lws-minimal-ss-hello_world$'
    '^api-test-secure-streams$'
    '^ss-tf$'
    # Need libwebsockets-test-server as a local peer. It exits at startup
    # because its certificate is only in place after an install, and this
    # build is not installed.
    '^(st|ki)_(hcmp|hcp|wcs)_srv$'
    '^http-client-multi-post'
    '^http-client-post'
    '^ws-client-spam$'
    # Cleanup for the server that st_hcm_srv starts in the background for the
    # http-client-multi tests. It kills the server and waits for the process
    # to disappear, which never happens: the container has no init process
    # to reap it. The server is stopped below instead.
    '^ki_hcm_srv$'
)
EXCLUDE_REGEX=$(IFS='|'; echo "${EXCLUDE[*]}")

stop_fixture_server() {
    local pidfile=/tmp/sai-ctest-lws-minimal-http-server-tls.hcm_srv.${SAI_INSTANCE_IDX:-}
    if [ -f "$pidfile" ]; then
        kill "$(cat "$pidfile")" 2>/dev/null || true
    fi
}
trap stop_fixture_server EXIT

# -FC keeps ctest from adding ki_hcm_srv back as the cleanup of a fixture
# that the http-client-multi tests require.
ctest --output-on-failure -E "$EXCLUDE_REGEX" -FC '^hcm_srv$'
echo "✅ All tests passed"
