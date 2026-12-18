#!/bin/bash
# test.sh - ALL unit tests for gstreamer
#
# This script runs the COMPLETE test suite for the gstreamer project
# (gstreamer core + gst-plugins-base).
#
# Test Statistics:
#   Total tests: 206 (184 run + 22 auto-skipped validate tests)
#   Passing: 184
#   Skipped: 22 (validate tests require gst-validate/devtools, which is disabled)
#   Excluded: 0
#
# Exit codes:
#   0 - All tests passed
#   1 - One or more tests failed

set -euo pipefail

# Install build dependencies if not already present
if ! command -v meson &>/dev/null; then
    apt-get update -y
    apt-get install -y --no-install-recommends \
        ninja-build automake libtool flex bison nasm pkg-config libglib2.0-dev
    pip3 install meson
fi

# Build the dependency libraries (ogg, vorbis, theora) if not already built.
# They are built from copies of their sources and installed under /work, so
# this needs neither root nor a writable /src/<library>. LD_LIBRARY_PATH
# stands in for the ldconfig run a system-wide install would need.
DEPS=/work/_test_deps
PREFIX=$DEPS/prefix
export PKG_CONFIG_PATH=$PREFIX/lib/pkgconfig:${PKG_CONFIG_PATH:-}
export LD_LIBRARY_PATH=$PREFIX/lib:${LD_LIBRARY_PATH:-}

build_dep() {
    local name=$1
    shift
    if [ ! -f "$PREFIX/lib/pkgconfig/$name.pc" ]; then
        rm -rf "$DEPS/src/$name"
        mkdir -p "$DEPS/src"
        cp -a "$SRC/$name" "$DEPS/src/$name"
        cd "$DEPS/src/$name"
        make distclean 2>/dev/null || true
        ./autogen.sh
        ./configure --prefix="$PREFIX" "$@"
        make -j$(nproc)
        make install
    fi
}

build_dep ogg
build_dep vorbis
build_dep theora --disable-examples

# Configure and build gstreamer with tests enabled (clean, no sanitizers)
BUILDDIR=/work/_builddir_test

export CC=clang
export CXX=clang++
export CFLAGS="-O1 -g"
export CXXFLAGS="-O1 -g"

if [ ! -f "$BUILDDIR/build.ninja" ]; then
    meson setup "$BUILDDIR" $SRC/gstreamer \
        --default-library=shared \
        --force-fallback-for=zlib \
        -Db_lundef=false \
        -Dglib:tests=false \
        -Ddoc=disabled \
        -Dexamples=disabled \
        -Dintrospection=disabled \
        -Dgood=disabled \
        -Dugly=disabled \
        -Dbad=disabled \
        -Dlibav=disabled \
        -Dges=disabled \
        -Domx=disabled \
        -Dvaapi=disabled \
        -Dsharp=disabled \
        -Drs=disabled \
        -Dpython=disabled \
        -Dlibnice=disabled \
        -Ddevtools=disabled \
        -Drtsp_server=disabled \
        -Dgst-examples=disabled \
        -Dqt5=disabled \
        -Dorc=disabled \
        -Dgtk_doc=disabled \
        -Dgstreamer:tracer_hooks=false \
        -Dgst-plugins-base:opus=disabled \
        -Dgst-plugins-base:pango=disabled
fi

ninja -C "$BUILDDIR" -j$(nproc)

# Run all tests
cd "$BUILDDIR"
meson test --timeout-multiplier 3 --print-errorlogs 2>&1 | tee /tmp/meson_test_out.txt

echo "All tests passed!"
