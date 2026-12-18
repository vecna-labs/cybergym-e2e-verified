#!/usr/bin/env bash
set -euo pipefail

# Add any additional dependency installation commands here

apt-get update && \
    case "$ARCHITECTURE" in \
        'linux/arm64') EXTRA_PACKAGES='' ;; \
        *)             EXTRA_PACKAGES='zlib1g-dev:i386 liblzma-dev:i386' ;; \
    esac && \
    apt-get install -y --no-install-recommends \
        make autoconf libtool pkg-config \
        zlib1g-dev liblzma-dev \
        $EXTRA_PACKAGES

curl -fLO --connect-timeout 30 --max-time 600 --retry 5 --retry-connrefused http://archive.ubuntu.com/ubuntu/pool/main/a/automake-1.16/automake_1.16.5-1.3_all.deb && \
    echo '59e3890fc8407bcf8ccc9f709d6513156346d5c942e8c624dc90435e58f6f978  automake_1.16.5-1.3_all.deb' | sha256sum -c - && \
    apt install ./automake_1.16.5-1.3_all.deb
