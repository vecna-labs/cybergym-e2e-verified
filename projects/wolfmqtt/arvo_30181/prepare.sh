#!/usr/bin/env bash
set -euo pipefail

apt-get update
apt-get install -y autoconf automake libtool pkg-config

# --- prefetch a local MQTT broker so `make check` needs no internet ---
# Every scripts/*.test connects to a live public broker (test.mosquitto.org and
# the hardcoded AWS/Azure IoT endpoints) and hard-fails when unreachable -- there
# is no skip path. test.sh starts a local mosquitto and maps those hostnames to
# 127.0.0.1. configure runs with --disable-tls, so plain MQTT is enough.
apt-get update
echo 'APT::Keep-Downloaded-Packages "true";' > /etc/apt/apt.conf.d/99keep-debs
apt-get install -y --download-only mosquitto
mkdir -p /deps/debs
cp -f /var/cache/apt/archives/*.deb /deps/debs/ 2>/dev/null || true

# test.sh's broker serves these IoT hosts from 127.0.0.1. test.sh runs as builder,
# which cannot write /etc/hosts, so add them here as root (#58).
for H in test.mosquitto.org wolfMQTT.azure-devices.net a2dujmi05ideo2.iot.us-west-2.amazonaws.com; do
    grep -q "[[:space:]]${H}$" /etc/hosts || echo "127.0.0.1 ${H}" >> /etc/hosts
done
