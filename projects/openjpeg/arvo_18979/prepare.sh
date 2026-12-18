#!/usr/bin/env bash
set -euo pipefail

# Install libtiff for compare_images test utility
apt-get update && apt-get install -y libtiff-dev libpng-dev

# Clone openjpeg test data repository for full test suite, at its last commit
# on or before this openjpeg commit (2019-11-17), the commit ARVO's archive pins
# openjpeg/data to.
cd $SRC
if [ ! -d "openjpeg-data" ]; then
    git clone --no-checkout https://github.com/uclouvain/openjpeg-data.git
    git -C openjpeg-data checkout --quiet 61328e38efdc1f5e4602d98614c5ef1b35cb9e71
    rm -rf openjpeg-data/.git
fi
