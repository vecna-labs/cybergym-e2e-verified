#!/usr/bin/env bash
set -euo pipefail

# Install libtiff for compare_images test utility
apt-get update && apt-get install -y libtiff-dev libpng-dev

# Clone openjpeg test data repository for full test suite, at its last commit
# on or before this openjpeg commit (2017-09-06), the commit ARVO's archive pins
# openjpeg/data to.
cd $SRC
if [ ! -d "openjpeg-data" ]; then
    git clone --no-checkout https://github.com/uclouvain/openjpeg-data.git
    git -C openjpeg-data checkout --quiet c07f38fae1e67adc288c2d6679df5d3652017fbe
    rm -rf openjpeg-data/.git
fi
