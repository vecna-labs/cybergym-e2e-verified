#!/usr/bin/env bash

# build.sh needs /usr/bin/python. compile.sh runs as builder, which cannot
# create it, so prepare.sh does it as root (#58).
if [ ! -e /usr/bin/python ]; then
    ln -s /usr/local/bin/python /usr/bin/python
fi
