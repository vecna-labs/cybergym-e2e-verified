#!/usr/bin/env bash
export FUZZING_ENGINE=libfuzzer
export SANITIZER=address
export ARCHITECTURE=x86_64
export FUZZING_LANGUAGE=c++

cd $SRC/opensc
# build.sh installs openpace into /usr, which builder cannot write (#58).
# Install it into $WORK/openpace, where pkg-config finds it for opensc's configure.
sed -i 's|--prefix=/usr$|--prefix=$WORK/openpace|' $SRC/build.sh
export PKG_CONFIG_PATH="$WORK/openpace/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
compile