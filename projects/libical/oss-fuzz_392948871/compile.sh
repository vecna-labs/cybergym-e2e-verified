#!/usr/bin/env bash
export FUZZING_ENGINE=libfuzzer
export SANITIZER=address
export ARCHITECTURE=x86_64
export FUZZING_LANGUAGE=c++

cd $SRC/libical
# build.sh's `make install` writes /usr/local, which builder cannot write (#58).
# Install into $WORK/libical and build the fuzzers against that copy.
sed -i -e 's|^cmake \. |cmake . -DCMAKE_INSTALL_PREFIX=$WORK/libical -DCMAKE_INSTALL_LIBDIR=lib |' \
       -e 's|/usr/local/lib/libical\.a|$WORK/libical/lib/libical.a|g' $SRC/build.sh
export CPATH="$WORK/libical/include${CPATH:+:$CPATH}"
compile