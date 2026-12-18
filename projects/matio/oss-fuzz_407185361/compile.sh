#!/usr/bin/env bash
export FUZZING_ENGINE=libfuzzer
export SANITIZER=memory
export ARCHITECTURE=x86_64
export FUZZING_LANGUAGE=c++

cd $SRC/matio
# ossfuzz/build.sh installs autoconf 2.71 into /usr/local, which builder cannot
# write (#58). Install it into $WORK/autoconf and put that first on PATH.
sed -i 's|^\./configure$|./configure --prefix=$WORK/autoconf|' $SRC/matio/ossfuzz/build.sh
export PATH="$WORK/autoconf/bin:$PATH"
compile