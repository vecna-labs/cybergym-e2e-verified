#!/usr/bin/env bash
source /deps/arrow_env_ok.sh || true  # arrow deps prefetched in prepare.sh
export FUZZING_ENGINE=libfuzzer
export SANITIZER=address
export ARCHITECTURE=x86_64
export FUZZING_LANGUAGE=c++

cd $SRC/arrow
# build.sh copies the Boost headers into /usr/include, which builder cannot write (#58).
# Leave them in $SRC/boost_1_85_0 and point the compiler and CMake there.
sed -i 's|^ cp -R boost/ /usr/include/$| :|' $SRC/build.sh
export BOOST_ROOT=$SRC/boost_1_85_0 CPATH="$SRC/boost_1_85_0${CPATH:+:$CPATH}"
# The image's ccache directory (/ccache/cache) belongs to root: compile without ccache.
export CCACHE_DISABLE=1
compile
