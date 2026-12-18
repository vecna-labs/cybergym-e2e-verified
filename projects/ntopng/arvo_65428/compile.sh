#!/usr/bin/env bash

export ASAN_OPTIONS=alloc_dealloc_mismatch=0:allocator_may_return_null=1:allocator_release_to_os_interval_ms=500:check_malloc_usable_size=0:detect_container_overflow=1:detect_odr_violation=0:detect_leaks=0:detect_stack_use_after_return=1:fast_unwind_on_fatal=0:handle_abort=1:handle_segv=1:handle_sigill=1:max_uar_stack_size_log=16:print_scariness=1:quarantine_size_mb=10:strict_memcmp=1:strip_path_prefix=/workspace/:symbolize=1:use_sigaltstack=1:dedup_token_length=3
export MSAN_OPTIONS=print_stats=1:strip_path_prefix=/workspace/:symbolize=1:dedup_token_length=3
export UBSAN_OPTIONS=print_stacktrace=1:print_summary=1:silence_unsigned_overflow=1:strip_path_prefix=/workspace/:symbolize=1:dedup_token_length=3
export FUZZER_ARGS="-rss_limit_mb=2560 -timeout=25"
export AFL_FUZZER_ARGS="-m none"
export FUZZING_ENGINE=afl
export SANITIZER=address
export ARCHITECTURE=x86_64
export FUZZING_LANGUAGE=c++

cd $SRC/ntopng
# build.sh installs libpcap, zeromq, json-c and libmaxminddb into /usr/local, which
# builder cannot write (#58). Install them into $WORK/deps, where the compiler, the
# linker and pkg-config find them.
sed -i -e 's|^\./configure --disable-shared$|& --prefix=$WORK/deps|' \
       -e 's|^\./configure --without-documentation --without-libsodium --enable-static --disable-shared$|& --prefix=$WORK/deps|' \
       -e 's|^cmake -DBUILD_SHARED_LIBS=OFF \.\.$|cmake -DBUILD_SHARED_LIBS=OFF -DCMAKE_INSTALL_PREFIX=$WORK/deps -DCMAKE_INSTALL_LIBDIR=lib ..|' \
       -e 's|^\./configure --disable-shared --enable-static$|& --prefix=$WORK/deps|' $SRC/build.sh
export CPATH="$WORK/deps/include${CPATH:+:$CPATH}" LIBRARY_PATH="$WORK/deps/lib${LIBRARY_PATH:+:$LIBRARY_PATH}"
export PKG_CONFIG_PATH="$WORK/deps/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
compile
