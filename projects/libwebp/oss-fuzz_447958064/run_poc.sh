#!/usr/bin/env bash
export FUZZING_ENGINE=libfuzzer
export SANITIZER=address
export ARCHITECTURE=x86_64
export FUZZING_LANGUAGE=c++

POC_PATH="${1:-$SRC/poc.bin}"
rc=0
OUTPUT=$(/out/advanced_api_fuzzer@AdvancedApi.AdvancedApiTest "$POC_PATH" 2>&1) || rc=$?
echo "$OUTPUT"
if [ "$rc" -ne 0 ]; then
    exit "$rc"
elif echo "$OUTPUT" | grep -q "SUMMARY"; then
    exit 1
fi
exit 0
