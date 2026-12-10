#!/bin/bash
# Compile every source that includes the 8x64 assembly with each compiler and
# flag set: the inline asm's register needs depend on the calling context, so
# a kernel that builds at -O2 can fail at -O0, -O3 or with a frame pointer.
#   CCS="gcc clang" bk/lab/compile_matrix.sh
set -u
cd "$(git rev-parse --show-toplevel)/bk"
CCS=${CCS:-cc}
NATIVE="-march=native"
case $(uname -m) in arm64|aarch64) NATIVE="-mcpu=native";; esac
FLAGS=("-O0" "-O1" "-O2" "-O3" "-Os" "-O2 -fno-omit-frame-pointer" "-O0 -fno-omit-frame-pointer" "-O3 $NATIVE")
out=$(mktemp)
fail=0
for cc in $CCS; do
    for f in "${FLAGS[@]}"; do
        for src in src/tests.c src/bk511.c src/test_fe8_kernel.c src/test_verify.c perf/fe_bench_one.c perf/verify_bench_one.c; do
            std="-std=c89"
            case $src in perf/*) std="";; esac  # the timers need POSIX
            if ! $cc $f $std -DBK_CURVE=511 -DBK_FE_8X64 -DBK_FE8_ASM -DBENCH_FE8_ASM -DECMULT_WINDOW_SIZE=15 \
                -DBK_API_PREFIX=bk511a8_ -DBENCH_PREFIX=bk511a8_ -DBENCH_ENTRY=x -DBENCH_TAG=t \
                -Isrc -I../src -I../include -c "$src" -o /dev/null >"$out" 2>&1; then
                echo "FAIL $cc $f $src: $(grep -m1 error "$out")"
                fail=1
            fi
        done
    done
    echo "$cc ($($cc --version | head -1)): ${#FLAGS[@]} flag sets done"
done
exit $fail
