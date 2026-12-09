#!/bin/sh
# Builds and runs the lab with $CC (default cc) and $CFLAGS (default -O2).
set -e
cd "$(dirname "$0")"
CC=${CC:-cc}
CFLAGS=${CFLAGS:--O2}
python3 gen_lab_arm.py 200 >/dev/null
python3 gen_nxr_arm.py variants_nxr.h
$CC $CFLAGS -DBK_CURVE=511 -I../src -I../../src -c lab_nxr.c -o lab_nxr.o
$CC $CFLAGS -c lab.c -o lab.o
$CC $CFLAGS lab.o lab_nxr.o -o lab
echo "cpu: $( (sysctl -n machdep.cpu.brand_string 2>/dev/null) || lscpu | grep -m1 '^Model name' | cut -d: -f2- )"
echo "compiler: $($CC --version | head -1)  flags: $CFLAGS"
./lab
echo
echo "9x57 C mul as compiled (instruction mix):"
objdump -d lab_nxr.o 2>/dev/null | awk '/<lab_nxr_mul>:/,/ret/' | awk '{print $3}' | sort | uniq -c | sort -rn | head -12 || true
