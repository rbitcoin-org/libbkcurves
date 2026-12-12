#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511 (9x57): compares portable C
mul / sqr / sqr_n implementations and inspects spill/insn stats."""
import os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import gen_curve

N, R, K = 9, 57, 511
TOP = K - R * (N - 1)   # 55
SHIFT = R * N - K       # 2
C = 0x3f62965
FOLD = C << SHIFT       # 0xfd8a594
M = (1 << R) - 1
TOPM = (1 << TOP) - 1
LAY = gen_curve.LAYOUTS["bk511"]

def gen_mul_k3_9reg_locals():
    """Same as emit_mul_kara3_9reg, but preloads a0..a8, b0..b8 into uint64_t locals."""
    code = gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD)
    decls = ("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(9)) + ";\n" +
             "    uint64_t " + ", ".join("b%d = b->n[%d]" % (i, i) for i in range(9)) + ";")
    code = code.replace("    const uint64_t *an = a->n, *bn = b->n;", decls)
    for i in range(9):
        code = code.replace("an[%d]" % i, "a%d" % i).replace("bn[%d]" % i, "b%d" % i)
    return code

def gen_mul_k3_lowpar():
    """Carry-free 2-way split 3-way Karatsuba (64 muls) for mag <= 1 x mag <= 1
    inputs (limbs <= 2*M, top <= 2*TOPM): ZERO serial c >>= 57 chains!"""
    o = []
    w = o.append
    def block(a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        return [
            "(uint128_t)sa0 * sb0",
            "(uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0",
            "(uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0",
            "(uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1",
            "(uint128_t)sa2 * sb2",
        ]
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, q, f, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t s0, s1, s2, s3, s4, s5, s6, s7, s8, top;")
    e = block("an[6]", "an[7]", "an[8]", "bn[6]", "bn[7]", "bn[8]")
    w("    v = %s; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;" % e[0])
    w("    v = %s; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;" % e[1])
    w("    v = %s; p14 = v; p8 = (uint128_t)0 - v; p11 = (uint128_t)0 - v;" % e[2])
    w("    v = %s; p15 = v; p9 -= v; p12 -= v;" % e[3])
    w("    v = %s; p16 = v; p10 -= v; p13 -= v;" % e[4])
    e = block("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s; p10 += %s; p11 += %s; p12 += %s; p13 += %s;" % tuple(e))
    e = block("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    # Carry-free 2-way split on p11..p16 -> h2..h8!
    w("    v = %s; p5 = (uint128_t)0 - v; p8 += v; q = p11 - v; h2 = (uint64_t)q & 0x%xULL; h3 = (uint64_t)(q >> %d);" % (e[2], M, R))
    w("    v = %s; p6 -= v; p9 += v; q = p12 - v; h3 += (uint64_t)q & 0x%xULL; h4 = (uint64_t)(q >> %d);" % (e[3], M, R))
    w("    v = %s; p7 -= v; p10 += v; q = p13 - v; h4 += (uint64_t)q & 0x%xULL; h5 = (uint64_t)(q >> %d);" % (e[4], M, R))
    w("    h5 += (uint64_t)p14 & 0x%xULL; h6 = (uint64_t)(p14 >> %d);" % (M, R))
    w("    h6 += (uint64_t)p15 & 0x%xULL; h7 = (uint64_t)(p15 >> %d);" % (M, R))
    w("    h7 += (uint64_t)p16 & 0x%xULL; h8 = (uint64_t)(p16 >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    e = block("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s; p7 += %s; p8 += %s; p9 += %s; p10 += %s;" % tuple(e))
    e = block("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    w("    v = %s; p3 += v; p6 -= v; q = p9 - v; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; q = p10 - v; h1 += (uint64_t)q & 0x%xULL; h2 += (uint64_t)(q >> %d);" % (e[4], M, R))
    w("    v = %s; p3 -= v; p6 -= v; q = v + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (e[0], FOLD, M, R))
    w("    v = %s; p4 -= v; p7 -= v; q = v + (uint128_t)h1 * 0x%xULL; s1 += (uint64_t)q & 0x%xULL; s2 = (uint64_t)(q >> %d);" % (e[1], FOLD, M, R))
    w("    v = %s; p5 -= v; p8 -= v; q = v + (uint128_t)h2 * 0x%xULL; s2 += (uint64_t)q & 0x%xULL; s3 = (uint64_t)(q >> %d);" % (e[2], FOLD, M, R))
    e = block("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
    w("    q = p3 + (%s) + (uint128_t)h3 * 0x%xULL; s3 += (uint64_t)q & 0x%xULL; s4 = (uint64_t)(q >> %d);" % (e[0], FOLD, M, R))
    w("    q = p4 + (%s) + (uint128_t)h4 * 0x%xULL; s4 += (uint64_t)q & 0x%xULL; s5 = (uint64_t)(q >> %d);" % (e[1], FOLD, M, R))
    w("    q = p5 + (%s) + (uint128_t)h5 * 0x%xULL; s5 += (uint64_t)q & 0x%xULL; s6 = (uint64_t)(q >> %d);" % (e[2], FOLD, M, R))
    w("    q = p6 + (%s) + (uint128_t)h6 * 0x%xULL; s6 += (uint64_t)q & 0x%xULL; s7 = (uint64_t)(q >> %d);" % (e[3], FOLD, M, R))
    w("    q = p7 + (%s) + (uint128_t)h7 * 0x%xULL; s7 += (uint64_t)q & 0x%xULL; s8 = (uint64_t)(q >> %d);" % (e[4], FOLD, M, R))
    w("    q = p8 + (uint128_t)h8 * 0x%xULL; s8 += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (FOLD, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, 8):
        w("    r->n[%d] = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("    r->n[8] = s8 + (s7 >> %d);" % R)
    return "\n".join(o)

src = r'''
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define BK_CURVE 511
#include "bk_curve.h"
#include "field_impl.h"
#include "testdata/bk511.h"
#include "../perf/bench_timer.h"

__attribute__((noinline))
static void mul_k3_9reg(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD) + r'''
}
__attribute__((noinline))
static void mul_k3_9reg_loc(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_9reg_locals() + r'''
}
__attribute__((noinline))
static void mul_k3_lowpar(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_lowpar() + r'''
}
__attribute__((noinline))
static void sqr_low_nod(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD, flat=False) + r'''
}
__attribute__((noinline))
static void sqr_low_flat(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD, flat=True) + r'''
}

static void check_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*), int b8) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r; unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]); secp256k1_fe_set_bytes_limit(&b, td_fe_b[i]);
        fn(&r, &a, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_mul[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
    }
    if (b8) {
        secp256k1_fe a, b, r; unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_get_bounds(&a, 8); secp256k1_fe_get_bounds(&b, 8);
        fn(&r, &a, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_bounds[0], BK_FE_BYTES) != 0) { printf("FAIL %s bounds(8)\n", name); exit(1); }
    }
}
static void bench_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*), int b8) {
    secp256k1_fe x, y; int rep, i, iters = 1500000; double best = 1e30;
    check_mul(name, fn, b8);
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]); secp256k1_fe_set_bytes_limit(&y, td_fe_b[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, &x, &y);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    printf("MUL %-18s %6.2f ns  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
static void bench_sqr(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x; int rep, i, iters = 1500000; double best = 1e30;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, r; unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]);
        fn(&r, &a); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_sqr[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
    }
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, &x);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    printf("SQR %-18s %6.2f ns  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
int main(void) {
    bench_mul("k3_9reg (64m)", mul_k3_9reg, 1);
    bench_mul("k3_9reg_loc (64m)", mul_k3_9reg_loc, 1);
    bench_mul("k3_lowpar (64m,m1)", mul_k3_lowpar, 0);
    bench_sqr("low_nod (55m,m<=2)", sqr_low_nod);
    bench_sqr("low_flat (55m,m<=2)", sqr_low_flat);
    return 0;
}
'''

cc = os.environ.get("CC", "cc")
bk_dir = os.path.join(HERE, "..")
cfile = os.path.join(bk_dir, "build", "probe_kernels.c")
binf = os.path.join(bk_dir, "build", "probe_kernels")
os.makedirs(os.path.join(bk_dir, "build"), exist_ok=True)
with open(cfile, "w") as f:
    f.write(src)
subprocess.check_call([cc, "-O2", "-I" + os.path.join(bk_dir, "src"), "-I" + os.path.join(bk_dir, "..", "src"), cfile, "-o", binf])
cmd = [binf]
if subprocess.call(["sh", "-c", "command -v taskset >/dev/null 2>&1 && taskset -c 1 true 2>/dev/null"]) == 0:
    cmd = ["taskset", "-c", "1", binf]
subprocess.check_call(cmd)

# Print disassembly stats (insn count, stack spills) when objdump is available.
try:
    dis = subprocess.check_output(["objdump", "-d", binf], text=True, stderr=subprocess.DEVNULL)
    for fn in ("mul_k3_9reg", "mul_k3_9reg_loc", "mul_k3_lowpar", "sqr_low_nod", "sqr_low_flat"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d" % (fn, len(lines), sp, muls))
except Exception:
    pass
