#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511: tests non-foldable leaf splits
on sqrn_inter, sqr_inter, and mul_k3_9reg for Clang 18."""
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


def gen_sqrn_inter_nf(split_ks):
    """emit_sqr_n_inter with non-foldable leaf splits."""
    code = gen_curve.emit_sqr_n_inter(LAY, K, C, FOLD)
    for k in split_ks:
        pat = "s%d = (uint64_t)(q >> %d);" % (k + 1, R)
        assert pat in code, pat
        code = code.replace(pat, pat + "\n        if (EXPECT((hc ^ (uint64_t)(size_t)r) == ~(uint64_t)0, 0)) { r->n[0] = hc; return; }", 1)
    return code


def gen_sqr_inter_nf(split_ks, flat=True):
    def sum_tree(terms):
        if len(terms) == 1:
            return terms[0]
        mid = len(terms) // 2
        return "(%s + %s)" % (sum_tree(terms[:mid]), sum_tree(terms[mid:]))

    def col_expr(k):
        ts = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                ts.append("(uint128_t)(a%d * 2) * a%d" % (i, j))
            elif i == j:
                ts.append("(uint128_t)a%d * a%d" % (i, i))
        return " + ".join(ts) if flat else sum_tree(ts)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t h, hc, sc, s, s0, s1, s2_lo, prev_hi, s8, top;")
    w("    uint128_t q, f;")
    w("    q = %s; h = (uint64_t)q & 0x%xULL; hc = (uint64_t)(q >> %d);" % (col_expr(9), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(10), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (col_expr(1), FOLD, M, R))
    if 1 in split_ks:
        w("    if (EXPECT(hc == ~(uint64_t)0, 0)) { r->n[0] = hc; return; }")
    w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(11), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (col_expr(2), FOLD, M, R, M, R))
    if 2 in split_ks:
        w("    if (EXPECT(hc == ~(uint64_t)0, 0)) { r->n[0] = hc; return; }")
    for k in range(3, 8):
        w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(9 + k), M, R))
        w("    q = %s + (uint128_t)h * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (col_expr(k), FOLD, M, R, k, M, R))
        if k in split_ks:
            w("    if (EXPECT(hc == ~(uint64_t)0, 0)) { r->n[0] = hc; return; }")
    w("    q = %s + (uint128_t)hc * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (col_expr(8), FOLD, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("    r->n[8] = s8 + prev_hi;")
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    return "\n".join(o)


def gen_mul_9reg_l4():
    code = gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD)
    code = code.replace(
        "    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];",
        "    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)p13; return; }\n    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];"
    )
    code = code.replace(
        "    sa0 = an[0]+an[6];",
        "    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }\n    sa0 = an[0]+an[6];"
    )
    code = code.replace(
        "    sa0 = an[0]+an[3];",
        "    if (EXPECT(((t2 + h8) >> 63) != 0, 0)) { r->n[0] = t2; return; }\n    sa0 = an[0]+an[3];"
    )
    return code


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
static void mul_9reg(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD) + r'''
}
__attribute__((noinline))
static void mul_9reg_l4(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_9reg_l4() + r'''
}
__attribute__((noinline))
static void sqr_inter_0(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_inter_nf([]) + r'''
}
__attribute__((noinline))
static void sqr_inter_l2(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_inter_nf([3]) + r'''
}
__attribute__((noinline))
static void sqr_inter_l3(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_inter_nf([2, 5]) + r'''
}
__attribute__((noinline))
static void sqrn_inter_0(secp256k1_fe *r, int n) {
''' + gen_sqrn_inter_nf([]) + r'''
}
__attribute__((noinline))
static void sqrn_inter_l2(secp256k1_fe *r, int n) {
''' + gen_sqrn_inter_nf([3]) + r'''
}
__attribute__((noinline))
static void sqrn_inter_l3(secp256k1_fe *r, int n) {
''' + gen_sqrn_inter_nf([2, 5]) + r'''
}

static void bench_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x, y; int rep, i, iters = 1500000; double best = 1e30;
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
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, &x);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    printf("SQR %-18s %6.2f ns  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
static void bench_sqrn(const char *name, void (*fn)(secp256k1_fe*, int)) {
    secp256k1_fe x; int rep, i, iters = 10000; double best = 1e30;
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, 240);
        best = bench_min(best, (double)(bench_now_ns() - t0) / ((double)iters * 240.0));
    }
    printf("SQRN %-17s %6.2f ns/sqr  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
int main(void) {
    bench_mul("9reg (64m)", mul_9reg);
    bench_mul("9reg_l4 (64m)", mul_9reg_l4);
    bench_sqr("inter_0 (55m)", sqr_inter_0);
    bench_sqr("inter_l2 (55m)", sqr_inter_l2);
    bench_sqr("inter_l3 (55m)", sqr_inter_l3);
    bench_sqrn("inter_0 (55m)", sqrn_inter_0);
    bench_sqrn("inter_l2 (55m)", sqrn_inter_l2);
    bench_sqrn("inter_l3 (55m)", sqrn_inter_l3);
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

try:
    dis = subprocess.check_output(["objdump", "-d", binf], text=True, stderr=subprocess.DEVNULL)
    for fn in ("mul_9reg", "mul_9reg_l4", "sqr_inter_0", "sqr_inter_l2", "sqr_inter_l3",
               "sqrn_inter_0", "sqrn_inter_l2", "sqrn_inter_l3"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            br = sum(1 for l in lines if re.search(r"\b(tbz|tbnz|cbz|cbnz|b\.|je|jne|js|jns|jl|jge)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d  br=%2d" % (fn, len(lines), sp, muls, br))
except Exception:
    pass
