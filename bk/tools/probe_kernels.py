#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511 (9x57): tests LEAF basic-block
splitting (zero function calls) on mul, sqr_low, and sqr_n for Clang 18."""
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


def gen_sqr_low_leaf(splits):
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
        return sum_tree(ts)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t " + ", ".join("h%d" % i for i in range(N)) + ";")
    w("    uint64_t " + ", ".join("s%d" % i for i in range(N)) + ", top;")
    w("    uint128_t q, f;")
    w("    q = %s; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (col_expr(N), M, R))
    for k in range(1, N - 2):
        w("    q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(N + k), k, M, k + 1, R))
        if ("h%d" % (k + 1)) in splits:
            w("    if (EXPECT((h%d >> 63) != 0, 0)) { r->n[0] = h%d; return; }" % (k + 1, k + 1))
    w("    q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(2 * N - 2), N - 2, M, N - 1, R))
    if "h8" in splits:
        w("    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }")
    w("    q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    for k in range(1, N - 1):
        w("    q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr(k), k, FOLD, k, M, k + 1, R))
        if ("s%d" % (k + 1)) in splits:
            w("    if (EXPECT((s%d >> 63) != 0, 0)) { r->n[0] = s%d; return; }" % (k + 1, k + 1))
    w("    q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr(N - 1), N - 1, FOLD, N - 1, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s%d >> %d) * 0x%xULL; s%d &= 0x%xULL;" % (FOLD, N - 1, TOP, C, N - 1, TOPM))
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, N - 1):
        w("    r->n[%d] = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("    r->n[%d] = s%d + (s%d >> %d);" % (N - 1, N - 1, N - 2, R))
    return "\n".join(o)


def gen_mul_lowpar_leaf(splits, use_3x3=False):
    code = gen_curve.emit_mul_kara3_lowpar(LAY, K, C, FOLD, serial_s=False, use_3x3=use_3x3, leaf_split=("m1" in splits))
    if "m0" in splits:
        code = code.replace(
            "    sa0 = an[0]+an[3];",
            "    if (EXPECT((sc >> 63) != 0, 0)) { r->n[0] = sc; return; }\n    sa0 = an[0]+an[3];"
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
static void mul_k3_9reg(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD) + r'''
}
__attribute__((noinline))
static void mul_lowpar_leaf2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"m1"}) + r'''
}
__attribute__((noinline))
static void mul_lowpar_leaf3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"m1", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_k3x3_leaf2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"m1"}, use_3x3=True) + r'''
}
__attribute__((noinline))
static void sqr_low_nod(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD, flat=False) + r'''
}
__attribute__((noinline))
static void sqr_low_leaf2(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_leaf({"h8"}) + r'''
}
__attribute__((noinline))
static void sqr_low_leaf4(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_leaf({"h4", "h8", "s4"}) + r'''
}
__attribute__((noinline))
static void sqrn_orig(secp256k1_fe *r, int n) {
''' + gen_curve.emit_sqr_n_lowspill(LAY, K, C, FOLD, use_d=False, flat=False, leaf_split=False) + r'''
}
__attribute__((noinline))
static void sqrn_leaf2(secp256k1_fe *r, int n) {
''' + gen_curve.emit_sqr_n_lowspill(LAY, K, C, FOLD, use_d=False, flat=False, leaf_split=True) + r'''
}

static void check_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r, r2; unsigned char buf[BK_FE_BYTES], buf2[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]); secp256k1_fe_set_bytes_limit(&b, td_fe_b[i]);
        fn(&r, &a, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_mul[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
        secp256k1_fe_sub(&b, &a, &b, 6);
        secp256k1_fe_mul(&r2, &a, &b); secp256k1_fe_normalize(&r2); secp256k1_fe_get_bytes(buf2, &r2);
        r = a; fn(&r, &r, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, buf2, BK_FE_BYTES) != 0) { printf("FAIL %s sub6 [%d]\n", name, i); exit(1); }
    }
}
static void bench_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x, y; int rep, i, iters = 1500000; double best = 1e30;
    check_mul(name, fn);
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
        r = a; fn(&r, &r); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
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
    bench_mul("k3_9reg (64m)", mul_k3_9reg);
    bench_mul("lowpar_leaf2 (64m)", mul_lowpar_leaf2);
    bench_mul("lowpar_leaf3 (64m)", mul_lowpar_leaf3);
    bench_mul("k3x3_leaf2 (46m)", mul_k3x3_leaf2);
    bench_sqr("low_nod (55m)", sqr_low_nod);
    bench_sqr("low_leaf2 (55m)", sqr_low_leaf2);
    bench_sqr("low_leaf4 (55m)", sqr_low_leaf4);
    bench_sqrn("orig (55m)", sqrn_orig);
    bench_sqrn("leaf2 (55m)", sqrn_leaf2);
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
    for fn in ("mul_k3_9reg", "mul_lowpar_leaf2", "mul_lowpar_leaf3", "mul_k3x3_leaf2",
               "sqr_low_nod", "sqr_low_leaf2", "sqr_low_leaf4", "sqrn_orig", "sqrn_leaf2"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            br = sum(1 for l in lines if re.search(r"\b(tbz|tbnz|cbz|cbnz|b\.|je|jne|js|jns|jl|jge)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d  br=%2d" % (fn, len(lines), sp, muls, br))
except Exception:
    pass
