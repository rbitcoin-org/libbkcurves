#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511 (9x57): finds optimal leaf BB
splits for mul and optimal low-spill sqr_n for Clang 18 on Neoverse-N2."""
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


def gen_mul_lowpar_leaf(splits, use_3x3=False):
    code = gen_curve.emit_mul_kara3_lowpar(
        LAY, K, C, FOLD, serial_s=False, use_3x3=use_3x3,
        leaf_split=(2 if ("m0" in splits and "m1" in splits) else (1 if "m1" in splits else 0))
    )
    if "d12" in splits:
        code = code.replace(
            "    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];",
            "    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)p13; return; }\n    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];"
        )
    if "d02" in splits:
        code = code.replace(
            "    sa0 = an[0]; sa1 = an[1]; sa2 = an[2];",
            "    if (EXPECT(((uint64_t)(p10 >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)p10; return; }\n    sa0 = an[0]; sa1 = an[1]; sa2 = an[2];"
        )
    if "m2" in splits:
        code = code.replace(
            "    sa0 = an[3]+an[6];",
            "    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)p13; return; }\n    sa0 = an[3]+an[6];"
        )
    return code


def gen_mul_k3_9reg_leaf3():
    code = gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD)
    code = code.replace(
        "    sa0 = an[0]+an[6];",
        "    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }\n    sa0 = an[0]+an[6];"
    )
    code = code.replace(
        "    sa0 = an[0]+an[3];",
        "    if (EXPECT((uint64_t)c == ~(uint64_t)0, 0)) { bk_fe_mul_inner(r, a, b); return; }\n    sa0 = an[0]+an[3];"
    )
    return code


def gen_sqrn_inter(flat=False):
    """Interleaved carry-free sqr_n register loop: eliminates h0..h8 (9 regs -> 1 reg hc)."""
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
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + ";")
    w("    int iter;")
    w("    if (n <= 0) return;")
    w("    bk_fe_sqr_body(r, r);")
    w("    if (n == 1) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 1; iter < n; iter++) {")
    w("        uint64_t h, hc, " + ", ".join("s%d" % i for i in range(N)) + ", top;")
    w("        uint128_t q, f;")
    w("        q = %s; h = (uint64_t)q & 0x%xULL; hc = (uint64_t)(q >> %d);" % (col_expr(9), M, R))
    w("        q = %s + (uint128_t)h * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    for k in range(1, 8):
        w("        q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(9 + k), M, R))
        w("        q = %s + (uint128_t)h * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr(k), FOLD, k, M, k + 1, R))
    w("        q = %s + (uint128_t)hc * 0x%xULL; s8 += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr(8), FOLD, M, R))
    w("        f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("        a0 = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); a1 = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("        a2 = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, 8):
        w("        a%d = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("        a8 = s8 + (s7 >> %d);" % R)
    w("    }")
    w("    " + " ".join("r->n[%d] = a%d;" % (i, i) for i in range(N)))
    return "\n".join(o)


def gen_sqrn_body_reg():
    """Serial carry-chain sqr_n in registers (no r->n memory traffic per iter,
    zero h0..h8, serial c prevents Clang 18 from hoisting all 17 columns)."""
    def col_expr(k):
        ts = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                ts.append("(uint128_t)(a%d * 2) * a%d" % (i, j))
            elif i == j:
                ts.append("(uint128_t)a%d * a%d" % (i, i))
        return " + ".join(ts)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + ";")
    w("    int iter;")
    w("    if (n <= 0) return;")
    w("    bk_fe_sqr_body(r, r);")
    w("    if (n == 1) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 1; iter < n; iter++) {")
    w("        uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u;")
    w("        uint128_t c, d;")
    w("        d = %s;" % col_expr(7))
    w("        c = %s;" % col_expr(16))
    w("        d += (uint128_t)((uint64_t)c & 0x%xULL) * 0x%xULL; c >>= %d;" % (M, FOLD, R))
    w("        t7 = (uint64_t)d & 0x%xULL; d >>= %d;" % (M, R))
    w("        d += %s + c * 0x%xULL;" % (col_expr(8), FOLD))
    w("        t8 = (uint64_t)d & 0x%xULL; d >>= %d;" % (M, R))
    w("        tx = t8 >> %d; t8 &= 0x%xULL;" % (TOP, TOPM))
    w("        d += %s; u = (((uint64_t)d & 0x%xULL) << %d) | tx; d >>= %d;" % (col_expr(9), M, SHIFT, R))
    w("        c = %s + (uint128_t)u * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr(0), C, M, R))
    for j in range(1, 7):
        w("        d += %s; c += %s + (uint128_t)((uint64_t)d & 0x%xULL) * 0x%xULL; d >>= %d; t%d = (uint64_t)c & 0x%xULL; c >>= %d;" % (
            col_expr(9 + j), col_expr(j), M, FOLD, R, j, M, R))
    w("        c += (uint128_t)((uint64_t)d & 0x%xULL) * 0x%xULL + t7; d >>= %d; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, FOLD, R, M, R))
    w("        c += d * 0x%xULL + t8; t8 = (uint64_t)c;" % FOLD)
    w("        a0 = t0; a1 = t1; a2 = t2; a3 = t3; a4 = t4; a5 = t5; a6 = t6; a7 = t7; a8 = t8;")
    w("    }")
    w("    " + " ".join("r->n[%d] = a%d;" % (i, i) for i in range(N)))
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
static void mul_k3_9reg_leaf3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_9reg_leaf3() + r'''
}
__attribute__((noinline))
static void mul_lowpar_leaf3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"m1", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_lowpar_leaf4(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"d12", "m1", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_lowpar_leaf5(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"d12", "m1", "d02", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_lowpar_leaf6(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"m2", "d12", "m1", "d02", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_k3x3_leaf3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_leaf({"m1", "m0"}, use_3x3=True) + r'''
}
__attribute__((noinline))
static void sqrn_flat(secp256k1_fe *r, int n) {
''' + gen_curve.emit_sqr_n_lowspill(LAY, K, C, FOLD, use_d=False, flat=True) + r'''
}
__attribute__((noinline))
static void sqrn_inter(secp256k1_fe *r, int n) {
''' + gen_sqrn_inter(flat=False) + r'''
}
__attribute__((noinline))
static void sqrn_inter_flat(secp256k1_fe *r, int n) {
''' + gen_sqrn_inter(flat=True) + r'''
}
__attribute__((noinline))
static void sqrn_body_reg(secp256k1_fe *r, int n) {
''' + gen_sqrn_body_reg() + r'''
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
static void bench_sqrn(const char *name, void (*fn)(secp256k1_fe*, int)) {
    secp256k1_fe x, ref; unsigned char b1[BK_FE_BYTES], b2[BK_FE_BYTES];
    int rep, i, iters = 10000; double best = 1e30;
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]); ref = x;
    fn(&x, 37); bk_fe_sqr_n_inner(&ref, 37);
    secp256k1_fe_normalize(&x); secp256k1_fe_get_bytes(b1, &x);
    secp256k1_fe_normalize(&ref); secp256k1_fe_get_bytes(b2, &ref);
    if (memcmp(b1, b2, BK_FE_BYTES) != 0) { printf("FAIL %s\n", name); exit(1); }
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
    bench_mul("k3_9reg_leaf3", mul_k3_9reg_leaf3);
    bench_mul("lowpar_leaf3 (64m)", mul_lowpar_leaf3);
    bench_mul("lowpar_leaf4 (64m)", mul_lowpar_leaf4);
    bench_mul("lowpar_leaf5 (64m)", mul_lowpar_leaf5);
    bench_mul("lowpar_leaf6 (64m)", mul_lowpar_leaf6);
    bench_mul("k3x3_leaf3 (46m)", mul_k3x3_leaf3);
    bench_sqrn("flat (55m)", sqrn_flat);
    bench_sqrn("inter (55m)", sqrn_inter);
    bench_sqrn("inter_flat (55m)", sqrn_inter_flat);
    bench_sqrn("body_reg (55m)", sqrn_body_reg);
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
    for fn in ("mul_k3_9reg", "mul_k3_9reg_leaf3", "mul_lowpar_leaf3", "mul_lowpar_leaf4",
               "mul_lowpar_leaf5", "mul_lowpar_leaf6", "mul_k3x3_leaf3",
               "sqrn_flat", "sqrn_inter", "sqrn_inter_flat", "sqrn_body_reg"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            br = sum(1 for l in lines if re.search(r"\b(tbz|tbnz|cbz|cbnz|b\.|je|jne|js|jns|jl|jge)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d  br=%2d" % (fn, len(lines), sp, muls, br))
except Exception:
    pass
