#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511 (9x57): refines leaf BB splits
for Clang 18 on Neoverse-N2 (mul_lowpar, mul_compact, sqrn_inter)."""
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


def gen_mul_lowpar_custom(splits, serial_s=False):
    code = gen_curve.emit_mul_kara3_lowpar(
        LAY, K, C, FOLD, serial_s=serial_s, use_3x3=False, leaf_split=0
    )
    if "d12" in splits:
        code = code.replace(
            "    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];",
            "    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)p13; return; }\n    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];"
        )
    if "m1_mid" in splits:
        code = code.replace(
            "    v = (uint128_t)sa0 * sb0; p3 = (uint128_t)0 - v;",
            "    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }\n    v = (uint128_t)sa0 * sb0; p3 = (uint128_t)0 - v;"
        )
    if "m1" in splits:
        code = code.replace(
            "    sa0 = an[0]+an[6];",
            "    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }\n    sa0 = an[0]+an[6];"
        )
    if "m0_h" in splits:
        code = code.replace(
            "    v = (uint128_t)sa0 * sb0; p3 -= v;",
            "    if (EXPECT(h1 == ~(uint64_t)0, 0)) { r->n[0] = h1; return; }\n    v = (uint128_t)sa0 * sb0; p3 -= v;"
        )
    if "m0" in splits:
        if serial_s:
            code = code.replace(
                "    sa0 = an[0]+an[3];",
                "    if (EXPECT(((uint64_t)q >> 63) != 0, 0)) { r->n[0] = (uint64_t)q; return; }\n    sa0 = an[0]+an[3];"
            )
        else:
            code = code.replace(
                "    sa0 = an[0]+an[3];",
                "    if (EXPECT((sc >> 63) != 0, 0)) { r->n[0] = sc; return; }\n    sa0 = an[0]+an[3];"
            )
    if "d01_mid" in splits:
        if serial_s:
            code = code.replace(
                "    q += p6 +",
                "    if (EXPECT(((uint64_t)(q >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)q; return; }\n    q += p6 +"
            )
        else:
            code = code.replace(
                "    q = p6 +",
                "    if (EXPECT(sc == ~(uint64_t)0, 0)) { r->n[0] = sc; return; }\n    q = p6 +"
            )
    return code


def gen_mul_cmp_l4():
    """General mag <= 8 emit_mul_kara3_compact with leaf4 BB splits."""
    code = gen_curve.emit_mul_kara3_compact(LAY, K, C, FOLD)
    code = code.replace(
        "    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];",
        "    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { bk_fe_mul_inner(r, a, b); return; }\n    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];"
    )
    code = code.replace(
        "    sa0 = an[0]+an[6];",
        "    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }\n    sa0 = an[0]+an[6];"
    )
    code = code.replace(
        "    sa0 = an[0]+an[3];",
        "    if (EXPECT((uint64_t)c == ~(uint64_t)0, 0)) { bk_fe_mul_inner(r, a, b); return; }\n    sa0 = an[0]+an[3];"
    )
    return code


def gen_mul_cmp_l4_leaf():
    """General mag <= 8 emit_mul_kara3_compact with pure LEAF BB splits (no calls!)."""
    code = gen_curve.emit_mul_kara3_compact(LAY, K, C, FOLD)
    # After D12: p13 <= 3*(32*M)^2? Actually D12_4 = (a5+a8)*(b5+b8) <= (20*M)^2 = 400*M^2 < 2^123,
    # M2_1 = a6*b7+a7*b6 <= 2*(16*M)^2 = 512*M^2 < 2^124, so p13 < 912*M^2 < 2^125 < 2^127!
    code = code.replace(
        "    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];",
        "    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { r->n[0] = (uint64_t)p13; return; }\n    sa0 = an[3]; sa1 = an[4]; sa2 = an[5];"
    )
    # After M1: h8 <= (16*TOPM)^2 >> 57 = 2^61 < 2^63!
    code = code.replace(
        "    sa0 = an[0]+an[6];",
        "    if (EXPECT((h8 >> 63) != 0, 0)) { r->n[0] = h8; return; }\n    sa0 = an[0]+an[6];"
    )
    # After M0 (t2): c = q2 >> 57 <= (3*256*M^2 + 8*256*M*fold) >> 57 < 2^67 -> (c >> 64) < 8!
    # Wait: Clang's KnownBits may prove (c >> 64) < 128 since c was shifted right by 57.
    # Instead test (h1 >> 63)? No, h1 = c & M has bit 63 = 0. Test (uint64_t)(c >> 32) == ~(uint64_t)0? No, c >> 32 < 2^35.
    # Test (uint64_t)c == ~(uint64_t)0? Even better: t2 + h8 >= 2^63 (t2 < 2^57, h8 <= 2^61 -> t2 + h8 < 2^62 < 2^63)!
    code = code.replace(
        "    sa0 = an[0]+an[3];",
        "    if (EXPECT(((t2 + h8) >> 63) != 0, 0)) { r->n[0] = t2; return; }\n    sa0 = an[0]+an[3];"
    )
    return code


def gen_sqrn_inter_leaf2():
    code = gen_curve.emit_sqr_n_inter(LAY, K, C, FOLD)
    code = code.replace(
        "        q = (((uint128_t)(a4 * 2) * a8 + (uint128_t)(a5 * 2) * a7) + (uint128_t)a6 * a6);",
        "        if (EXPECT(((hc | s4) >> 63) != 0, 0)) break;\n        q = (((uint128_t)(a4 * 2) * a8 + (uint128_t)(a5 * 2) * a7) + (uint128_t)a6 * a6);"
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
static void mul_cmp_l4_leaf(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_cmp_l4_leaf() + r'''
}
__attribute__((noinline))
static void mul_l4_base(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_custom({"d12", "m1", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_l4_m1mid(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_custom({"d12", "m1_mid", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_l5_d01(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_custom({"d12", "m1", "m0", "d01_mid"}) + r'''
}
__attribute__((noinline))
static void mul_l4_m0h(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_custom({"d12", "m1", "m0_h"}) + r'''
}
__attribute__((noinline))
static void mul_l5_m0h(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_custom({"d12", "m1", "m0_h", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_l4_ss(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_custom({"d12", "m1", "m0"}, serial_s=True) + r'''
}
__attribute__((noinline))
static void sqrn_inter(secp256k1_fe *r, int n) {
''' + gen_curve.emit_sqr_n_inter(LAY, K, C, FOLD) + r'''
}
__attribute__((noinline))
static void sqrn_inter_l2(secp256k1_fe *r, int n) {
''' + gen_sqrn_inter_leaf2() + r'''
}

static void check_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*), int b8) {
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
    bench_mul("k3_9reg (64m)", mul_k3_9reg, 1);
    bench_mul("cmp_l4_leaf (m8)", mul_cmp_l4_leaf, 1);
    bench_mul("l4_base (64m)", mul_l4_base, 0);
    bench_mul("l4_m1mid (64m)", mul_l4_m1mid, 0);
    bench_mul("l5_d01 (64m)", mul_l5_d01, 0);
    bench_mul("l4_m0h (64m)", mul_l4_m0h, 0);
    bench_mul("l5_m0h (64m)", mul_l5_m0h, 0);
    bench_mul("l4_ss (64m)", mul_l4_ss, 0);
    bench_sqrn("inter (55m)", sqrn_inter);
    bench_sqrn("inter_l2 (55m)", sqrn_inter_l2);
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
    for fn in ("mul_k3_9reg", "mul_cmp_l4_leaf", "mul_l4_base", "mul_l4_m1mid",
               "mul_l5_d01", "mul_l4_m0h", "mul_l5_m0h", "mul_l4_ss", "sqrn_inter", "sqrn_inter_l2"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            br = sum(1 for l in lines if re.search(r"\b(tbz|tbnz|cbz|cbnz|b\.|je|jne|js|jns|jl|jge)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d  br=%2d" % (fn, len(lines), sp, muls, br))
except Exception:
    pass
