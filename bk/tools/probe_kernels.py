#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511 (9x57): tests basic-block
splitting to eliminate LLVM 18 AArch64 SelectionDAG register-spill explosions."""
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


def gen_sqr_low_bb(splits):
    """emit_sqr_low_9 with cold-branch BB splits at selected points to stop
    LLVM 18 SelectionDAG from hoisting all 17 columns into one giant spill frame."""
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
            w("    if (EXPECT((h%d >> 63) != 0, 0)) { bk_fe_sqr_inner(r, a); return; }" % (k + 1))
    w("    q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(2 * N - 2), N - 2, M, N - 1, R))
    if "h8" in splits:
        w("    if (EXPECT((h8 >> 63) != 0, 0)) { bk_fe_sqr_inner(r, a); return; }")
    w("    q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    for k in range(1, N - 1):
        w("    q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr(k), k, FOLD, k, M, k + 1, R))
        if ("s%d" % (k + 1)) in splits:
            w("    if (EXPECT((s%d >> 63) != 0, 0)) { bk_fe_sqr_inner(r, a); return; }" % (k + 1))
    w("    q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr(N - 1), N - 1, FOLD, N - 1, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s%d >> %d) * 0x%xULL; s%d &= 0x%xULL;" % (FOLD, N - 1, TOP, C, N - 1, TOPM))
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, N - 1):
        w("    r->n[%d] = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("    r->n[%d] = s%d + (s%d >> %d);" % (N - 1, N - 1, N - 2, R))
    return "\n".join(o)


def gen_sqr_inter_bb(splits):
    """Interleaved sqr_low (16 live regs) with cold-branch BB splits."""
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
    w("    uint64_t h, hc, sc, s, s0, s1, s2_lo, prev_hi, s8, top;")
    w("    uint128_t q, f;")
    w("    q = %s; h = (uint64_t)q & 0x%xULL; hc = (uint64_t)(q >> %d);" % (col_expr(9), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(10), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (col_expr(1), FOLD, M, R))
    if 1 in splits:
        w("    if (EXPECT(((hc | sc) >> 63) != 0, 0)) { bk_fe_sqr_inner(r, a); return; }")
    w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(11), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (col_expr(2), FOLD, M, R, M, R))
    if 2 in splits:
        w("    if (EXPECT(((hc | sc) >> 63) != 0, 0)) { bk_fe_sqr_inner(r, a); return; }")
    for k in range(3, 8):
        w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(9 + k), M, R))
        w("    q = %s + (uint128_t)h * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (col_expr(k), FOLD, M, R, k, M, R))
        if k in splits:
            w("    if (EXPECT(((hc | sc) >> 63) != 0, 0)) { bk_fe_sqr_inner(r, a); return; }")
    w("    q = %s + (uint128_t)hc * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (col_expr(8), FOLD, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("    r->n[8] = s8 + prev_hi;")
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    return "\n".join(o)


def gen_mul_lowpar_bb(splits, use_3x3=False):
    """Compact carry-free lowpar mul with cold-branch BB splits."""
    o = []
    w = o.append

    def bk(a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        if use_3x3:
            w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
            return [
                "d0",
                "(uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1",
                "(uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1",
                "(uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2",
                "d2",
            ]
        return [
            "(uint128_t)sa0 * sb0",
            "(uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0",
            "(uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0",
            "(uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1",
            "(uint128_t)sa2 * sb2",
        ]

    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, m22, m23, m24, q, f, v;")
    if use_3x3:
        w("    uint128_t d0, d1, d2;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t s0, s1, s2_lo, s, prev_hi, sc, s8, top;")
    w("    sa0 = an[6]; sa1 = an[7]; sb0 = bn[6]; sb1 = bn[7];")
    w("    v = (uint128_t)sa0 * sb0; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;")
    e = bk("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s;" % e[0])
    w("    p10 += %s;" % e[1])
    w("    p11 = %s;" % e[2])
    w("    p12 += %s;" % e[3])
    w("    p13 += %s;" % e[4])
    if "d12" in splits:
        w("    if (EXPECT(((uint64_t)(p13 >> 64) >> 63) != 0, 0)) { bk_fe_mul_inner(r, a, b); return; }")
    e = bk("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    w("    v = %s;" % e[2])
    w("    m22 = (uint128_t)an[6] * bn[8] + (uint128_t)an[7] * bn[7] + (uint128_t)an[8] * bn[6];")
    w("    p5 = (uint128_t)0 - v; p8 = v - m22; q = p11 - v - m22; h2 = (uint64_t)q & 0x%xULL; h3 = (uint64_t)(q >> %d);" % (M, R))
    w("    v = %s; m23 = (uint128_t)an[7] * bn[8] + (uint128_t)an[8] * bn[7];" % e[3])
    w("    p6 -= v; p9 += v - m23; q = p12 - v - m23; h3 += (uint64_t)q & 0x%xULL; h4 = (uint64_t)(q >> %d);" % (M, R))
    w("    v = %s; m24 = (uint128_t)an[8] * bn[8];" % e[4])
    w("    p7 -= v; p10 += v - m24; q = p13 - v - m24; h4 += (uint64_t)q & 0x%xULL; h5 = (uint64_t)(q >> %d);" % (M, R))
    w("    h5 += (uint64_t)m22 & 0x%xULL; h6 = (uint64_t)(m22 >> %d);" % (M, R))
    w("    h6 += (uint64_t)m23 & 0x%xULL; h7 = (uint64_t)(m23 >> %d);" % (M, R))
    w("    h7 += (uint64_t)m24 & 0x%xULL; h8 = (uint64_t)(m24 >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    if "m1" in splits:
        w("    if (EXPECT((h8 >> 63) != 0, 0)) { bk_fe_mul_inner(r, a, b); return; }")
    e = bk("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s;" % e[0])
    w("    p7 += %s;" % e[1])
    w("    p8 += %s;" % e[2])
    w("    p9 += %s;" % e[3])
    w("    p10 += %s;" % e[4])
    if "d02" in splits:
        w("    if (EXPECT(((uint64_t)(p10 >> 64) >> 63) != 0, 0)) { bk_fe_mul_inner(r, a, b); return; }")
    e = bk("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    w("    v = %s; p3 += v; p6 -= v; q = p9 - v; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; q = p10 - v; h1 += (uint64_t)q & 0x%xULL; h2 += (uint64_t)(q >> %d);" % (e[4], M, R))
    w("    v = %s; p3 -= v; p6 -= v; q = v + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (e[0], FOLD, M, R))
    w("    v = %s; p4 -= v; p7 -= v; q = v + (uint128_t)h1 * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (e[1], FOLD, M, R))
    w("    v = %s; p5 -= v; p8 -= v; q = v + (uint128_t)h2 * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (e[2], FOLD, M, R, M, R))
    if "m0" in splits:
        w("    if (EXPECT((sc >> 63) != 0, 0)) { bk_fe_mul_inner(r, a, b); return; }")
    e = bk("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
    for k in range(5):
        w("    q = p%d + (%s) + (uint128_t)h%d * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (3 + k, e[k], 3 + k, FOLD, M, R, 3 + k, M, R))
    w("    q = p8 + (uint128_t)h8 * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (FOLD, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("    r->n[8] = s8 + prev_hi;")
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    return "\n".join(o)


def gen_mul_k3_9reg_bb():
    """emit_mul_kara3_9reg with 2 cold-branch BB splits (after M1 and M0)."""
    code = gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD)
    code = code.replace(
        "    sa0 = an[0]+an[6];",
        "    if (EXPECT((h8 >> 63) != 0, 0)) { bk_fe_mul_inner(r, a, b); return; }\n    sa0 = an[0]+an[6];"
    )
    code = code.replace(
        "    sa0 = an[0]+an[3];",
        "    if (EXPECT((uint64_t)c == ~(uint64_t)0, 0)) { bk_fe_mul_inner(r, a, b); return; }\n    sa0 = an[0]+an[3];"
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
static void mul_k3_9reg_bb(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_9reg_bb() + r'''
}
__attribute__((noinline))
static void mul_lowpar_bb2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_bb({"m1"}) + r'''
}
__attribute__((noinline))
static void mul_lowpar_bb3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_bb({"m1", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_lowpar_bb5(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_bb({"d12", "m1", "d02", "m0"}) + r'''
}
__attribute__((noinline))
static void mul_k3x3_bb3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_lowpar_bb({"m1", "m0"}, use_3x3=True) + r'''
}
__attribute__((noinline))
static void sqr_low_nod(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD, flat=False) + r'''
}
__attribute__((noinline))
static void sqr_low_bb2(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_bb({"h8"}) + r'''
}
__attribute__((noinline))
static void sqr_low_bb4(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_bb({"h4", "h8", "s4"}) + r'''
}
__attribute__((noinline))
static void sqr_low_bb8(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_bb({"h2", "h4", "h6", "h8", "s2", "s4", "s6"}) + r'''
}
__attribute__((noinline))
static void sqr_inter_bb4(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_inter_bb({1, 3, 5, 7}) + r'''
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
int main(void) {
    bench_mul("k3_9reg (64m)", mul_k3_9reg, 1);
    bench_mul("k3_9reg_bb (64m)", mul_k3_9reg_bb, 1);
    bench_mul("lowpar_bb2 (64m)", mul_lowpar_bb2, 0);
    bench_mul("lowpar_bb3 (64m)", mul_lowpar_bb3, 0);
    bench_mul("lowpar_bb5 (64m)", mul_lowpar_bb5, 0);
    bench_mul("k3x3_bb3 (46m)", mul_k3x3_bb3, 0);
    bench_sqr("low_nod (55m)", sqr_low_nod);
    bench_sqr("low_bb2 (55m)", sqr_low_bb2);
    bench_sqr("low_bb4 (55m)", sqr_low_bb4);
    bench_sqr("low_bb8 (55m)", sqr_low_bb8);
    bench_sqr("inter_bb4 (55m)", sqr_inter_bb4);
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
    for fn in ("mul_k3_9reg", "mul_k3_9reg_bb", "mul_lowpar_bb2", "mul_lowpar_bb3", "mul_lowpar_bb5",
               "mul_k3x3_bb3", "sqr_low_nod", "sqr_low_bb2", "sqr_low_bb4", "sqr_low_bb8", "sqr_inter_bb4"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            br = sum(1 for l in lines if re.search(r"\b(tbz|tbnz|cbz|cbnz|b\.|je|jne|js|jns|jl|jge)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d  br=%2d" % (fn, len(lines), sp, muls, br))
except Exception:
    pass
