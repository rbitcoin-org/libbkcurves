#!/usr/bin/env python3
"""Temporary multi-arch kernel probe for bk511 (9x57): compares portable C
mul / sqr / sqr_n implementations on the current machine/compiler."""
import os, subprocess, sys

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

def sum_tree(ts):
    if len(ts) == 1: return ts[0]
    mid = len(ts) // 2
    return "(%s + %s)" % (sum_tree(ts[:mid]), sum_tree(ts[mid:]))

def col_mul(ap, bp, na, nb, k):
    ts = ["(uint128_t)%s * %s" % (ap[i], bp[k - i])
          for i in range(max(0, k - nb + 1), min(k, na - 1) + 1)]
    return sum_tree(ts)

def gen_mul_k3_compact():
    """64-mul 3-way Karatsuba with M2_2..4 deferred to drain (ZERO p14..p16, peak 8-9 u128s)."""
    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, m22, m23, m24, c, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    w("    sa0 = an[6]; sa1 = an[7]; sb0 = bn[6]; sb1 = bn[7];")
    w("    v = (uint128_t)sa0 * sb0; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;")
    w("    sa0 = an[3]+an[6]; sa1 = an[4]+an[7]; sa2 = an[5]+an[8]; sb0 = bn[3]+bn[6]; sb1 = bn[4]+bn[7]; sb2 = bn[5]+bn[8];")
    w("    p9 += (uint128_t)sa0 * sb0;")
    w("    p10 += (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    p11 = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    p12 += (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    p13 += (uint128_t)sa2 * sb2;")
    w("    sa0 = an[3]; sa1 = an[4]; sa2 = an[5]; sb0 = bn[3]; sb1 = bn[4]; sb2 = bn[5];")
    w("    v = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    m22 = (uint128_t)an[6] * bn[8] + (uint128_t)an[7] * bn[7] + (uint128_t)an[8] * bn[6];")
    w("    p5 = (uint128_t)0 - v; p8 = v - m22; c = p11 - v - m22; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    v = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    m23 = (uint128_t)an[7] * bn[8] + (uint128_t)an[8] * bn[7];")
    w("    p6 -= v; p9 += v - m23; c += p12 - v - m23; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    v = (uint128_t)sa2 * sb2;")
    w("    m24 = (uint128_t)an[8] * bn[8];")
    w("    p7 -= v; p10 += v - m24; c += p13 - v - m24; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m22; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m23; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += m24; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = (uint128_t)sa0 * sb0; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;")
    w("    sa0 = an[0]+an[6]; sa1 = an[1]+an[7]; sa2 = an[2]+an[8]; sb0 = bn[0]+bn[6]; sb1 = bn[1]+bn[7]; sb2 = bn[2]+bn[8];")
    w("    p6 += (uint128_t)sa0 * sb0;")
    w("    p7 += (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0;")
    w("    p8 += (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0;")
    w("    p9 += (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1;")
    w("    p10 += (uint128_t)sa2 * sb2;")
    w("    sa0 = an[0]; sa1 = an[1]; sa2 = an[2]; sb0 = bn[0]; sb1 = bn[1]; sb2 = bn[2];")
    w("    v = (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1; p3 += v; p6 -= v; c = p9 - v; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    v = (uint128_t)sa2 * sb2; p4 += v; p7 -= v; c += p10 - v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += h2; h2 = (uint64_t)c & 0x%xULL; c >>= %d; h3 += (uint64_t)c;" % (M, R))
    w("    v = (uint128_t)sa0 * sb0; p3 -= v; p6 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p4 -= v; p7 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    v = (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0; p5 -= v; p8 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    sa0 = an[0]+an[3]; sa1 = an[1]+an[4]; sa2 = an[2]+an[5]; sb0 = bn[0]+bn[3]; sb1 = bn[1]+bn[4]; sb2 = bn[2]+bn[5];")
    w("    c += p3 + (uint128_t)sa0 * sb0 + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    c += p4 + (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0 + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    c += p5 + (uint128_t)sa0 * sb2 + (uint128_t)sa1 * sb1 + (uint128_t)sa2 * sb0 + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    c += p6 + (uint128_t)sa1 * sb2 + (uint128_t)sa2 * sb1 + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    c += p7 + (uint128_t)sa2 * sb2 + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, C, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (FOLD, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)

def gen_mul_k2_54_stream(stash=True):
    """Streaming 2-way Karatsuba (9 = 5 + 4): 76 muls, peak 5-8 live u128s."""
    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    if stash:
        w("    uint64_t s0 = an[0]+an[5], s1 = an[1]+an[6], s2 = an[2]+an[7], s3 = an[3]+an[8], s4 = an[4];")
        w("    uint64_t u0 = bn[0]+bn[5], u1 = bn[1]+bn[6], u2 = bn[2]+bn[7], u3 = bn[3]+bn[8], u4 = bn[4];")
        AS = ["s%d" % i for i in range(5)]
        BS = ["u%d" % i for i in range(5)]
    else:
        AS = ["(an[%d]+an[%d])" % (i, i + 5) for i in range(4)] + ["an[4]"]
        BS = ["(bn[%d]+bn[%d])" % (i, i + 5) for i in range(4)] + ["bn[4]"]
    w("    uint128_t q4, q5, q6, q7, q8, p14, p15, p16, v, c;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, r0, r1;")
    A0 = ["an[%d]" % i for i in range(5)]
    B0 = ["bn[%d]" % i for i in range(5)]
    A1 = ["an[%d]" % (5 + i) for i in range(4)]
    B1 = ["bn[%d]" % (5 + i) for i in range(4)]
    w("    q4 = %s; p14 = %s;" % (col_mul(A0, B0, 5, 5, 4), col_mul(A1, B1, 4, 4, 4)))
    w("    c = (%s) - q4 - p14; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 4), M, R))
    w("    q5 = %s; p15 = %s; v = %s;" % (col_mul(A0, B0, 5, 5, 5), col_mul(A1, B1, 4, 4, 5), col_mul(A1, B1, 4, 4, 0)))
    w("    c += (%s) - q5 - p15 + v; q5 -= v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 5), M, R))
    w("    q6 = %s; p16 = %s; v = %s;" % (col_mul(A0, B0, 5, 5, 6), col_mul(A1, B1, 4, 4, 6), col_mul(A1, B1, 4, 4, 1)))
    w("    c += (%s) - q6 - p16 + v; q6 -= v; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 6), M, R))
    w("    q7 = %s; v = %s;" % (col_mul(A0, B0, 5, 5, 7), col_mul(A1, B1, 4, 4, 2)))
    w("    c += (%s) - q7 + v; q7 -= v; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 7), M, R))
    w("    q8 = %s; v = %s;" % (col_mul(A0, B0, 5, 5, 8), col_mul(A1, B1, 4, 4, 3)))
    w("    c += (%s) - q8 + v; q8 -= v; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 8), M, R))
    w("    c += p14; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p15; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p16; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = %s; q5 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(A0, B0, 5, 5, 0), FOLD, M, R))
    w("    v = %s; q6 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(A0, B0, 5, 5, 1), FOLD, M, R))
    w("    v = %s; q7 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(A0, B0, 5, 5, 2), FOLD, M, R))
    w("    v = %s; q8 -= v; c += v + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(A0, B0, 5, 5, 3), FOLD, M, R))
    w("    c += q4 + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    c += q5 + (%s) + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 0), FOLD, M, R))
    w("    c += q6 + (%s) + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 1), FOLD, M, R))
    w("    c += q7 + (%s) + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 2), FOLD, M, R))
    w("    c += q8 + (%s) + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_mul(AS, BS, 5, 5, 3), FOLD, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; r0 = (uint64_t)c & 0x%xULL; r1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((r0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, C, M, R))
    w("    c += t1 + r1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (FOLD, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)

def col_expr_flat(k):
    ts = []
    for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
        j = k - i
        if i < j: ts.append("(uint128_t)(a%d * 2) * a%d" % (i, j))
        elif i == j: ts.append("(uint128_t)a%d * a%d" % (i, i))
    return " + ".join(ts)

def gen_sqrn_lowspill_flat():
    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + "; int iter;")
    w("    if (n <= 0) return; bk_fe_sqr_body(r, r); if (n == 1) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 1; iter < n; iter++) {")
    w("        uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8, s0, s1, s2, s3, s4, s5, s6, s7, s8, top;")
    w("        uint128_t q, f;")
    w("        q = %s; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (col_expr_flat(9), M, R))
    for k in range(1, 7):
        w("        q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr_flat(9 + k), k, M, k + 1, R))
    w("        q = %s; h7 += (uint64_t)q & 0x%xULL; h8 = (uint64_t)(q >> %d);" % (col_expr_flat(16), M, R))
    w("        q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr_flat(0), FOLD, M, R))
    for k in range(1, 8):
        w("        q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr_flat(k), k, FOLD, k, M, k + 1, R))
    w("        q = %s + (uint128_t)h8 * 0x%xULL; s8 += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr_flat(8), FOLD, M, R))
    w("        f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("        a0 = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); a1 = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("        a2 = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, 8):
        w("        a%d = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("        a8 = s8 + (s7 >> %d);" % R)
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

static void mul_k3_orig(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_9(LAY, K, C, FOLD, pipelined=False) + r'''
}
static void mul_k3_9reg(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_9reg(LAY, K, C, FOLD) + r'''
}
static void mul_k3_compact(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_compact() + r'''
}
static void mul_k3x3_9reg(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3x3_9reg(LAY, K, C, FOLD) + r'''
}
static void mul_k2_54_stream(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k2_54_stream(True) + r'''
}
static void mul_k2_54_nostash(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k2_54_stream(False) + r'''
}
static void sqrn_lowspill_nod(secp256k1_fe *r, int n) {
''' + gen_curve.emit_sqr_n_lowspill(LAY, K, C, FOLD, use_d=False) + r'''
}
static void sqrn_lowspill_flat(secp256k1_fe *r, int n) {
''' + gen_sqrn_lowspill_flat() + r'''
}

static void check_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r; unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]); secp256k1_fe_set_bytes_limit(&b, td_fe_b[i]);
        fn(&r, &a, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_mul[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
    }
    {
        secp256k1_fe a, b, r; unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_get_bounds(&a, 8); secp256k1_fe_get_bounds(&b, 8);
        fn(&r, &a, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_bounds[0], BK_FE_BYTES) != 0) { printf("FAIL %s bounds(8)\n", name); exit(1); }
    }
}
static void check_sqrn(const char *name, void (*fn)(secp256k1_fe*, int)) {
    secp256k1_fe ref, x; unsigned char b1[BK_FE_BYTES], b2[BK_FE_BYTES]; int i;
    secp256k1_fe_set_bytes_limit(&ref, td_fe_a[20]); x = ref;
    for (i = 0; i < 37; i++) bk_fe_sqr_body(&ref, &ref);
    fn(&x, 37);
    secp256k1_fe_normalize(&ref); secp256k1_fe_normalize(&x);
    secp256k1_fe_get_bytes(b1, &ref); secp256k1_fe_get_bytes(b2, &x);
    if (memcmp(b1, b2, BK_FE_BYTES) != 0) { printf("FAIL %s\n", name); exit(1); }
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
    secp256k1_fe x; int rep, i, iters = 10000; double best = 1e30;
    check_sqrn(name, fn);
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, 200);
        best = bench_min(best, (double)(bench_now_ns() - t0) / (iters * 200.0));
    }
    printf("SQRN %-17s %6.2f ns/sqr  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
int main(void) {
    bench_mul("k3_orig (64m)", mul_k3_orig);
    bench_mul("k3_9reg (64m)", mul_k3_9reg);
    bench_mul("k3_compact (64m)", mul_k3_compact);
    bench_mul("k3x3_9reg (46m)", mul_k3x3_9reg);
    bench_mul("k2_54_stream (76m)", mul_k2_54_stream);
    bench_mul("k2_54_nostsh (76m)", mul_k2_54_nostash);
    bench_sqrn("lowspill_nod (55m)", sqrn_lowspill_nod);
    bench_sqrn("lowspill_flt (55m)", sqrn_lowspill_flat);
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
