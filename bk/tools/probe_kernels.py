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

def gen_mul_k3x3_9reg():
    """2-level 3x3 Karatsuba (46 muls + 12 live u128s, pure uint128_t)."""
    o = []
    w = o.append
    w("    const uint64_t *an = a->n, *bn = b->n;")
    w("    uint64_t sa0, sa1, sa2, sb0, sb1, sb2;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, d0, d1, d2, c, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    def bk3(a0, a1, a2, b0, b1, b2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; sb0 = %s; sb1 = %s; sb2 = %s;" % (a0, a1, a2, b0, b1, b2))
        w("    d0 = (uint128_t)sa0 * sb0; d1 = (uint128_t)sa1 * sb1; d2 = (uint128_t)sa2 * sb2;")
        return [
            "d0",
            "(uint128_t)(sa0 + sa1) * (sb0 + sb1) - d0 - d1",
            "(uint128_t)(sa0 + sa2) * (sb0 + sb2) - d0 - d2 + d1",
            "(uint128_t)(sa1 + sa2) * (sb1 + sb2) - d1 - d2",
            "d2",
        ]
    e = bk3("an[6]", "an[7]", "an[8]", "bn[6]", "bn[7]", "bn[8]")
    w("    v = %s; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;" % e[0])
    w("    v = %s; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;" % e[1])
    w("    v = %s; p14 = v; p8 = (uint128_t)0 - v; p11 = (uint128_t)0 - v;" % e[2])
    w("    v = %s; p15 = v; p9 -= v; p12 -= v;" % e[3])
    w("    v = %s; p16 = v; p10 -= v; p13 -= v;" % e[4])
    e = bk3("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s; p10 += %s; p11 += %s; p12 += %s; p13 += %s;" % tuple(e))
    e = bk3("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    w("    v = %s; p5 = (uint128_t)0 - v; p8 += v; c = p11 - v; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], M, R))
    w("    v = %s; p6 -= v; p9 += v; c += p12 - v; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p7 -= v; p10 += v; c += p13 - v; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += p14; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p15; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p16; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    e = bk3("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s; p7 += %s; p8 += %s; p9 += %s; p10 += %s;" % tuple(e))
    e = bk3("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    w("    v = %s; p3 += v; p6 -= v; c = p9 - v; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; c += p10 - v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += h2; h2 = (uint64_t)c & 0x%xULL; c >>= %d; h3 += (uint64_t)c;" % (M, R))
    w("    v = %s; p3 -= v; p6 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], FOLD, M, R))
    w("    v = %s; p4 -= v; p7 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], FOLD, M, R))
    w("    v = %s; p5 -= v; p8 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], FOLD, M, R))
    e = bk3("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
    w("    c += p3 + (%s) + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], FOLD, M, R))
    w("    c += p4 + (%s) + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], FOLD, M, R))
    w("    c += p5 + (%s) + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], FOLD, M, R))
    w("    c += p6 + (%s) + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], FOLD, M, R))
    w("    c += p7 + (%s) + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], FOLD, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, C, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (FOLD, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)

def sum_tree(ts):
    if len(ts) == 1: return ts[0]
    mid = len(ts) // 2
    return "(%s + %s)" % (sum_tree(ts[:mid]), sum_tree(ts[mid:]))

def col_expr_sqr(k, use_d):
    ts = []
    for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
        j = k - i
        if i < j:
            ts.append("(uint128_t)d%d * a%d" % (i, j) if use_d else "(uint128_t)(a%d * 2) * a%d" % (i, j))
        elif i == j:
            ts.append("(uint128_t)a%d * a%d" % (i, i))
    return sum_tree(ts)

def gen_sqr_2pass(use_d=False):
    """2-pass balanced-tree squaring (55 muls, general mag <= 8)."""
    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    if use_d:
        w("    uint64_t " + ", ".join("d%d = a%d * 2" % (i, i) for i in range(N - 1)) + ";")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    w("    uint128_t c;")
    w("    c = %s; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(9, use_d), M, R))
    for k in range(1, 7):
        w("    c += %s; h%d = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(9 + k, use_d), k, M, R))
    w("    c += %s; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (col_expr_sqr(16, use_d), M, R))
    w("    c = %s + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(0, use_d), FOLD, M, R))
    for k in range(1, 9):
        w("    c += %s + (uint128_t)h%d * 0x%xULL; t%d = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(k, use_d), k, FOLD, k, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, C, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (FOLD, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)

def gen_sqr_k3_9reg():
    """3-way Karatsuba squaring (46 muls, pure uint128_t, M1 kills p11..p16 first)."""
    o = []
    w = o.append
    def block(a0, a1, a2):
        w("    sa0 = %s; sa1 = %s; sa2 = %s; d0 = sa0 * 2; d1 = sa1 * 2;" % (a0, a1, a2))
        return [
            "(uint128_t)sa0 * sa0",
            "(uint128_t)d0 * sa1",
            "(uint128_t)d0 * sa2 + (uint128_t)sa1 * sa1",
            "(uint128_t)d1 * sa2",
            "(uint128_t)sa2 * sa2",
        ]
    w("    const uint64_t *an = a->n; uint64_t sa0, sa1, sa2, d0, d1;")
    w("    uint128_t p3, p4, p5, p6, p7, p8, p9, p10, p11, p12, p13, p14, p15, p16, c, v;")
    w("    uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("    uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    e = block("an[6]", "an[7]", "an[8]")
    w("    v = %s; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;" % e[0])
    w("    v = %s; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;" % e[1])
    w("    v = %s; p14 = v; p8 = (uint128_t)0 - v; p11 = (uint128_t)0 - v;" % e[2])
    w("    v = %s; p15 = v; p9 -= v; p12 -= v;" % e[3])
    w("    v = %s; p16 = v; p10 -= v; p13 -= v;" % e[4])
    e = block("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]")
    w("    p9 += %s; p10 += %s; p11 += %s; p12 += %s; p13 += %s;" % tuple(e))
    e = block("an[3]", "an[4]", "an[5]")
    w("    v = %s; p5 = (uint128_t)0 - v; p8 += v; c = p11 - v; h2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], M, R))
    w("    v = %s; p6 -= v; p9 += v; c += p12 - v; h3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p7 -= v; p10 += v; c += p13 - v; h4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += p14; h5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p15; h6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (M, R))
    w("    c += p16; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (M, R))
    w("    v = %s; p3 = (uint128_t)0 - v; p6 += v; p9 -= v;" % e[0])
    w("    v = %s; p4 = (uint128_t)0 - v; p7 += v; p10 -= v;" % e[1])
    e = block("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]")
    w("    p6 += %s; p7 += %s; p8 += %s; p9 += %s; p10 += %s;" % tuple(e))
    e = block("an[0]", "an[1]", "an[2]")
    w("    v = %s; p3 += v; p6 -= v; c = p9 - v; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], M, R))
    w("    v = %s; p4 += v; p7 -= v; c += p10 - v; h1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], M, R))
    w("    c += h2; h2 = (uint64_t)c & 0x%xULL; c >>= %d; h3 += (uint64_t)c;" % (M, R))
    w("    v = %s; p3 -= v; p6 -= v; c = v + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], FOLD, M, R))
    w("    v = %s; p4 -= v; p7 -= v; c += v + (uint128_t)h1 * 0x%xULL; t1 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], FOLD, M, R))
    w("    v = %s; p5 -= v; p8 -= v; c += v + (uint128_t)h2 * 0x%xULL; t2 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], FOLD, M, R))
    e = block("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]")
    w("    c += p3 + (%s) + (uint128_t)h3 * 0x%xULL; t3 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[0], FOLD, M, R))
    w("    c += p4 + (%s) + (uint128_t)h4 * 0x%xULL; t4 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[1], FOLD, M, R))
    w("    c += p5 + (%s) + (uint128_t)h5 * 0x%xULL; t5 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[2], FOLD, M, R))
    w("    c += p6 + (%s) + (uint128_t)h6 * 0x%xULL; t6 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[3], FOLD, M, R))
    w("    c += p7 + (%s) + (uint128_t)h7 * 0x%xULL; t7 = (uint64_t)c & 0x%xULL; c >>= %d;" % (e[4], FOLD, M, R))
    w("    c += p8 + (uint128_t)h8 * 0x%xULL; t8 = (uint64_t)c & 0x%xULL; c >>= %d;" % (FOLD, M, R))
    w("    tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("    c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; r->n[0] = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, C, M, R))
    w("    c += t1 + u1 * 0x%xULL; r->n[1] = (uint64_t)c & 0x%xULL; c >>= %d; r->n[2] = t2 + (uint64_t)c;" % (FOLD, M, R))
    w("    r->n[3] = t3; r->n[4] = t4; r->n[5] = t5; r->n[6] = t6; r->n[7] = t7; r->n[8] = t8;")
    return "\n".join(o)

def gen_sqrn_lowspill_nod():
    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + "; int iter;")
    w("    if (n <= 0) return; bk_fe_sqr_body(r, r); if (n == 1) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 1; iter < n; iter++) {")
    w("        uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8, s0, s1, s2, s3, s4, s5, s6, s7, s8, top;")
    w("        uint128_t q, f;")
    w("        q = %s; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (col_expr_sqr(9, False), M, R))
    for k in range(1, 7):
        w("        q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr_sqr(9 + k, False), k, M, k + 1, R))
    w("        q = %s; h7 += (uint64_t)q & 0x%xULL; h8 = (uint64_t)(q >> %d);" % (col_expr_sqr(16, False), M, R))
    w("        q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (col_expr_sqr(0, False), FOLD, M, R))
    for k in range(1, 8):
        w("        q = %s + (uint128_t)h%d * 0x%xULL; s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (col_expr_sqr(k, False), k, FOLD, k, M, k + 1, R))
    w("        q = %s + (uint128_t)h8 * 0x%xULL; s8 += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (col_expr_sqr(8, False), FOLD, M, R))
    w("        f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("        a0 = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); a1 = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("        a2 = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, 8):
        w("        a%d = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("        a8 = s8 + (s7 >> %d);" % R)
    w("    }")
    w("    " + " ".join("r->n[%d] = a%d;" % (i, i) for i in range(N)))
    return "\n".join(o)

def gen_sqrn_2pass():
    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d" % i for i in range(N)) + "; int iter;")
    w("    if (n <= 0) return;")
    w("    " + " ".join("a%d = r->n[%d];" % (i, i) for i in range(N)))
    w("    for (iter = 0; iter < n; iter++) {")
    w("        uint64_t h0, h1, h2, h3, h4, h5, h6, h7, h8;")
    w("        uint64_t t0, t1, t2, t3, t4, t5, t6, t7, t8, tx, u0, u1;")
    w("        uint128_t c;")
    w("        c = %s; h0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(9, False), M, R))
    for k in range(1, 7):
        w("        c += %s; h%d = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(9 + k, False), k, M, R))
    w("        c += %s; h7 = (uint64_t)c & 0x%xULL; h8 = (uint64_t)(c >> %d);" % (col_expr_sqr(16, False), M, R))
    w("        c = %s + (uint128_t)h0 * 0x%xULL; t0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(0, False), FOLD, M, R))
    for k in range(1, 9):
        w("        c += %s + (uint128_t)h%d * 0x%xULL; t%d = (uint64_t)c & 0x%xULL; c >>= %d;" % (col_expr_sqr(k, False), k, FOLD, k, M, R))
    w("        tx = t8 >> %d; t8 &= 0x%xULL; u0 = (uint64_t)c & 0x%xULL; u1 = (uint64_t)(c >> %d);" % (TOP, TOPM, M, R))
    w("        c = (uint128_t)t0 + (uint128_t)((u0 << %d) | tx) * 0x%xULL; a0 = (uint64_t)c & 0x%xULL; c >>= %d;" % (SHIFT, C, M, R))
    w("        c += t1 + u1 * 0x%xULL; a1 = (uint64_t)c & 0x%xULL; c >>= %d; a2 = t2 + (uint64_t)c;" % (FOLD, M, R))
    w("        a3 = t3; a4 = t4; a5 = t5; a6 = t6; a7 = t7; a8 = t8;")
    w("    }")
    w("    " + " ".join("r->n[%d] = a%d;" % (i, i) for i in range(N)))
    return "\n".join(o)

src = r'''
#include <stdio.h>
#include <stdint.h>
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
static void mul_k3x3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3x3_9(LAY, K, C, FOLD) + r'''
}
static void mul_k3x3_9reg(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3x3_9reg() + r'''
}
static void sqr_body(secp256k1_fe *r, const secp256k1_fe *a) {
    bk_fe_sqr_body(r, a);
}
static void sqr_low_nod(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD) + r'''
}
static void sqr_2pass(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_2pass(False) + r'''
}
static void sqr_2pass_d(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_2pass(True) + r'''
}
static void sqr_k3_9reg(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_k3_9reg() + r'''
}
static void sqrn_body(secp256k1_fe *r, int n) {
    int i; for (i = 0; i < n; i++) bk_fe_sqr_body(r, r);
}
static void sqrn_lowspill(secp256k1_fe *r, int n) {
''' + gen_curve.emit_sqr_n_lowspill(LAY, K, C, FOLD) + r'''
}
static void sqrn_lowspill_nod(secp256k1_fe *r, int n) {
''' + gen_sqrn_lowspill_nod() + r'''
}
static void sqrn_2pass(secp256k1_fe *r, int n) {
''' + gen_sqrn_2pass() + r'''
}

static void check_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r;
        unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]);
        secp256k1_fe_set_bytes_limit(&b, td_fe_b[i]);
        fn(&r, &a, &b);
        secp256k1_fe_normalize(&r);
        secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_mul[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
    }
    {
        secp256k1_fe a, b, r;
        unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_get_bounds(&a, 8);
        secp256k1_fe_get_bounds(&b, 8);
        fn(&r, &a, &b);
        secp256k1_fe_normalize(&r);
        secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_bounds[0], BK_FE_BYTES) != 0) { printf("FAIL %s bounds(8)\n", name); exit(1); }
    }
}
static void check_sqr(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*)) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, r;
        unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]);
        fn(&r, &a);
        secp256k1_fe_normalize(&r);
        secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_sqr[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
    }
    {
        secp256k1_fe a, r;
        unsigned char buf[BK_FE_BYTES];
        secp256k1_fe_get_bounds(&a, 8);
        fn(&r, &a);
        secp256k1_fe_normalize(&r);
        secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_bounds[0], BK_FE_BYTES) != 0) { printf("FAIL %s bounds(8)\n", name); exit(1); }
    }
}
static void check_sqrn(const char *name, void (*fn)(secp256k1_fe*, int)) {
    secp256k1_fe ref, x;
    unsigned char b1[BK_FE_BYTES], b2[BK_FE_BYTES];
    int i;
    secp256k1_fe_set_bytes_limit(&ref, td_fe_a[20]);
    x = ref;
    for (i = 0; i < 37; i++) bk_fe_sqr_body(&ref, &ref);
    fn(&x, 37);
    secp256k1_fe_normalize(&ref); secp256k1_fe_normalize(&x);
    secp256k1_fe_get_bytes(b1, &ref); secp256k1_fe_get_bytes(b2, &x);
    if (memcmp(b1, b2, BK_FE_BYTES) != 0) { printf("FAIL %s\n", name); exit(1); }
}

static void bench_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x, y;
    int rep, i, iters = 1500000;
    double best = 1e30;
    check_mul(name, fn);
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    secp256k1_fe_set_bytes_limit(&y, td_fe_b[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, &x, &y);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    printf("MUL %-18s %6.2f ns  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
static void bench_sqr(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x;
    int rep, i, iters = 1500000;
    double best = 1e30;
    check_sqr(name, fn);
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, &x);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    printf("SQR %-18s %6.2f ns  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
static void bench_sqrn(const char *name, void (*fn)(secp256k1_fe*, int)) {
    secp256k1_fe x;
    int rep, i, iters = 10000;
    double best = 1e30;
    check_sqrn(name, fn);
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, 200);
        best = bench_min(best, (double)(bench_now_ns() - t0) / (iters * 200.0));
    }
    printf("SQRN %-17s %6.2f ns/sqr  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}
static void bench_sqr_nocheck(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x;
    int rep, i, iters = 1500000;
    double best = 1e30;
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
    bench_mul("k3_orig (64m)", mul_k3_orig);
    bench_mul("k3_9reg (64m)", mul_k3_9reg);
    bench_mul("k3x3 (46m)", mul_k3x3);
    bench_mul("k3x3_9reg (46m)", mul_k3x3_9reg);
    bench_sqr("body (55m)", sqr_body);
    bench_sqr_nocheck("low_nod (55m,m<=2)", sqr_low_nod);
    bench_sqr("k3_9reg (46m)", sqr_k3_9reg);
    bench_sqrn("body (55m)", sqrn_body);
    bench_sqrn("lowspill_nod (55m)", sqrn_lowspill_nod);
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
