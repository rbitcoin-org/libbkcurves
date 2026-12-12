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


def verify_lowpar_bounds():
    """Prove zero overflow for a[0..7] <= M+256, a[8] <= 2*TOPM,
    b[0..7] <= 15*M+256, b[8] <= 15*TOPM+256."""
    la = [M + 256] * 8 + [2 * TOPM]
    lb = [15 * M + 256] * 8 + [15 * TOPM + 256]
    assert 4 * lb[0] < 2**64
    assert (4 * la[0]) * (4 * lb[0]) < 2**128
    max_p = [0] * 17
    for i in range(9):
        for j in range(9):
            max_p[i + j] += la[i] * lb[j]
    assert all(v < 2**128 for v in max_p)
    max_h = [0] * 9
    max_h[0] = min(max_p[9], M)
    for k in range(1, 8):
        max_h[k] = min(max_p[9 + k], M) + (max_p[9 + k - 1] >> R)
    max_h[8] = max_p[16] >> R
    assert all(v < 2**64 for v in max_h), [hex(v) for v in max_h]
    max_q = [max_p[k] + max_h[k] * FOLD for k in range(9)]
    assert all(v < 2**128 for v in max_q)
    max_s = [min(max_q[0], M)] + [min(max_q[k], M) + (max_q[k - 1] >> R) for k in range(1, 9)]
    assert all(v < 2**64 for v in max_s), [hex(v) for v in max_s]
    max_top = max_q[8] >> R
    assert max_top < 2**64, hex(max_top)
    max_f = max_s[0] + max_top * FOLD + (max_s[8] >> TOP) * C
    assert max_f < 2**128
    max_f1 = (max_f >> R) + M
    assert (max_f1 >> R) + (max_s[1] >> R) <= 256
    for k in range(2, 8):
        assert (max_s[k] >> R) <= 256
    assert TOPM + (max_s[7] >> R) <= 2 * TOPM

verify_lowpar_bounds()


def gen_sqr_low_nod_f2():
    """Non-interleaved carry-free squaring (same as emit_sqr_low_9) but factoring
    out *2 on off-diagonal products via q = off; q += q; (+ diag) so LLVM 18
    cannot hoist 8 live d0..d7 = a_i*2 registers."""
    def sum_tree(terms):
        if len(terms) == 1:
            return terms[0]
        mid = len(terms) // 2
        return "(%s + %s)" % (sum_tree(terms[:mid]), sum_tree(terms[mid:]))

    def emit_col(w, k, extra=None):
        off, diag = [], None
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                off.append("(uint128_t)a%d * a%d" % (i, j))
            elif i == j:
                diag = "(uint128_t)a%d * a%d" % (i, i)
        if off:
            w("    q = %s; q += q;" % sum_tree(off))
            if diag and extra:
                w("    q += %s + %s;" % (diag, extra))
            elif diag:
                w("    q += %s;" % diag)
            elif extra:
                w("    q += %s;" % extra)
        else:
            w("    q = %s%s;" % (diag, (" + " + extra) if extra else ""))

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t " + ", ".join("h%d" % i for i in range(N)) + ";")
    w("    uint64_t " + ", ".join("s%d" % i for i in range(N)) + ", top;")
    w("    uint128_t q, f;")
    emit_col(w, N)
    w("    h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (M, R))
    for k in range(1, N - 2):
        emit_col(w, N + k)
        w("    h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (k, M, k + 1, R))
    emit_col(w, 2 * N - 2)
    w("    h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (N - 2, M, N - 1, R))
    emit_col(w, 0, "(uint128_t)h0 * 0x%xULL" % FOLD)
    w("    s0 = (uint64_t)q & 0x%xULL; s1 = (uint64_t)(q >> %d);" % (M, R))
    for k in range(1, N - 1):
        emit_col(w, k, "(uint128_t)h%d * 0x%xULL" % (k, FOLD))
        w("    s%d += (uint64_t)q & 0x%xULL; s%d = (uint64_t)(q >> %d);" % (k, M, k + 1, R))
    emit_col(w, N - 1, "(uint128_t)h%d * 0x%xULL" % (N - 1, FOLD))
    w("    s%d += (uint64_t)q & 0x%xULL; top = (uint64_t)(q >> %d);" % (N - 1, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s%d >> %d) * 0x%xULL; s%d &= 0x%xULL;" % (FOLD, N - 1, TOP, C, N - 1, TOPM))
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = (s2 & 0x%xULL) + (s1 >> %d) + (uint64_t)(f >> %d);" % (M, R, R))
    for k in range(3, N - 1):
        w("    r->n[%d] = (s%d & 0x%xULL) + (s%d >> %d);" % (k, k, M, k - 1, R))
    w("    r->n[%d] = s%d + (s%d >> %d);" % (N - 1, N - 1, N - 2, R))
    return "\n".join(o)


def gen_sqr_low_inter(dep_chain=False, factor2=False):
    """Interleaved carry-free low-spill squaring for bk511: eliminates h0..h8
    (9 regs -> 1 reg hc) and stores r->n[3..7] immediately (5 regs -> 1 reg prev_hi).
    Peak live state drops from 27 regs to 16 regs. With factor2=True, factors out
    the *2 on off-diagonal products via q = off; q += q; (+ diag) so LLVM 18
    cannot CSE/hoist 8 live d0..d7 = a_i*2 registers."""
    def sum_tree(terms):
        if len(terms) == 1:
            return terms[0]
        mid = len(terms) // 2
        return "(%s + %s)" % (sum_tree(terms[:mid]), sum_tree(terms[mid:]))

    def col_terms(k):
        ts = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                ts.append("(uint128_t)(a%d * 2) * a%d" % (i, j))
            elif i == j:
                ts.append("(uint128_t)a%d * a%d" % (i, i))
        return ts

    def emit_col_q(w, k, extra=None):
        if not factor2:
            expr = sum_tree(col_terms(k))
            if extra:
                w("    q = %s + %s;" % (expr, extra))
            else:
                w("    q = %s;" % expr)
            return
        off, diag = [], None
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i < j:
                off.append("(uint128_t)a%d * a%d" % (i, j))
            elif i == j:
                diag = "(uint128_t)a%d * a%d" % (i, i)
        if off:
            w("    q = %s; q += q;" % sum_tree(off))
            if diag and extra:
                w("    q += %s + %s;" % (diag, extra))
            elif diag:
                w("    q += %s;" % diag)
            elif extra:
                w("    q += %s;" % extra)
        else:
            if extra:
                w("    q = %s + %s;" % (diag, extra))
            else:
                w("    q = %s;" % diag)

    o = []
    w = o.append
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t h, hc, sc, s, s0, s1, s2_lo, prev_hi, s8, top;")
    w("    uint128_t q, f;")
    if not dep_chain:
        emit_col_q(w, 9)
        w("    h = (uint64_t)q & 0x%xULL; hc = (uint64_t)(q >> %d);" % (M, R))
        emit_col_q(w, 0, "(uint128_t)h * 0x%xULL" % FOLD)
        w("    s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (M, R))
        emit_col_q(w, 10)
        w("    h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (M, R))
        emit_col_q(w, 1, "(uint128_t)h * 0x%xULL" % FOLD)
        w("    s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (M, R))
        emit_col_q(w, 11)
        w("    h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (M, R))
        emit_col_q(w, 2, "(uint128_t)h * 0x%xULL" % FOLD)
        w("    s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (M, R, M, R))
        for k in range(3, 8):
            emit_col_q(w, 9 + k)
            w("    h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (M, R))
            emit_col_q(w, k, "(uint128_t)h * 0x%xULL" % FOLD)
            w("    s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (M, R, k, M, R))
        emit_col_q(w, 8, "(uint128_t)hc * 0x%xULL" % FOLD)
        w("    s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (M, R))
        w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
        w("    r->n[8] = s8 + prev_hi;")
        w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
        w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    else:
        w("    (void)s; (void)s2_lo; (void)prev_hi;")
        w("    uint128_t c1, c2;")
        emit_col_q(w, 9)
        w("    c1 = q; h = (uint64_t)c1 & 0x%xULL; c1 >>= %d;" % (M, R))
        emit_col_q(w, 0, "(uint128_t)h * 0x%xULL" % FOLD)
        w("    c2 = q; s0 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, R))
        emit_col_q(w, 10)
        w("    c1 += q; h = (uint64_t)c1 & 0x%xULL; c1 >>= %d;" % (M, R))
        emit_col_q(w, 1, "(uint128_t)h * 0x%xULL" % FOLD)
        w("    c2 += q; s1 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, R))
        emit_col_q(w, 11)
        w("    c1 += q; h = (uint64_t)c1 & 0x%xULL; c1 >>= %d;" % (M, R))
        emit_col_q(w, 2, "(uint128_t)h * 0x%xULL" % FOLD)
        w("    c2 += q; hc = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, R))
        for k in range(3, 8):
            emit_col_q(w, 9 + k)
            w("    c1 += q; h = (uint64_t)c1 & 0x%xULL; c1 >>= %d;" % (M, R))
            emit_col_q(w, k, "(uint128_t)h * 0x%xULL" % FOLD)
            w("    c2 += q; r->n[%d] = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (k, M, R))
        emit_col_q(w, 8, "(uint128_t)(uint64_t)c1 * 0x%xULL" % FOLD)
        w("    c2 += q; s8 = (uint64_t)c2 & 0x%xULL; c2 >>= %d;" % (M, R))
        w("    sc = s8 >> %d; r->n[8] = s8 & 0x%xULL; top = (uint64_t)c2 & 0x%xULL; h = (uint64_t)(c2 >> %d);" % (TOP, TOPM, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)((top << %d) | sc) * 0x%xULL; r->n[0] = (uint64_t)f & 0x%xULL; f >>= %d;" % (SHIFT, C, M, R))
        w("    f += s1 + h * 0x%xULL; r->n[1] = (uint64_t)f & 0x%xULL; r->n[2] = hc + (uint64_t)(f >> %d);" % (FOLD, M, R))
    return "\n".join(o)


def gen_mul_k3_lowpar_cmp(serial_h=False, serial_s=False, use_3x3=False):
    """Compact 3-way Karatsuba with M2_2..4 deferred to drain (no p14..p16)
    and immediate r->n[3..7] store (no s3..s7). Tests combinations of carry-free
    vs serial-carry h/s and 64-mul vs 46-mul 3x3 inner Karatsuba."""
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
    # Partial M2: only M2_0 and M2_1 now (no p14..p16!)
    w("    sa0 = an[6]; sa1 = an[7]; sb0 = bn[6]; sb1 = bn[7];")
    w("    v = (uint128_t)sa0 * sb0; p12 = v; p6 = (uint128_t)0 - v; p9 = (uint128_t)0 - v;")
    w("    v = (uint128_t)sa0 * sb1 + (uint128_t)sa1 * sb0; p13 = v; p7 = (uint128_t)0 - v; p10 = (uint128_t)0 - v;")
    # D12
    e = bk("an[3]+an[6]", "an[4]+an[7]", "an[5]+an[8]", "bn[3]+bn[6]", "bn[4]+bn[7]", "bn[5]+bn[8]")
    w("    p9 += %s;" % e[0])
    w("    p10 += %s;" % e[1])
    w("    p11 = %s;" % e[2])
    w("    p12 += %s;" % e[3])
    w("    p13 += %s;" % e[4])
    # M1 + deferred M2_2..4 -> drain p11..p13, m22..m24 -> h2..h8!
    e = bk("an[3]", "an[4]", "an[5]", "bn[3]", "bn[4]", "bn[5]")
    w("    v = %s;" % e[2])
    w("    m22 = (uint128_t)an[6] * bn[8] + (uint128_t)an[7] * bn[7] + (uint128_t)an[8] * bn[6];")
    if serial_h:
        w("    p5 = (uint128_t)0 - v; p8 = v - m22; q = p11 - v - m22; h2 = (uint64_t)q & 0x%xULL; q >>= %d;" % (M, R))
        w("    v = %s; m23 = (uint128_t)an[7] * bn[8] + (uint128_t)an[8] * bn[7];" % e[3])
        w("    p6 -= v; p9 += v - m23; q += p12 - v - m23; h3 = (uint64_t)q & 0x%xULL; q >>= %d;" % (M, R))
        w("    v = %s; m24 = (uint128_t)an[8] * bn[8];" % e[4])
        w("    p7 -= v; p10 += v - m24; q += p13 - v - m24; h4 = (uint64_t)q & 0x%xULL; q >>= %d;" % (M, R))
        w("    q += m22; h5 = (uint64_t)q & 0x%xULL; q >>= %d;" % (M, R))
        w("    q += m23; h6 = (uint64_t)q & 0x%xULL; q >>= %d;" % (M, R))
        w("    q += m24; h7 = (uint64_t)q & 0x%xULL; h8 = (uint64_t)(q >> %d);" % (M, R))
    else:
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
    # D02
    e = bk("an[0]+an[6]", "an[1]+an[7]", "an[2]+an[8]", "bn[0]+bn[6]", "bn[1]+bn[7]", "bn[2]+bn[8]")
    w("    p6 += %s;" % e[0])
    w("    p7 += %s;" % e[1])
    w("    p8 += %s;" % e[2])
    w("    p9 += %s;" % e[3])
    w("    p10 += %s;" % e[4])
    # M0 -> drain p9..p10 -> h0..h1, fold into s0..s2
    e = bk("an[0]", "an[1]", "an[2]", "bn[0]", "bn[1]", "bn[2]")
    if serial_h:
        w("    v = %s; p3 += v; p6 -= v; q = p9 - v; h0 = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[3], M, R))
        w("    v = %s; p4 += v; p7 -= v; q += p10 - v; h1 = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[4], M, R))
        w("    q += h2; h2 = (uint64_t)q & 0x%xULL; q >>= %d; h3 += (uint64_t)q;" % (M, R))
    else:
        w("    v = %s; p3 += v; p6 -= v; q = p9 - v; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (e[3], M, R))
        w("    v = %s; p4 += v; p7 -= v; q = p10 - v; h1 += (uint64_t)q & 0x%xULL; h2 += (uint64_t)(q >> %d);" % (e[4], M, R))
    if serial_s:
        w("    (void)s; (void)prev_hi; (void)sc;")
        w("    v = %s; p3 -= v; p6 -= v; q = v + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[0], FOLD, M, R))
        w("    v = %s; p4 -= v; p7 -= v; q += v + (uint128_t)h1 * 0x%xULL; s1 = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[1], FOLD, M, R))
        w("    v = %s; p5 -= v; p8 -= v; q += v + (uint128_t)h2 * 0x%xULL; s2_lo = (uint64_t)q & 0x%xULL; q >>= %d;" % (e[2], FOLD, M, R))
        e = bk("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
        for k in range(5):
            w("    q += p%d + (%s) + (uint128_t)h%d * 0x%xULL; r->n[%d] = (uint64_t)q & 0x%xULL; q >>= %d;" % (3 + k, e[k], 3 + k, FOLD, 3 + k, M, R))
        w("    q += p8 + (uint128_t)h8 * 0x%xULL; s8 = (uint64_t)q & 0x%xULL; q >>= %d;" % (FOLD, M, R))
        w("    top = s8 >> %d; r->n[8] = s8 & 0x%xULL; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (TOP, TOPM, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)((h0 << %d) | top) * 0x%xULL; r->n[0] = (uint64_t)f & 0x%xULL; f >>= %d;" % (SHIFT, C, M, R))
        w("    f += s1 + h1 * 0x%xULL; r->n[1] = (uint64_t)f & 0x%xULL; r->n[2] = s2_lo + (uint64_t)(f >> %d);" % (FOLD, M, R))
    else:
        w("    v = %s; p3 -= v; p6 -= v; q = v + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (e[0], FOLD, M, R))
        w("    v = %s; p4 -= v; p7 -= v; q = v + (uint128_t)h1 * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (e[1], FOLD, M, R))
        w("    v = %s; p5 -= v; p8 -= v; q = v + (uint128_t)h2 * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (e[2], FOLD, M, R, M, R))
        e = bk("an[0]+an[3]", "an[1]+an[4]", "an[2]+an[5]", "bn[0]+bn[3]", "bn[1]+bn[4]", "bn[2]+bn[5]")
        for k in range(5):
            w("    q = p%d + (%s) + (uint128_t)h%d * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (3 + k, e[k], 3 + k, FOLD, M, R, 3 + k, M, R))
        w("    q = p8 + (uint128_t)h8 * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (FOLD, M, R))
        w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
        w("    r->n[8] = s8 + prev_hi;")
        w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
        w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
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
static void mul_lowpar_cmp(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_lowpar_cmp(serial_h=False, serial_s=False, use_3x3=False) + r'''
}
__attribute__((noinline))
static void mul_lowpar_sh(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_lowpar_cmp(serial_h=True, serial_s=False, use_3x3=False) + r'''
}
__attribute__((noinline))
static void mul_lowpar_ss(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_lowpar_cmp(serial_h=False, serial_s=True, use_3x3=False) + r'''
}
__attribute__((noinline))
static void mul_cmp_early(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_lowpar_cmp(serial_h=True, serial_s=True, use_3x3=False) + r'''
}
__attribute__((noinline))
static void mul_k3x3_lowpar(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_mul_k3_lowpar_cmp(serial_h=False, serial_s=False, use_3x3=True) + r'''
}
__attribute__((noinline))
static void sqr_body_orig(secp256k1_fe *r, const secp256k1_fe *a) {
    bk_fe_sqr_body(r, a);
}
__attribute__((noinline))
static void sqr_low_nod(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD, flat=False) + r'''
}
__attribute__((noinline))
static void sqr_low_nod_f2(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_nod_f2() + r'''
}
__attribute__((noinline))
static void sqr_low_inter(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_inter(dep_chain=False, factor2=False) + r'''
}
__attribute__((noinline))
static void sqr_low_inter_f2(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_inter(dep_chain=False, factor2=True) + r'''
}
__attribute__((noinline))
static void sqr_low_chain_f2(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_inter(dep_chain=True, factor2=True) + r'''
}

static void check_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*), int b8) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r, r2; unsigned char buf[BK_FE_BYTES], buf2[BK_FE_BYTES];
        secp256k1_fe_set_bytes_limit(&a, td_fe_a[i]); secp256k1_fe_set_bytes_limit(&b, td_fe_b[i]);
        fn(&r, &a, &b); secp256k1_fe_normalize(&r); secp256k1_fe_get_bytes(buf, &r);
        if (memcmp(buf, td_fe_mul[i], BK_FE_BYTES) != 0) { printf("FAIL %s [%d]\n", name, i); exit(1); }
        /* Also test in-place r == a with b up to ~15*M (sub with m=6)! */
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
    bench_mul("lowpar_cmp (64m)", mul_lowpar_cmp, 0);
    bench_mul("lowpar_sh (64m)", mul_lowpar_sh, 0);
    bench_mul("lowpar_ss (64m)", mul_lowpar_ss, 0);
    bench_mul("cmp_early (64m)", mul_cmp_early, 1);
    bench_mul("k3x3_lowpar (46m)", mul_k3x3_lowpar, 0);
    bench_sqr("body_orig (55m)", sqr_body_orig);
    bench_sqr("low_nod (55m)", sqr_low_nod);
    bench_sqr("low_nod_f2 (55m)", sqr_low_nod_f2);
    bench_sqr("low_inter (55m)", sqr_low_inter);
    bench_sqr("low_inter_f2 (55m)", sqr_low_inter_f2);
    bench_sqr("low_chain_f2 (55m)", sqr_low_chain_f2);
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
    for fn in ("mul_k3_9reg", "mul_lowpar_cmp", "mul_lowpar_sh", "mul_lowpar_ss", "mul_cmp_early",
               "mul_k3x3_lowpar", "sqr_body_orig", "sqr_low_nod", "sqr_low_nod_f2", "sqr_low_inter", "sqr_low_inter_f2", "sqr_low_chain_f2"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            print("DIS %-18s insns=%4d  sp_ops=%3d  muls=%3d" % (fn, len(lines), sp, muls))
            if fn == "sqr_low_nod" and sp > 60 and any("umulh" in l for l in lines):
                print("--- sqr_low_nod head (40 insns) ---")
                for l in lines[:40]:
                    print(l)
except Exception:
    pass
