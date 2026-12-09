#!/usr/bin/env python3
"""AArch64 lab: generates candidate bk511 8x64 mul/sqr kernels into
lab/variants.h, after checking each one in the simulator from
tools/gen_fe8x64.py against Python integers.

Every kernel has the signature (uint64_t *r, const uint64_t *a,
const uint64_t *b) with a 40-word scratch buffer t, and leaves r < 2^512,
r = a*b (or a*a) mod p. Inputs are any values below 2^512.
"""

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import gen_fe8x64 as g  # noqa: E402

N = 8
TWO_C = g.TWO_C
P = 2**511 - g.C
M64 = (1 << 64) - 1
WORK = ["x%d" % i for i in range(4, 18)] + ["x%d" % i for i in range(19, 29)] + ["x30"]  # 25 regs
CLOBBER = ", ".join('"%s"' % r for r in WORK) + ', "cc", "memory"'


class Pool:
    def __init__(self, regs):
        self.free = list(regs)

    def get(self):
        return self.free.pop(0)

    def put(self, r):
        assert r not in self.free
        self.free.append(r)


def ld(L, reg, ptr, i):
    L.append("ldr %s, [%%[%s], #%d]" % (reg, ptr, 8 * i))


def st(L, reg, ptr, i):
    L.append("str %s, [%%[%s], #%d]" % (reg, ptr, 8 * i))


def reduce_regs(L, H, low_ptr, low_off, pool):
    """Words 0..7 at [low_ptr + low_off], words 8..15 in registers H; r =
    the 512-bit fold. Same arithmetic as gen_fe8x64.arm_reduce."""
    C2 = pool.get()
    R = [pool.get() for _ in range(N)]
    top, tmp, lo, hi = pool.get(), pool.get(), pool.get(), pool.get()
    L.extend(g.arm_const(C2, TWO_C))
    for j in range(N):
        L.append("mul %s, %s, %s" % (lo, H[j], C2))
        ld(L, R[j], low_ptr, low_off + j)
        L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j], R[j], lo))
    L.append("adc %s, xzr, xzr" % top)
    for j in range(N):
        L.append("umulh %s, %s, %s" % (hi, H[j], C2))
        if j < N - 1:
            L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", R[j + 1], R[j + 1], hi))
        else:
            L.append("adc %s, %s, %s" % (top, top, hi))
    L.append("mul %s, %s, %s" % (tmp, top, C2))
    L.append("adds %s, %s, %s" % (R[0], R[0], tmp))
    for j in range(1, N):
        L.append("adcs %s, %s, xzr" % (R[j], R[j]))
    L.append("csel %s, %s, xzr, cs" % (tmp, C2))
    L.append("add %s, %s, %s" % (R[0], R[0], tmp))
    for j in range(0, N, 2):
        L.append("stp %s, %s, [%%[r], #%d]" % (R[j], R[j + 1], 8 * j))


# --- A: the shipped kernel (product scanning, one accumulator triple) -------

def v_comba_mul():
    return g.arm_mul()


def v_comba_sqr():
    return g.arm_sqr()


# --- B: product scanning with two accumulator triples per column -------------

def comba2(L, X, Y, sqr):
    """Columns of X*Y; low 8 words to t[0..7], returns regs with words 8..15.
    Products of a column alternate between triples A and B."""
    A = ["x21", "x22", "x23"]
    B = ["x26", "x27", "x28"]
    lo, hi = "x24", "x25"
    for r in A:
        L.append("mov %s, xzr" % r)
    high = []
    for k in range(2 * N - 1):
        prods = []
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if sqr:
                if i < j:
                    prods.append((X[i], X[j], 2))
                elif i == j:
                    prods.append((X[i], X[i], 1))
            else:
                prods.append((X[i], Y[j], 1))
        useB = sum(t for _, _, t in prods) >= 2
        if useB:
            for r in B:
                L.append("mov %s, xzr" % r)
        n = 0
        for x, y, times in prods:
            L.append("mul %s, %s, %s" % (lo, x, y))
            L.append("umulh %s, %s, %s" % (hi, x, y))
            for _ in range(times):
                # A doubled product goes once into each triple.
                acc = A if (n % 2 == 0 or not useB) else B
                n += 1
                L.append("adds %s, %s, %s" % (acc[0], acc[0], lo))
                L.append("adcs %s, %s, %s" % (acc[1], acc[1], hi))
                L.append("adc %s, %s, xzr" % (acc[2], acc[2]))
        if useB:
            L.append("adds %s, %s, %s" % (A[0], A[0], B[0]))
            L.append("adcs %s, %s, %s" % (A[1], A[1], B[1]))
            L.append("adc %s, %s, %s" % (A[2], A[2], B[2]))
        if k < N:
            st(L, A[0], "t", k)
        else:
            # X[k-8] (and Y[k-8]) are dead after column k.
            L.append("mov %s, %s" % (X[k - N], A[0]))
            high.append(X[k - N])
        A = A[1:] + A[:1]
        L.append("mov %s, xzr" % A[2])
    L.append("mov %s, %s" % (X[N - 1], A[0]))
    high.append(X[N - 1])
    return high


def v_comba2_mul():
    L = []
    X = ["x%d" % i for i in range(4, 12)]
    Y = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    g.arm_load(L, X, "a")
    g.arm_load(L, Y, "b")
    H = comba2(L, X, Y, False)
    pool = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool)
    return L


def v_comba2_sqr():
    L = []
    X = ["x%d" % i for i in range(4, 12)]
    g.arm_load(L, X, "a")
    H = comba2(L, X, None, True)
    pool = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool)
    return L


# --- C: operand scanning (rows), two carry passes per row --------------------

def v_rows_mul():
    L = []
    Y = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    g.arm_load(L, Y, "b")
    pool = Pool(["x%d" % i for i in range(4, 12)] + ["x21", "x22", "x23", "x26", "x27", "x28"])
    tmp = "x24"
    w = {}
    for i in range(N):
        ai = pool.get()
        ld(L, ai, "a", i)
        if i == 0:
            for j in range(N):
                w[j] = pool.get()
                L.append("mul %s, %s, %s" % (w[j], ai, Y[j]))
        else:
            for j in range(N):
                L.append("mul %s, %s, %s" % (tmp, ai, Y[j]))
                L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + j], w[i + j], tmp))
            w[i + N] = pool.get()
            L.append("cset %s, cs" % w[i + N])
        for j in range(N - 1):
            L.append("umulh %s, %s, %s" % (tmp, ai, Y[j]))
            L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + 1 + j], w[i + 1 + j], tmp))
        L.append("umulh %s, %s, %s" % (tmp, ai, Y[N - 1]))
        if i == 0:
            w[N] = pool.get()
            L.append("adc %s, %s, xzr" % (w[N], tmp))
        else:
            L.append("adc %s, %s, %s" % (w[i + N], w[i + N], tmp))
        pool.put(ai)
        st(L, w[i], "t", i)
        pool.put(w[i])
    H = [w[k] for k in range(N, 2 * N)]
    pool2 = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool2)
    return L


# --- D: one level of subtractive Karatsuba over 4x4 comba blocks -------------
#
# a = a0 + 2^256 a1, b = b0 + 2^256 b1:
# a*b = L + 2^256 (L + H + (a0 - a1)(b1 - b0)) + 2^512 H, with L = a0 b0,
# H = a1 b1. t: [0..15] L||H (then the product), [16..23] |a0-a1||b1-b0|,
# [24..31] M = |a0-a1| |b1-b0|, [32..40] mid, [41] sign mask.

def comba4(L, X, Y, off, sqr=False):
    acc = ["x21", "x22", "x23"]
    lo, hi = "x24", "x25"
    for r in acc:
        L.append("mov %s, xzr" % r)
    for k in range(7):
        for i in range(max(0, k - 3), min(k, 3) + 1):
            j = k - i
            if sqr and i > j:
                continue
            times = 2 if (sqr and i < j) else 1
            L.append("mul %s, %s, %s" % (lo, X[i], Y[j]))
            L.append("umulh %s, %s, %s" % (hi, X[i], Y[j]))
            for _ in range(times):
                L.append("adds %s, %s, %s" % (acc[0], acc[0], lo))
                L.append("adcs %s, %s, %s" % (acc[1], acc[1], hi))
                L.append("adc %s, %s, xzr" % (acc[2], acc[2]))
        st(L, acc[0], "t", off + k)
        acc = acc[1:] + acc[:1]
        L.append("mov %s, xzr" % acc[2])
    st(L, acc[0], "t", off + 7)


def absdiff4(L, X, Y, D, mask):
    """D = |X - Y| (4 words), mask = all ones if X < Y."""
    for k in range(4):
        L.append("%s %s, %s, %s" % ("subs" if k == 0 else "sbcs", D[k], X[k], Y[k]))
    L.append("csetm %s, cc" % mask)
    for k in range(4):
        L.append("eor %s, %s, %s" % (D[k], D[k], mask))
    for k in range(4):
        L.append("%s %s, %s, %s" % ("subs" if k == 0 else "sbcs", D[k], D[k], mask))


def kara_combine(L):
    """t[0..15] = L||H; add 2^256 * (L + H + (-1)^s M) into it, leave the
    product's words 8..15 in registers, return them."""
    S = "x20"
    ld(L, S, "t", 41)
    # mid = L + H (9 words) -> t[32..40]
    a, b = "x4", "x5"
    for k in range(N):
        ld(L, a, "t", k)
        ld(L, b, "t", 8 + k)
        L.append("%s %s, %s, %s" % ("adds" if k == 0 else "adcs", a, a, b))
        st(L, a, "t", 32 + k)
    L.append("cset %s, cs" % a)
    st(L, a, "t", 40)
    # mid += (M ^ S) + s, sign-extended
    L.append("adds xzr, %s, %s" % (S, S))  # C = s
    for k in range(N):
        ld(L, a, "t", 32 + k)
        ld(L, b, "t", 24 + k)
        L.append("eor %s, %s, %s" % (b, b, S))
        L.append("adcs %s, %s, %s" % (a, a, b))
        st(L, a, "t", 32 + k)
    ld(L, a, "t", 40)
    L.append("adc %s, %s, %s" % (a, a, S))
    st(L, a, "t", 40)
    # product words 4..15 += mid[0..8]
    W = ["x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"]
    for k in range(12):
        ld(L, W[k], "t", 4 + k)
    for k in range(12):
        if k < 9:
            ld(L, a, "t", 32 + k)
            L.append("%s %s, %s, %s" % ("adds" if k == 0 else "adcs", W[k], W[k], a))
        else:
            L.append("adcs %s, %s, xzr" % (W[k], W[k]))
    for k in range(4):
        st(L, W[k], "t", 4 + k)
    return W[4:]


def v_kara_mul():
    L = []
    A = ["x%d" % i for i in range(4, 12)]
    B = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    g.arm_load(L, A, "a")
    g.arm_load(L, B, "b")
    D = ["x21", "x22", "x23", "x24"]
    absdiff4(L, A[:4], A[4:], D, "x25")
    for k in range(4):
        st(L, D[k], "t", 16 + k)
    st(L, "x25", "t", 41)
    absdiff4(L, B[4:], B[:4], D, "x25")
    for k in range(4):
        st(L, D[k], "t", 20 + k)
    ld(L, "x26", "t", 41)
    L.append("eor %s, %s, %s" % ("x26", "x26", "x25"))
    st(L, "x26", "t", 41)
    comba4(L, A[:4], B[:4], 0)
    comba4(L, A[4:], B[4:], 8)
    X, Y = ["x4", "x5", "x6", "x7"], ["x8", "x9", "x10", "x11"]
    for k in range(4):
        ld(L, X[k], "t", 16 + k)
        ld(L, Y[k], "t", 20 + k)
    comba4(L, X, Y, 24)
    H = kara_combine(L)
    pool = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool)
    return L


def v_kara_sqr():
    """a^2 = L + 2^256 (L + H - (a0 - a1)^2) + 2^512 H."""
    L = []
    A = ["x%d" % i for i in range(4, 12)]
    g.arm_load(L, A, "a")
    X = ["x12", "x13", "x14", "x15"]
    absdiff4(L, A[:4], A[4:], X, "x25")
    L.append("mvn x25, xzr")  # sign: always subtract
    st(L, "x25", "t", 41)
    comba4(L, A[:4], A[:4], 0, sqr=True)
    comba4(L, A[4:], A[4:], 8, sqr=True)
    comba4(L, X, X, 24, sqr=True)
    H = kara_combine(L)
    pool = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool)
    return L


class Rows:
    """Operand-scanning accumulator: words w[k] live in registers from a pool.
    add_chain(start, vals) adds vals into w[start..] in one carry chain and
    puts the carry into the next word (no overflow there: the caller's sum
    is bounded, and the simulator checks all-ones inputs)."""

    def __init__(self, L, pool):
        self.L, self.pool, self.w = L, pool, {}

    def add_chain(self, start, vals):
        L, w = self.L, self.w
        first = True
        for n, v in enumerate(vals):
            k = start + n
            if k not in w:
                w[k] = self.pool.get()
                L.append("%s %s, %s, xzr" % ("adds" if first else "adcs", w[k], v))
            else:
                L.append("%s %s, %s, %s" % ("adds" if first else "adcs", w[k], w[k], v))
                first = False
            first = False
        k = start + len(vals)
        if first:
            return
        if k in w:
            L.append("adc %s, %s, xzr" % (w[k], w[k]))
        else:
            w[k] = self.pool.get()
            L.append("cset %s, cs" % w[k])

    def retire(self, k, ptr="t"):
        st(self.L, self.w[k], ptr, k)
        self.pool.put(self.w.pop(k))


def v_rows_sqr():
    L = []
    A = ["x12", "x13", "x14", "x15", "x16", "x17", "x19", "x20"]
    g.arm_load(L, A, "a")
    pool = Pool(["x%d" % i for i in range(4, 12)] + ["x21", "x22", "x23", "x26", "x27", "x28", "x30"])
    R = Rows(L, pool)
    lo, hi = "x24", "x25"
    # Cross products a_i a_j (i < j), row by row. Each value is computed
    # just before the add that uses it; renaming makes lo/hi reuse free.
    for i in range(N - 1):
        js = list(range(i + 1, N))
        # chain 1: lo words into w[i+j]
        k0 = i + js[0]
        first = True
        for n, j in enumerate(js):
            L.append("mul %s, %s, %s" % (lo, A[i], A[j]))
            k = i + j
            if k not in R.w:
                R.w[k] = pool.get()
                L.append(("adds %s, %s, xzr" if first else "adcs %s, %s, xzr") % (R.w[k], lo))
            else:
                L.append("%s %s, %s, %s" % ("adds" if first else "adcs", R.w[k], R.w[k], lo))
            first = False
        k = i + N
        if k in R.w:
            L.append("adc %s, %s, xzr" % (R.w[k], R.w[k]))
        else:
            R.w[k] = pool.get()
            L.append("cset %s, cs" % R.w[k])
        # chain 2: hi words into w[i+j+1]
        first = True
        for n, j in enumerate(js):
            L.append("umulh %s, %s, %s" % (hi, A[i], A[j]))
            k = i + j + 1
            if k not in R.w:
                R.w[k] = pool.get()
                L.append(("adds %s, %s, xzr" if first else "adcs %s, %s, xzr") % (R.w[k], hi))
            else:
                L.append("%s %s, %s, %s" % ("adds" if first else "adcs", R.w[k], R.w[k], hi))
            first = False
        k = i + N + 1
        if k <= 2 * N - 1:
            if k in R.w:
                L.append("adc %s, %s, xzr" % (R.w[k], R.w[k]))
            else:
                R.w[k] = pool.get()
                L.append("cset %s, cs" % R.w[k])
    # w[1..14] hold the cross sum (w[15] may hold 0). Double it with extr,
    # from the top down, into w'[1..15]; then add the squares.
    w = R.w
    if 15 in w:
        L.append("extr %s, %s, %s, #63" % (w[15], w[15], w[14]))
    else:
        w[15] = pool.get()
        L.append("lsr %s, %s, #63" % (w[15], w[14]))
    for k in range(14, 1, -1):
        L.append("extr %s, %s, %s, #63" % (w[k], w[k], w[k - 1]))
    L.append("lsl %s, %s, #1" % (w[1], w[1]))
    # squares: a_i^2 -> (lo at 2i, hi at 2i+1), one chain over 16 words
    for i in range(N):
        L.append("mul %s, %s, %s" % (lo, A[i], A[i]))
        L.append("umulh %s, %s, %s" % (hi, A[i], A[i]))
        if i == 0:
            st(L, lo, "t", 0)
            L.append("adds %s, %s, %s" % (w[1], w[1], hi))
        else:
            L.append("adcs %s, %s, %s" % (w[2 * i], w[2 * i], lo))
            L.append("adcs %s, %s, %s" % (w[2 * i + 1], w[2 * i + 1], hi))
    for k in range(1, N):
        st(L, w[k], "t", k)
    H = [w[k] for k in range(N, 2 * N)]
    pool2 = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool2)
    return L


def rows_block_steps(Bregs, pool, out_off, tmp, name):
    """Generator of per-row instruction lists for a (8 x len(Bregs)) row
    product a * B; finished low words go to t[out_off + i]. Returns (via
    the final yield value list) the registers of the top len(Bregs)+?
    words. Each row: load a_i, lo chain, hi chain."""
    m = len(Bregs)
    w = {}
    for i in range(N):
        L = []
        ai = pool.get()
        ld(L, ai, "a", i)
        if i == 0:
            for j in range(m):
                w[j] = pool.get()
                L.append("mul %s, %s, %s" % (w[j], ai, Bregs[j]))
        else:
            for j in range(m):
                L.append("mul %s, %s, %s" % (tmp, ai, Bregs[j]))
                L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + j], w[i + j], tmp))
            w[i + m] = pool.get()
            L.append("cset %s, cs" % w[i + m])
        for j in range(m - 1):
            L.append("umulh %s, %s, %s" % (tmp, ai, Bregs[j]))
            L.append("%s %s, %s, %s" % ("adds" if j == 0 else "adcs", w[i + 1 + j], w[i + 1 + j], tmp))
        L.append("umulh %s, %s, %s" % (tmp, ai, Bregs[m - 1]))
        if i == 0:
            w[m] = pool.get()
            L.append("adc %s, %s, xzr" % (w[m], tmp))
        else:
            L.append("adc %s, %s, %s" % (w[i + m], w[i + m], tmp))
        pool.put(ai)
        st(L, w[i], "t", out_off + i)
        pool.put(w[i])
        del w[i]
        yield L, None
    yield [], [w[k] for k in range(N, N + m)]


def v_split_mul():
    """a*b = a*b_lo + 2^256 a*b_hi: two independent 8x4 row products,
    interleaved row by row, then one 12-word carry chain."""
    L = []
    BL = ["x12", "x13", "x14", "x15"]
    BH = ["x16", "x17", "x19", "x20"]
    g.arm_load(L, BL + BH, "b")
    pool = Pool(["x%d" % i for i in range(4, 12)] + ["x21", "x22", "x23", "x26", "x27", "x28", "x30"])
    g0 = rows_block_steps(BL, pool, 0, "x24", "lo")
    g1 = rows_block_steps(BH, pool, 16, "x25", "hi")
    top0 = top1 = None
    for (c0, r0), (c1, r1) in zip(g0, g1):
        L.extend(c0)
        L.extend(c1)
        top0, top1 = r0 or top0, r1 or top1
    # P0 words 0..7 at t[0..7], 8..11 in top0; P1 words 0..7 at t[16..23],
    # 8..11 in top1. Result word k: P0[k] + P1[k-4].
    tmp = "x24"
    F = {}
    for k in range(4, 8):  # words 4..7: P0 in t[k], P1[k-4] in t[16+k-4]
        F[k] = pool.get() if k > 4 else "x25"
        ld(L, F[k], "t", k)
        ld(L, tmp, "t", 16 + k - 4)
        L.append("%s %s, %s, %s" % ("adds" if k == 4 else "adcs", F[k], F[k], tmp))
        st(L, F[k], "t", k)
        if k > 4:
            pool.put(F[k])
    for k in range(8, 12):  # P0[k] (top0) + P1[k-4] (t[16+k-4])
        ld(L, tmp, "t", 16 + k - 4)
        L.append("adcs %s, %s, %s" % (top0[k - 8], top0[k - 8], tmp))
    for k in range(12, 16):
        L.append("adcs %s, %s, xzr" % (top1[k - 12], top1[k - 12]))
    H = top0 + top1
    pool2 = Pool([r for r in WORK if r not in H])
    reduce_regs(L, H, "t", 0, pool2)
    return L


VARIANTS = [
    ("comba", "mul", v_comba_mul),
    ("comba", "sqr", v_comba_sqr),
    ("comba2", "mul", v_comba2_mul),
    ("comba2", "sqr", v_comba2_sqr),
    ("rows", "mul", v_rows_mul),
    ("rows", "sqr", v_rows_sqr),
    ("split", "mul", v_split_mul),
    ("kara", "mul", v_kara_mul),
    ("kara", "sqr", v_kara_sqr),
]


def check(prog, kind, trials):
    rng = random.Random(7)
    edge = [0, 1, 1 << 63, M64]
    for t in range(trials):
        def rv():
            return sum((rng.choice(edge) if rng.random() < 0.5 else rng.getrandbits(64)) << (64 * i) for i in range(N))
        a, b = rv(), rv()
        if t % 5 == 0:
            a = 2**512 - 1
        if t % 7 == 0:
            b = 2**512 - 1
        if t % 11 == 0:
            a, b = 2**512 - 1, -(-((t % 5 + 1) * 2**512) // (TWO_C - 1))
        if kind == "sqr":
            b = a
        mem = {"r": [0] * N, "a": [(a >> (64 * i)) & M64 for i in range(N)],
               "b": [(b >> (64 * i)) & M64 for i in range(N)], "t": [0] * 42}
        g.sim_arm64(prog, mem, {x: x for x in mem})
        got = sum(x << (64 * i) for i, x in enumerate(mem["r"]))
        assert got < 2**512 and (got - a * b) % P == 0, (kind, hex(a), hex(b))


def stats(prog):
    n = {"mul": 0, "flag": 0, "mem": 0, "other": 0}
    for ln in prog:
        op = ln.split()[0]
        if op in ("mul", "umulh"):
            n["mul"] += 1
        elif op in ("adds", "adcs", "adc", "subs", "sbcs", "sbc", "cset", "csetm", "csel"):
            n["flag"] += 1
        elif op in ("ldr", "str", "ldp", "stp"):
            n["mem"] += 1
        else:
            n["other"] += 1
    return n


def main():
    trials = int(sys.argv[1]) if len(sys.argv) > 1 else 600
    o = ["/* Generated by bk/lab/gen_lab_arm.py. Do not edit. */", "#include <stdint.h>", ""]
    names = []
    for name, kind, fn in VARIANTS:
        prog = fn()
        check(prog, kind, trials)
        n = stats(prog)
        print("%-8s %s ok  insns %4d  mul %3d flag %3d mem %3d other %3d" % (
            name, kind, len(prog), n["mul"], n["flag"], n["mem"], n["other"]))
        fname = "lab_%s_%s" % (name, kind)
        names.append((fname, name + " " + kind, kind))
        o.append("static void %s(uint64_t *r, const uint64_t *a, const uint64_t *b) {" % fname)
        o.append("    uint64_t t[42];")
        o.append("    (void)b;")
        o.append("    __asm__ __volatile__(")
        for ln in prog:
            o.append('        "%s\\n"' % ln)
        o.append("        :")
        o.append('        : [r] "r"(r), [a] "r"(a), [b] "r"(b), [t] "r"(t)')
        o.append("        : %s);" % CLOBBER)
        o.append("}")
        o.append("")
    o.append("typedef void (*lab_fn)(uint64_t *, const uint64_t *, const uint64_t *);")
    o.append("static const struct { lab_fn fn; const char *name; int sqr; } lab_variants[] = {")
    for fname, label, kind in names:
        o.append('    {%s, "%s", %d},' % (fname, label, kind == "sqr"))
    o.append("};")
    with open(os.path.join(HERE, "variants.h"), "w") as f:
        f.write("\n".join(o) + "\n")


if __name__ == "__main__":
    main()
