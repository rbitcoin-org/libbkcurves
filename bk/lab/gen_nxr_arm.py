#!/usr/bin/env python3
"""AArch64 assembly for the generic-field mul/sqr (9x57 for bk511), by direct
translation of the generated C in src/curves/<curve>_field_mul.h.

Each C statement maps to a fixed instruction pattern, in the same order, so
the arithmetic is the C's arithmetic: the bound proofs in gen_curve.py
(emit_mulsqr) carry over. check() runs the C statements in Python (exact
128-bit semantics) and the emitted instructions in the simulator from
tools/gen_fe8x64.py, and requires identical output limbs.

u128 accumulator X lives in two registers (lo, hi):
  accum_mul(X, A, B)  mul t0,A,B; umulh t1,A,B; adds X.lo,X.lo,t0; adc X.hi,X.hi,t1
                      (or, when X is known zero, mul/umulh straight into X)
  rshift(X, 57)       extr X.lo,X.hi,X.lo,#57; lsr X.hi,X.hi,#57
  rshift(X, 64)       X.lo := X.hi's register, X.hi := zero (register rename)
  accum_u64(X, v)     adds X.lo,X.lo,v; adc X.hi,X.hi,xzr
"""

import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import gen_fe8x64 as g  # noqa: E402

M64 = (1 << 64) - 1
SRC = os.path.join(HERE, "..", "src", "curves", "bk511_field_mul.h")


def parse(fname):
    src = open(SRC).read()
    i = src.index("static void %s(" % fname)
    j = src.index("\n}\n", i)
    body = src[src.index("{", i) + 1:j]
    return [s.strip() for s in body.split(";") if s.strip()]


class Emitter:
    def __init__(self, nlimbs, sqr):
        self.L = []
        self.n = nlimbs
        self.sqr = sqr
        free = ["x%d" % i for i in range(4, 18)] + ["x%d" % i for i in range(19, 29)] + ["x30"]
        self.free = free
        self.var = {}      # C u64 name -> register
        self.acc = {}      # 'c'/'d' -> [lo, hi, zero_flag]
        self.const = {}    # constant value -> register
        self.t0, self.t1, self.tb = self.get(), self.get(), self.get()

    def get(self):
        return self.free.pop(0)

    def put(self, r):
        self.free.append(r)

    def creg(self, v):
        if v not in self.const:
            r = self.get()
            self.L.extend(g.arm_const(r, v))
            self.const[v] = r
        return self.const[v]

    def operand(self, e):
        """Register holding u64 expression e (may emit code into t-regs)."""
        e = e.strip()
        while e.startswith("(") and e.endswith(")") and e.count("(") == 1:
            e = e[1:-1].strip()
        m = re.fullmatch(r"(a\d+) \* 2", e)
        if m:
            r = self.tb if not hasattr(self, "_tb2") else None
            self.L.append("lsl %s, %s, #1" % (self.tb, self.var[m.group(1)]))
            return self.tb
        m = re.fullmatch(r"b->n\[(\d+)\]", e)
        if m:
            self.L.append("ldr %s, [%%[b], #%d]" % (self.tb, 8 * int(m.group(1))))
            return self.tb
        m = re.fullmatch(r"secp256k1_u128_to_u64\(&(\w)\)( & (0x[0-9a-f]+)ULL)?", e)
        if m:
            lo = self.acc[m.group(1)][0]
            if m.group(3):
                self.L.append("and %s, %s, #%s" % (self.tb, lo, m.group(3)))
                return self.tb
            return lo
        m = re.fullmatch(r"(0x[0-9a-f]+)ULL", e)
        if m:
            return self.creg(int(m.group(1), 16))
        if e in self.var:
            return self.var[e]
        raise ValueError("operand: " + e)

    def stmt(self, s):
        L = self.L
        m = re.fullmatch(r"uint64_t (a\d+) = a->n\[(\d+)\]", s)
        if m:
            r = self.get()
            L.append("ldr %s, [%%[a], #%d]" % (r, 8 * int(m.group(2))))
            self.var[m.group(1)] = r
            return
        if s.startswith("uint64_t ") or s.startswith("secp256k1_uint128 "):
            for nm in re.findall(r"\w+", s.split(" ", 1)[1]):
                if s.startswith("uint64_t "):
                    self.var[nm] = self.get()
                else:
                    self.acc[nm] = [self.get(), self.get(), True]
            return
        m = re.fullmatch(r"secp256k1_u128_from_u64\(&(\w), 0\)", s)
        if m:
            self.acc[m.group(1)][2] = True
            return
        m = re.fullmatch(r"secp256k1_u128_accum_mul\(&(\w), (.*)\)", s)
        if m:
            X = self.acc[m.group(1)]
            args = split_args(m.group(2))
            A = self.operand(args[0])
            if A == self.tb and ("b->n" in args[1] or "&" in args[1] or "* 2" in args[1]):
                L.append("mov %s, %s" % (self.t1, A))
                A = self.t1
            B = self.operand(args[1])
            if X[2]:
                L.append("mul %s, %s, %s" % (X[0], A, B))
                L.append("umulh %s, %s, %s" % (X[1], A, B))
                X[2] = False
            else:
                L.append("mul %s, %s, %s" % (self.t0, A, B))
                L.append("umulh %s, %s, %s" % (self.tb if A != self.tb and B != self.tb else self.t1, A, B))
                hi = self.tb if A != self.tb and B != self.tb else self.t1
                L.append("adds %s, %s, %s" % (X[0], X[0], self.t0))
                L.append("adc %s, %s, %s" % (X[1], X[1], hi))
            return
        m = re.fullmatch(r"secp256k1_u128_accum_u64\(&(\w), (\w+)\)", s)
        if m:
            X = self.acc[m.group(1)]
            v = self.var[m.group(2)]
            if X[2]:
                L.append("mov %s, %s" % (X[0], v))
                L.append("mov %s, xzr" % X[1])
                X[2] = False
            else:
                L.append("adds %s, %s, %s" % (X[0], X[0], v))
                L.append("adc %s, %s, xzr" % (X[1], X[1]))
            return
        m = re.fullmatch(r"secp256k1_u128_rshift\(&(\w), (\d+)\)", s)
        if m:
            X = self.acc[m.group(1)]
            n = int(m.group(2))
            if n == 64:
                X[0], X[1] = X[1], X[0]
                L.append("mov %s, xzr" % X[1])
            else:
                L.append("extr %s, %s, %s, #%d" % (X[0], X[1], X[0], n))
                L.append("lsr %s, %s, #%d" % (X[1], X[1], n))
            return
        m = re.fullmatch(r"(\w+) = secp256k1_u128_to_u64\(&(\w)\)( & (0x[0-9a-f]+)ULL)?", s)
        if m:
            dst = self.var[m.group(1)]
            lo = self.acc[m.group(2)][0]
            if m.group(4):
                L.append("and %s, %s, #%s" % (dst, lo, m.group(4)))
            else:
                L.append("mov %s, %s" % (dst, lo))
            return
        m = re.fullmatch(r"r->n\[(\d+)\] = secp256k1_u128_to_u64\(&(\w)\)( & (0x[0-9a-f]+)ULL)?", s)
        if m:
            lo = self.acc[m.group(2)][0]
            if m.group(4):
                L.append("and %s, %s, #%s" % (self.t0, lo, m.group(4)))
                L.append("str %s, [%%[r], #%d]" % (self.t0, 8 * int(m.group(1))))
            else:
                L.append("str %s, [%%[r], #%d]" % (lo, 8 * int(m.group(1))))
            return
        m = re.fullmatch(r"(\w+) = (\w+) >> (\d+)", s)
        if m:
            L.append("lsr %s, %s, #%s" % (self.var[m.group(1)], self.var[m.group(2)], m.group(3)))
            return
        m = re.fullmatch(r"(\w+) &= (0x[0-9a-f]+)ULL", s)
        if m:
            r = self.var[m.group(1)]
            L.append("and %s, %s, #%s" % (r, r, m.group(2)))
            return
        m = re.fullmatch(r"(\w+) = \((\w+) << (\d+)\) \| (\w+)", s)
        if m:
            L.append("orr %s, %s, %s, lsl #%s" % (self.var[m.group(1)], self.var[m.group(4)], self.var[m.group(2)], m.group(3)))
            return
        raise ValueError("statement: " + s)


def split_args(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
            continue
        depth += ch == "("
        depth -= ch == ")"
        cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def translate(fname):
    stmts = parse(fname)
    e = Emitter(9, "sqr" in fname)
    for s in stmts:
        e.stmt(s)
    return e.L


# --- the C, run in Python ----------------------------------------------------

def run_c(stmts, a, b):
    env = {}
    acc = {}
    r = [None] * 9

    def ev(e):
        e = e.strip()
        while e.startswith("(") and e.endswith(")") and e.count("(") == 1:
            e = e[1:-1].strip()
        m = re.fullmatch(r"(a\d+) \* 2", e)
        if m:
            return (env[m.group(1)] * 2) & M64
        m = re.fullmatch(r"b->n\[(\d+)\]", e)
        if m:
            return b[int(m.group(1))]
        m = re.fullmatch(r"secp256k1_u128_to_u64\(&(\w)\)( & (0x[0-9a-f]+)ULL)?", e)
        if m:
            v = acc[m.group(1)] & M64
            return v & int(m.group(3), 16) if m.group(3) else v
        m = re.fullmatch(r"(0x[0-9a-f]+)ULL", e)
        if m:
            return int(m.group(1), 16)
        return env[e]

    for s in stmts:
        m = re.fullmatch(r"uint64_t (a\d+) = a->n\[(\d+)\]", s)
        if m:
            env[m.group(1)] = a[int(m.group(2))]
            continue
        if s.startswith("uint64_t ") or s.startswith("secp256k1_uint128 "):
            continue
        m = re.fullmatch(r"secp256k1_u128_from_u64\(&(\w), 0\)", s)
        if m:
            acc[m.group(1)] = 0
            continue
        m = re.fullmatch(r"secp256k1_u128_accum_mul\(&(\w), (.*)\)", s)
        if m:
            x, y = [ev(t) for t in split_args(m.group(2))]
            acc[m.group(1)] += x * y
            assert acc[m.group(1)] < 2**128
            continue
        m = re.fullmatch(r"secp256k1_u128_accum_u64\(&(\w), (\w+)\)", s)
        if m:
            acc[m.group(1)] += env[m.group(2)]
            assert acc[m.group(1)] < 2**128
            continue
        m = re.fullmatch(r"secp256k1_u128_rshift\(&(\w), (\d+)\)", s)
        if m:
            acc[m.group(1)] >>= int(m.group(2))
            continue
        m = re.fullmatch(r"(\w+) = secp256k1_u128_to_u64\(&(\w)\)( & (0x[0-9a-f]+)ULL)?", s)
        if m:
            v = acc[m.group(2)] & M64
            env[m.group(1)] = v & int(m.group(4), 16) if m.group(4) else v
            continue
        m = re.fullmatch(r"r->n\[(\d+)\] = secp256k1_u128_to_u64\(&(\w)\)( & (0x[0-9a-f]+)ULL)?", s)
        if m:
            v = acc[m.group(2)] & M64
            r[int(m.group(1))] = v & int(m.group(4), 16) if m.group(4) else v
            continue
        m = re.fullmatch(r"(\w+) = (\w+) >> (\d+)", s)
        if m:
            env[m.group(1)] = env[m.group(2)] >> int(m.group(3))
            continue
        m = re.fullmatch(r"(\w+) &= (0x[0-9a-f]+)ULL", s)
        if m:
            env[m.group(1)] &= int(m.group(2), 16)
            continue
        m = re.fullmatch(r"(\w+) = \((\w+) << (\d+)\) \| (\w+)", s)
        if m:
            env[m.group(1)] = ((env[m.group(2)] << int(m.group(3))) & M64) | env[m.group(4)]
            continue
        raise ValueError(s)
    return r


def check(fname, trials=400):
    stmts = parse(fname)
    prog = translate(fname)
    rng = random.Random(5)
    MAG = 8
    lim = [2 * MAG * (2**57 - 1)] * 8 + [2 * MAG * (2**55 - 1)]
    for t in range(trials):
        def rv():
            return [rng.choice([0, 1, lim[i], lim[i] - 1, rng.randrange(lim[i] + 1)]) if rng.random() < 0.5
                    else rng.randrange(lim[i] + 1) for i in range(9)]
        a, b = rv(), rv()
        if t % 3 == 0:
            a = list(lim)
        if t % 5 == 0:
            b = list(lim)
        if "sqr" in fname:
            b = a
        want = run_c(stmts, a, b)
        mem = {"r": [0] * 9, "a": list(a), "b": list(b)}
        g.sim_arm64(prog, mem, {x: x for x in mem})
        assert mem["r"] == want, (fname, t)
        # and the value is right mod p
        P = 2**511 - 0x3f62965
        val = lambda w: sum(x << (57 * i) for i, x in enumerate(w))
        assert (val(mem["r"]) - val(a) * val(b)) % P == 0
    return prog


CLOBBER = ", ".join('"%s"' % r for r in ["x%d" % i for i in range(4, 18)] + ["x%d" % i for i in range(19, 29)] + ["x30"]) + ', "cc", "memory"'


def emit(path):
    o = ["/* Generated by bk/lab/gen_nxr_arm.py. Do not edit. */", "#include <stdint.h>", ""]
    for f, name in (("bk_fe_mul_inner", "nxr_asm_mul"), ("bk_fe_sqr_inner", "nxr_asm_sqr")):
        prog = check(f, 200)
        o.append("static void %s(uint64_t *r, const uint64_t *a, const uint64_t *b) {" % name)
        o.append("    (void)b;")
        o.append("    __asm__ __volatile__(")
        for ln in prog:
            o.append('        "%s\\n"' % ln)
        o.append("        :")
        o.append('        : [r] "r"(r), [a] "r"(a), [b] "r"(b)')
        o.append("        : %s);" % CLOBBER)
        o.append("}")
        o.append("")
    open(path, "w").write("\n".join(o) + "\n")


if __name__ == "__main__":
    if len(sys.argv) > 1:
        emit(sys.argv[1])
        sys.exit(0)
    for f in ("bk_fe_mul_inner", "bk_fe_sqr_inner"):
        prog = check(f)
        n = g_stats = {}
        ops = {}
        for ln in prog:
            op = ln.split()[0]
            ops[op] = ops.get(op, 0) + 1
        print(f, len(prog), "insns", dict(sorted(ops.items(), key=lambda x: -x[1])))
