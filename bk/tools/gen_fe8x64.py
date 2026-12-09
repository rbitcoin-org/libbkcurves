#!/usr/bin/env python3
"""Generate bk/src/curves/bk511_fe8x64_kernel.h: the 8x64 saturated field
kernel for p = 2^511 - C (bk511).

Values are 8 little-endian 64-bit words below 2^512 (not necessarily below
p). Since 2^512 = 2C (mod p), a 16-word product reduces by adding
hi * 2C into lo, then folding the small carry word again.

Emits:
  bk_fe8_reduce(r, t)                     16 words -> 8 words below 2^512
  bk_fe8_mul_wide_c / bk_fe8_sqr_wide_c   portable C (unsigned __int128)
and, only under BK_FE8_ASM, x86-64 assembly (BMI2 mulx, ADX adcx/adox):
  bk_fe8_mul_asm / bk_fe8_sqr_asm         product and reduction fused
  bk_fe8_add_asm / bk_fe8_negate_asm / bk_fe8_mul_int_asm / bk_fe8_half_asm
All of it is constant time.

    python3 bk/tools/gen_fe8x64.py
"""

import os

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "src", "curves", "bk511_fe8x64_kernel.h")

C = 0x3f62965
TWO_C = 2 * C
N = 8


def emit_reduce(o):
    o.append("/* r = t mod-ish p, for t below 2^1024: r < 2^512 and r = t (mod p). */")
    o.append("SECP256K1_INLINE static void bk_fe8_reduce(uint64_t *r, const uint64_t *t) {")
    o.append("    const uint64_t c2 = 0x%xULL; /* 2C = 2^512 mod p */" % TWO_C)
    o.append("    uint128_t acc;")
    o.append("    uint64_t top, mask;")
    o.append("    uint64_t s0, s1, s2, s3, s4, s5, s6, s7;")
    # acc chain: r_j = t_j + t_{8+j}*2C + carry
    for j in range(N):
        if j == 0:
            o.append("    acc = (uint128_t)t[8] * c2 + t[0];")
        else:
            o.append("    acc += (uint128_t)t[%d] * c2 + t[%d];" % (8 + j, j))
        o.append("    s%d = (uint64_t)acc; acc >>= 64;" % j)
    o.append("    top = (uint64_t)acc; /* below 2^28 */")
    o.append("    /* Fold top * 2C (below 2^55) into s0. */")
    o.append("    acc = (uint128_t)top * c2 + s0; s0 = (uint64_t)acc; acc >>= 64;")
    for j in range(1, N):
        o.append("    acc += s%d; s%d = (uint64_t)acc; acc >>= 64;" % (j, j))
    o.append("    /* A carry out means the value wrapped: it is now below 2^55, so adding")
    o.append("     * 2C once more cannot carry. */")
    o.append("    mask = -(uint64_t)acc;")
    o.append("    acc = (uint128_t)s0 + (c2 & mask); s0 = (uint64_t)acc; acc >>= 64;")
    for j in range(1, N):
        o.append("    acc += s%d; r[%d] = (uint64_t)acc; acc >>= 64;" % (j, j))
    o.append("    r[0] = s0;")
    o.append("}")
    o.append("")


def emit_mul_c(o):
    o.append("/* t = a * b (16 words), product scanning. */")
    o.append("SECP256K1_INLINE static void bk_fe8_mul_wide_c(uint64_t *t, const uint64_t *a, const uint64_t *b) {")
    o.append("    uint128_t p;")
    o.append("    uint64_t c0 = 0, c1 = 0, c2 = 0, lo, hi;")
    for k in range(2 * N - 1):
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            o.append("    p = (uint128_t)a[%d] * b[%d]; lo = (uint64_t)p; hi = (uint64_t)(p >> 64);" % (i, j))
            o.append("    c0 += lo; hi += (c0 < lo); c1 += hi; c2 += (c1 < hi);")
        o.append("    t[%d] = c0; c0 = c1; c1 = c2; c2 = 0;" % k)
    o.append("    t[%d] = c0;" % (2 * N - 1))
    o.append("}")
    o.append("")
    o.append("/* t = a^2 (16 words): cross products once, doubled. */")
    o.append("SECP256K1_INLINE static void bk_fe8_sqr_wide_c(uint64_t *t, const uint64_t *a) {")
    o.append("    uint128_t p;")
    o.append("    uint64_t c0 = 0, c1 = 0, c2 = 0, lo, hi;")
    for k in range(2 * N - 1):
        for i in range(max(0, k - N + 1), min(k, N - 1) + 1):
            j = k - i
            if i > j:
                continue
            o.append("    p = (uint128_t)a[%d] * a[%d]; lo = (uint64_t)p; hi = (uint64_t)(p >> 64);" % (i, j))
            if i < j:
                o.append("    c2 += hi >> 63; hi = (hi << 1) | (lo >> 63); lo <<= 1;")
            o.append("    c0 += lo; hi += (c0 < lo); c1 += hi; c2 += (c1 < hi);")
        o.append("    t[%d] = c0; c0 = c1; c1 = c2; c2 = 0;" % k)
    o.append("    t[%d] = c0;" % (2 * N - 1))
    o.append("}")
    o.append("")


# --- x86-64 asm: row-wise schoolbook with two carry chains -------------------
#
# Row i multiplies a[0..7] by b[i] (in rdx) and adds into the window
# t[i..i+8]. mulx gives (hi, lo) of a[j]*b[i]; adox adds lo into word i+j and
# adcx adds hi into word i+j+1. Word i is final right after its adox, so it is
# stored at once and its register becomes word i+8: eight window registers
# suffice, which leaves one general register for the t pointer.

WIN = ["%r8", "%r9", "%r10", "%r11", "%r12", "%r13", "%r14", "%r15"]
LO, HI = "%rax", "%rcx"


def r32(reg):
    """The 32-bit name of r8..r15 (writing it zeroes the full register)."""
    return reg + "d"


def asm_reduce(L, w):
    """Reduce: words 0..7 at 0(t)..56(t), words 8..15 in registers w[0..7].
    Writes r = value (mod p), below 2^512, through the pointer in [rp].
    Uses rax, rcx, rdx, rsi (rsi must be free)."""
    L.append("movl $0, %esi")
    L.append("movq $0x%x, %%rdx" % TWO_C)
    L.append("xorl %eax, %eax")  # CF = OF = 0
    his = ["%rax", "%rcx"]
    for j in range(N):
        hi = his[j % 2]
        L.append("mulx %s, %s, %s" % (w[j], w[j], hi))  # w[j] = lo(h_j * 2C), hi = hi(...)
        L.append("adox %d(%%[t]), %s" % (8 * j, w[j]))
        if j > 0:
            L.append("adcx %s, %s" % (his[(j - 1) % 2], w[j]))
    top = his[(N - 1) % 2]
    L.append("adox %%rsi, %s" % top)
    L.append("adcx %%rsi, %s" % top)
    # top < 2^28, top * 2C < 2^55: fold into word 0 and propagate.
    L.append("imulq %%rdx, %s" % top)
    L.append("addq %s, %s" % (top, w[0]))
    for k in range(1, N):
        L.append("adcq $0, %s" % w[k])
    # On a carry out every word wrapped to 0 except word 0 (now below 2^55):
    # add 2C to word 0 alone.
    L.append("sbbq %s, %s" % (top, top))
    L.append("andq %%rdx, %s" % top)
    L.append("addq %s, %s" % (top, w[0]))
    L.append("movq %[rp], %rsi")
    for k in range(N):
        L.append("movq %s, %d(%%rsi)" % (w[k], 8 * k))


def emit_lines(o, L):
    for ln in L:
        ln = ln.replace("%", "%%").replace("%%[t]", "%[t]").replace("%%[rp]", "%[rp]")
        o.append('        "%s\\n"' % ln)


def emit_mul_asm(o):
    o.append("/* r = a * b, reduced below 2^512. r may alias a or b. */")
    o.append("SECP256K1_INLINE static void bk_fe8_mul_asm(uint64_t *r, const uint64_t *a, const uint64_t *b) {")
    o.append("    uint64_t t[8];")
    o.append("    const uint64_t *ap = a, *bp = b;")
    o.append("    __asm__ __volatile__(")
    L = []
    w = list(WIN)  # w[k] holds window word i+k, k = 0..7
    # Row 0: t[0..8] = a * b0, CF chain only.
    L.append("movq 0(%rdi), %rdx")
    L.append("xorl %eax, %eax")
    L.append("mulx 0(%%rsi), %s, %s" % (w[0], w[1]))
    L.append("movq %s, 0(%%[t])" % w[0])
    w = w[1:] + w[:1]
    for j in range(1, N):
        L.append("mulx %d(%%rsi), %s, %s" % (8 * j, LO, w[j]))
        L.append("adcx %s, %s" % (LO, w[j - 1]))
    L.append("movl $0, %eax")
    L.append("adcx %%rax, %s" % w[N - 1])
    for i in range(1, N):
        L.append("movq %d(%%rdi), %%rdx" % (8 * i))
        L.append("xorl %eax, %eax")  # CF = OF = 0
        for j in range(N):
            L.append("mulx %d(%%rsi), %s, %s" % (8 * j, LO, HI))
            L.append("adox %s, %s" % (LO, w[j]))
            if j == 0:
                L.append("movq %s, %d(%%[t])" % (w[0], 8 * i))
                L.append("movl $0, %s" % r32(w[0]))  # mov leaves flags alone
            top = w[0] if j == N - 1 else w[j + 1]
            L.append("adcx %s, %s" % (HI, top))
        L.append("movl $0, %eax")
        L.append("adox %%rax, %s" % w[0])
        w = w[1:] + w[:1]
    asm_reduce(L, w)
    emit_lines(o, L)
    o.append('        : "+S"(ap), "+D"(bp)')
    o.append('        : [t] "r"(t), [rp] "m"(r)')
    o.append('        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")


def emit_sqr_asm(o):
    o.append("/* r = a^2, reduced below 2^512. r may alias a. */")
    o.append("SECP256K1_INLINE static void bk_fe8_sqr_asm(uint64_t *r, const uint64_t *a) {")
    o.append("    uint64_t t[16];")
    o.append("    const uint64_t *ap = a;")
    o.append("    __asm__ __volatile__(")
    L = []
    # Pass 1: cross products a_i a_j (i < j) into words 1..14 of t.
    free = list(WIN)
    reg = {}  # word -> register
    for k in range(1, N + 1):  # row 0 spans words 1..8
        reg[k] = free.pop(0)
        L.append("movl $0, %s" % r32(reg[k]))
    for i in range(N - 1):
        L.append("movq %d(%%rsi), %%rdx" % (8 * i))
        L.append("xorl %eax, %eax")
        if i > 0:
            reg[i + 8] = free.pop(0)
            L.append("movl $0, %s" % r32(reg[i + 8]))
        for j in range(i + 1, N):
            L.append("mulx %d(%%rsi), %s, %s" % (8 * j, LO, HI))
            L.append("adox %s, %s" % (LO, reg[i + j]))
            L.append("adcx %s, %s" % (HI, reg[i + j + 1]))
        L.append("movl $0, %eax")
        L.append("adox %%rax, %s" % reg[i + 8])
        # Words 2i+1 and 2i+2 are final.
        for k in (2 * i + 1, 2 * i + 2):
            if k in reg and k <= 14:
                L.append("movq %s, %d(%%[t])" % (reg[k], 8 * k))
                free.append(reg.pop(k))
    for k in sorted(reg):
        L.append("movq %s, %d(%%[t])" % (reg[k], 8 * k))
    # Pass 2: result = 2 * cross + sum a_i^2 * 2^(128 i). Doubling on the CF
    # chain, squares on the OF chain. Low words go back to t, high words stay
    # in w[0..7] for the reduction.
    w = list(WIN)
    L.append("xorl %eax, %eax")
    for i in range(N):
        L.append("movq %d(%%rsi), %%rdx" % (8 * i))
        L.append("mulx %rdx, %rax, %rcx")
        for half, sq in ((0, "%rax"), (1, "%rcx")):
            k = 2 * i + half
            x = w[k % 8] if k >= 8 else w[half]
            if k == 0 or k == 15:
                L.append("movl $0, %s" % r32(x))
            else:
                L.append("movq %d(%%[t]), %s" % (8 * k, x))
            L.append("adcx %s, %s" % (x, x))
            L.append("adox %s, %s" % (sq, x))
            if k < 8:
                L.append("movq %s, %d(%%[t])" % (x, 8 * k))
    asm_reduce(L, w)
    emit_lines(o, L)
    o.append('        : "+S"(ap)')
    o.append('        : [t] "r"(t), [rp] "m"(r)')
    o.append('        : "rax", "rcx", "rdx", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")


def emit_small_asm(o):
    """add, negate and mul_int as straight adc/sbb chains. Same folding rules
    as the C versions in field_8x64_impl.h."""
    W = WIN
    def fold_tail(L, carry_reg):
        # carry_reg = -carry; r += carry*2C, then a second carry adds 2C to word 0.
        L.append("andq $0x%x, %s" % (TWO_C, carry_reg))
        L.append("addq %s, %s" % (carry_reg, W[0]))
        for k in range(1, N):
            L.append("adcq $0, %s" % W[k])
        L.append("sbbq %s, %s" % (carry_reg, carry_reg))
        L.append("andq $0x%x, %s" % (TWO_C, carry_reg))
        L.append("addq %s, %s" % (carry_reg, W[0]))

    # r += a
    o.append("SECP256K1_INLINE static void bk_fe8_add_asm(uint64_t *r, const uint64_t *a) {")
    o.append("    __asm__ __volatile__(")
    L = []
    for k in range(N):
        L.append("movq %d(%%[r]), %s" % (8 * k, W[k]))
    L.append("addq 0(%%[a]), %s" % W[0])
    for k in range(1, N):
        L.append("adcq %d(%%[a]), %s" % (8 * k, W[k]))
    L.append("sbbq %rax, %rax")
    fold_tail(L, "%rax")
    for k in range(N):
        L.append("movq %s, %d(%%[r])" % (W[k], 8 * k))
    emit_lines2(o, L)
    o.append("        :")
    o.append('        : [r] "r"(r), [a] "r"(a)')
    o.append('        : "rax", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")

    # r = -a: ~a - (2C - 1); a borrow means +2^512 = +2C, so take 2C from word 0.
    o.append("SECP256K1_INLINE static void bk_fe8_negate_asm(uint64_t *r, const uint64_t *a) {")
    o.append("    __asm__ __volatile__(")
    L = []
    for k in range(N):
        L.append("movq %d(%%[a]), %s" % (8 * k, W[k]))
        L.append("notq %s" % W[k])
    L.append("subq $0x%x, %s" % (TWO_C - 1, W[0]))
    for k in range(1, N):
        L.append("sbbq $0, %s" % W[k])
    L.append("sbbq %rax, %rax")
    L.append("andq $0x%x, %%rax" % TWO_C)
    L.append("subq %%rax, %s" % W[0])
    for k in range(N):
        L.append("movq %s, %d(%%[r])" % (W[k], 8 * k))
    emit_lines2(o, L)
    o.append("        :")
    o.append('        : [r] "r"(r), [a] "r"(a)')
    o.append('        : "rax", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")

    # r *= k (k small): mulx row, top word below 2^6, fold top*2C.
    o.append("SECP256K1_INLINE static void bk_fe8_mul_int_asm(uint64_t *r, uint64_t k) {")
    o.append("    __asm__ __volatile__(")
    L = []
    L.append("xorl %eax, %eax")
    L.append("mulx 0(%%[r]), %s, %s" % (W[0], W[1]))
    for j in range(1, N):
        nxt = W[j + 1] if j + 1 < N else "%rcx"
        L.append("mulx %d(%%[r]), %%rax, %s" % (8 * j, nxt))
        L.append("adcx %%rax, %s" % W[j])
    L.append("movl $0, %eax")
    L.append("adcx %rax, %rcx")
    # top (rcx) * 2C fits in 64 bits.
    L.append("imulq $0x%x, %%rcx, %%rcx" % TWO_C)
    L.append("addq %%rcx, %s" % W[0])
    for k in range(1, N):
        L.append("adcq $0, %s" % W[k])
    L.append("sbbq %rcx, %rcx")
    L.append("andq $0x%x, %%rcx" % TWO_C)
    L.append("addq %%rcx, %s" % W[0])
    for k in range(N):
        L.append("movq %s, %d(%%[r])" % (W[k], 8 * k))
    emit_lines2(o, L)
    o.append("        : \"+d\"(k)")
    o.append('        : [r] "r"(r)')
    o.append('        : "rax", "rcx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")


def emit_half_asm(o):
    """r = r / 2: add p if odd (into a 513-bit value), then shift right."""
    W = WIN
    P = [(2**511 - C) >> (64 * k) & (2**64 - 1) for k in range(N)]
    o.append("SECP256K1_INLINE static void bk_fe8_half_asm(uint64_t *r) {")
    o.append("    __asm__ __volatile__(")
    L = []
    for k in range(N):
        L.append("movq %d(%%[r]), %s" % (8 * k, W[k]))
    L.append("movq %s, %%rax" % W[0])
    L.append("andl $1, %eax")
    L.append("negq %rax")  # mask: all ones if odd
    # p = [p0, ~0 x 6, 2^63 - 1]: add (p & mask) word by word.
    L.append("movq %rax, %rdx")
    L.append("shrq $1, %rdx")  # top word of p & mask (before the carry chain)
    L.append("movq $0x%x, %%rcx" % P[0])
    L.append("andq %rax, %rcx")
    L.append("addq %%rcx, %s" % W[0])
    for k in range(1, N - 1):
        L.append("adcq %%rax, %s" % W[k])
    L.append("adcq %%rdx, %s" % W[N - 1])
    L.append("sbbq %rcx, %rcx")  # all ones if the sum carried out
    for k in range(N - 1):
        L.append("shrdq $1, %s, %s" % (W[k + 1], W[k]))
    L.append("shrdq $1, %%rcx, %s" % W[N - 1])
    for k in range(N):
        L.append("movq %s, %d(%%[r])" % (W[k], 8 * k))
    emit_lines2(o, L)
    o.append("        :")
    o.append('        : [r] "r"(r)')
    o.append('        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "cc", "memory");')
    o.append("}")
    o.append("")


def emit_lines2(o, L):
    for ln in L:
        ln = ln.replace("%", "%%").replace("%%[r]", "%[r]").replace("%%[a]", "%[a]")
        o.append('        "%s\\n"' % ln)


def main():
    o = ["/* Generated by bk/tools/gen_fe8x64.py. Do not edit. */",
         "#ifndef BK511_FE8X64_KERNEL_H",
         "#define BK511_FE8X64_KERNEL_H",
         "",
         "#include <stdint.h>",
         ""]
    emit_reduce(o)
    emit_mul_c(o)
    o.append("#ifdef BK_FE8_ASM")
    emit_mul_asm(o)
    emit_sqr_asm(o)
    emit_small_asm(o)
    emit_half_asm(o)
    o.append("#endif")
    o.append("")
    o.append("#endif")
    with open(OUT, "w") as f:
        f.write("\n".join(o) + "\n")
    print("wrote", os.path.relpath(OUT))


if __name__ == "__main__":
    main()
