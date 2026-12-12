#!/usr/bin/env python3
"""Temporary multi-arch kernel + phase profiler for bk511 (9x57)."""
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


def gen_sqr_low_flat_early():
    """emit_sqr_low_9(flat=True) writing r->n[3..7] immediately (kills s3..s7)."""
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
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t " + ", ".join("h%d" % i for i in range(N)) + ";")
    w("    uint64_t s0, s1, s2_lo, s, sc, prev_hi, s8, top;")
    w("    uint128_t q, f;")
    w("    q = %s; h0 = (uint64_t)q & 0x%xULL; h1 = (uint64_t)(q >> %d);" % (col_expr(9), M, R))
    for k in range(1, 7):
        w("    q = %s; h%d += (uint64_t)q & 0x%xULL; h%d = (uint64_t)(q >> %d);" % (col_expr(9 + k), k, M, k + 1, R))
    w("    q = %s; h7 += (uint64_t)q & 0x%xULL; h8 = (uint64_t)(q >> %d);" % (col_expr(16), M, R))
    w("    q = %s + (uint128_t)h0 * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    w("    q = %s + (uint128_t)h1 * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (col_expr(1), FOLD, M, R))
    w("    q = %s + (uint128_t)h2 * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (col_expr(2), FOLD, M, R, M, R))
    for k in range(3, 8):
        w("    q = %s + (uint128_t)h%d * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (col_expr(k), k, FOLD, M, R, k, M, R))
    w("    q = %s + (uint128_t)h8 * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (col_expr(8), FOLD, M, R))
    w("    f = (uint128_t)s0 + (uint128_t)top * 0x%xULL + (uint128_t)(s8 >> %d) * 0x%xULL; s8 &= 0x%xULL;" % (FOLD, TOP, C, TOPM))
    w("    r->n[8] = s8 + prev_hi;")
    w("    r->n[0] = (uint64_t)f & 0x%xULL; f = (f >> %d) + (s1 & 0x%xULL); r->n[1] = (uint64_t)f & 0x%xULL;" % (M, R, M, M))
    w("    r->n[2] = s2_lo + (s1 >> %d) + (uint64_t)(f >> %d);" % (R, R))
    return "\n".join(o)


def gen_sqr_low_inter_flat():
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
    w("    uint64_t " + ", ".join("a%d = a->n[%d]" % (i, i) for i in range(N)) + ";")
    w("    uint64_t h, hc, sc, s, s0, s1, s2_lo, prev_hi, s8, top;")
    w("    uint128_t q, f;")
    w("    q = %s; h = (uint64_t)q & 0x%xULL; hc = (uint64_t)(q >> %d);" % (col_expr(9), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s0 = (uint64_t)q & 0x%xULL; sc = (uint64_t)(q >> %d);" % (col_expr(0), FOLD, M, R))
    w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(10), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s1 = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d);" % (col_expr(1), FOLD, M, R))
    w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(11), M, R))
    w("    q = %s + (uint128_t)h * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); s2_lo = s & 0x%xULL; prev_hi = s >> %d;" % (col_expr(2), FOLD, M, R, M, R))
    for k in range(3, 8):
        w("    q = %s; h = hc + ((uint64_t)q & 0x%xULL); hc = (uint64_t)(q >> %d);" % (col_expr(9 + k), M, R))
        w("    q = %s + (uint128_t)h * 0x%xULL; s = sc + ((uint64_t)q & 0x%xULL); sc = (uint64_t)(q >> %d); r->n[%d] = (s & 0x%xULL) + prev_hi; prev_hi = s >> %d;" % (col_expr(k), FOLD, M, R, k, M, R))
    w("    q = %s + (uint128_t)hc * 0x%xULL; s8 = sc + ((uint64_t)q & 0x%xULL); top = (uint64_t)(q >> %d);" % (col_expr(8), FOLD, M, R))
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
#define ECMULT_WINDOW_SIZE 15
#include "bk_impl.h"
#include "testdata/bk511.h"
#include "testdata/bk511_sigs.h"
#include "../perf/bench_timer.h"

__attribute__((noinline))
static void mul_km2_0(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_lowpar(LAY, K, C, FOLD, serial_s=False, leaf_split=0) + r'''
}
__attribute__((noinline))
static void mul_km2_2(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_lowpar(LAY, K, C, FOLD, serial_s=False, leaf_split=2) + r'''
}
__attribute__((noinline))
static void mul_km2_3(secp256k1_fe *r, const secp256k1_fe *a, const secp256k1_fe * SECP256K1_RESTRICT b) {
''' + gen_curve.emit_mul_kara3_lowpar(LAY, K, C, FOLD, serial_s=False, leaf_split=3) + r'''
}
__attribute__((noinline))
static void sqr_flat(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_curve.emit_sqr_low_9(LAY, K, C, FOLD, flat=True) + r'''
}
__attribute__((noinline))
static void sqr_flat_early(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_flat_early() + r'''
}
__attribute__((noinline))
static void sqr_inter_flat(secp256k1_fe *r, const secp256k1_fe *a) {
''' + gen_sqr_low_inter_flat() + r'''
}

static void bench_mul(const char *name, void (*fn)(secp256k1_fe*, const secp256k1_fe*, const secp256k1_fe*)) {
    secp256k1_fe x, y; int rep, i, iters = 1500000; double best = 1e30;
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
    secp256k1_fe_set_bytes_limit(&x, td_fe_a[20]);
    for (rep = 0; rep < 5; rep++) {
        int64_t t0 = bench_now_ns();
        for (i = 0; i < iters; i++) fn(&x, &x);
        best = bench_min(best, (double)(bench_now_ns() - t0) / iters);
    }
    printf("SQR %-18s %6.2f ns  (sink=%d)\n", name, best, (int)(x.n[0] & 1));
}

static void profile_phases(void) {
    bk511_pubkey pks[64];
    unsigned char sigs[64][128], pkb[64][64], msgs[64][32];
    int i, rep, ok = 0;
    int64_t t0, t_parse = 0, t_rdec = 0, t_chal = 0, t_hgcd = 0, t_wnaf = 0, t_ecmult = 0, t_tot = 0;
    bk511_init();
    for (i = 0; i < 64; i++) {
        int j = i % TD_BENCH_COUNT;
        memcpy(sigs[i], td_bench[j].sig, 128);
        memcpy(pkb[i], td_bench[j].pk, 64);
        memcpy(msgs[i], td_bench_msgs + td_bench[j].msgoff, 32);
        bk511_pubkey_parse(&pks[i], pkb[i]);
    }
    for (rep = 0; rep < 40; rep++) {
        for (i = 0; i < 64; i++) {
            bk511_pubkey pk_tmp;
            bk_pubkey_inner inner;
            secp256k1_scalar s, e, v, w;
            secp256k1_ge pk, rge;
            uint64_t v1[3], v2[3], u1[3], u2[3];
            uint16_t r_ops[64], p_ops[64];
            bk_g_op g_ops[64];
            uint64_t ma[BK_SC_HALF_WORDS], mb[BK_SC_HALF_WORDS];
            int over, bR, bP, sa, sb, g_cnt = 0;
            t0 = bench_now_ns();
            ok += bk511_pubkey_parse(&pk_tmp, pkb[i]);
            t_parse += bench_now_ns() - t0;

            t0 = bench_now_ns();
            secp256k1_scalar_set_bytes(&s, sigs[i] + BK_L, &over);
            ok += bk_ge_decode(&rge, sigs[i]);
            t_rdec += bench_now_ns() - t0;

            memcpy(&inner, pks[i].data, sizeof(inner));
            secp256k1_ge_from_storage(&pk, &inner.point);
            t0 = bench_now_ns();
            bk_challenge(&e, sigs[i], inner.enc, msgs[i], 32);
            t_chal += bench_now_ns() - t0;

            t0 = bench_now_ns();
            ok += bk_scalar_eisenstein_hgcd(v1, v2, u1, u2, &v, &e);
            secp256k1_scalar_mul(&w, &v, &s);
            secp256k1_scalar_negate(&w, &w);
            t_hgcd += bench_now_ns() - t0;

            t0 = bench_now_ns();
            ok += bk_eisenstein_wnaf3_ops(r_ops, &bR, v1, v2);
            ok += bk_eisenstein_wnaf3_ops(p_ops, &bP, u1, u2);
            bk_scalar_split_lambda_mag(ma, &sa, mb, &sb, &w);
            ok += bk_wnaf_half_emit(g_ops, &g_cnt, 0, ma, sa);
            ok += bk_wnaf_half_emit(g_ops, &g_cnt, 1, mb, sb);
            t_wnaf += bench_now_ns() - t0;

            t0 = bench_now_ns();
            ok += bk_ecmult_verify_4d(&rge, &pk, v1, v2, u1, u2, &w);
            t_ecmult += bench_now_ns() - t0;

            t0 = bench_now_ns();
            ok += bk511_schnorr_verify(sigs[i], msgs[i], 32, &pks[i]);
            t_tot += bench_now_ns() - t0;
        }
    }
    {
        double d = 40.0 * 64.0 * 1000.0;
        printf("PHASE parse=%.2f rdec=%.2f chal=%.2f hgcd=%.2f wnaf=%.2f ecmult4d=%.2f verify=%.2f (ok=%d)\n",
               t_parse/d, t_rdec/d, t_chal/d, t_hgcd/d, t_wnaf/d, t_ecmult/d, t_tot/d, ok);
    }
}

int main(void) {
    bench_mul("km2_0 (64m)", mul_km2_0);
    bench_mul("km2_2 (64m)", mul_km2_2);
    bench_mul("km2_3 (64m)", mul_km2_3);
    bench_sqr("flat (55m)", sqr_flat);
    bench_sqr("flat_early (55m)", sqr_flat_early);
    bench_sqr("inter_flat (55m)", sqr_inter_flat);
    profile_phases();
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
    for fn in ("mul_km2_0", "mul_km2_2", "mul_km2_3", "sqr_flat", "sqr_flat_early", "sqr_inter_flat",
               "bk_fe_mul_low_inner", "bk_fe_mul_inner", "bk_fe_sqr_low_inner", "bk_fe_sqr_n_inner",
               "bk_gej_add_xy_var", "bk_gej_add_zinv_xy_var", "bk_ecmult_verify_4d"):
        m = re.search(r"<_?" + fn + r">:\n(.*?)(?:\n\n|\Z)", dis, re.S)
        if m:
            lines = [l for l in m.group(1).splitlines() if "\t" in l]
            sp = sum(1 for l in lines if "sp," in l or "%rsp" in l or "[sp" in l)
            muls = sum(1 for l in lines if re.search(r"\b(mul|umulh|mulq)\b", l))
            print("DIS %-22s insns=%4d  sp_ops=%3d  muls=%3d" % (fn, len(lines), sp, muls))
except Exception:
    pass
