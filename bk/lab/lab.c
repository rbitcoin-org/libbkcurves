/* bk511 AArch64 lab: core probes, then every kernel in variants.h against
 * the C reference (correctness on 20000 inputs), then timings: latency
 * (r = r*b, dependent) and throughput (4 independent chains), in ns and in
 * cycles of the calibrated add chain. */
#define _POSIX_C_SOURCE 199309L
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define SECP256K1_INLINE inline
typedef unsigned __int128 uint128_t;
#include "../src/curves/bk511_fe8x64_kernel.h"
#include "variants.h"
#include "variants_nxr.h"
#include "probe.h"

void lab_nxr_mul(void *r, const void *a, const void *b);
void lab_nxr_sqr(void *r, const void *a, const void *b);
void lab_nxr_set(void *r, const unsigned char *b64);
int lab_nxr_size(void);

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static uint64_t rs = 0x243f6a8885a308d3ULL;
static uint64_t rnd(void) { rs ^= rs << 13; rs ^= rs >> 7; rs ^= rs << 17; return rs; }

static void ref(uint64_t *r, const uint64_t *a, const uint64_t *b) { uint64_t t[16]; bk_fe8_mul_wide_c(t, a, b); bk_fe8_reduce(r, t); }
/* canonical mod p */
static void canon(uint64_t *r) {
    uint64_t p[8] = {0xfffffffffc09d69bULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, ~0ULL, 0x7fffffffffffffffULL};
    int k, i;
    for (k = 0; k < 3; k++) {
        uint64_t s[8], bor = 0;
        for (i = 0; i < 8; i++) { uint128_t d = (uint128_t)r[i] - p[i] - bor; s[i] = (uint64_t)d; bor = (uint64_t)(d >> 64) & 1; }
        if (!bor) memcpy(r, s, 64);
    }
}

typedef void (*fn3)(uint64_t *, const uint64_t *, const uint64_t *);
static double ghz;
#define OPS_DECL(t) \
    void ops_##t##_add(void *, const void *); void ops_##t##_negate(void *, const void *); \
    void ops_##t##_half(void *, const void *); void ops_##t##_sub(void *, const void *); void ops_##t##_negadd(void *, const void *); void ops_##t##_mul_int(void *, const void *); \
    void ops_##t##_nweak(void *, const void *); void ops_##t##_set(void *, const unsigned char *); int ops_##t##_size(void);
OPS_DECL(nxr)
OPS_DECL(f8c)
OPS_DECL(f8a)
typedef void (*fn2)(void *, const void *);

/* Small op timing: latency (r = op(r, a) chained), ns. */
static void time_op(const char *name, fn2 f, void (*set)(void *, const unsigned char *)) {
    unsigned char r[128], a[128], bytes[64];
    double best = 1e30, t0;
    int rep, i, n = 1000000;
    for (i = 0; i < 64; i++) bytes[i] = (unsigned char)(0x21 + 5 * i);
    bytes[0] = 0x1f;
    set(a, bytes);
    for (rep = 0; rep < 5; rep++) {
        set(r, bytes);
        t0 = now();
        for (i = 0; i < n; i++) { f(r, a); if ((i & 3) == 3) f(r, a); }
        t0 = (now() - t0) / (n + n / 4); if (t0 < best) best = t0;
    }
    printf("  %-22s %6.2f ns %5.0f cyc\n", name, best, best * ghz);
}


static void timeit(const char *name, fn3 f, int sqr, void *x0, void *b, size_t sz) {
    unsigned char buf[4][128];
    double best_l = 1e30, best_t = 1e30, t0;
    int rep, i, n = 200000;
    for (rep = 0; rep < 7; rep++) {
        memcpy(buf[0], x0, sz);
        t0 = now();
        for (i = 0; i < n; i++) f((uint64_t *)buf[0], (uint64_t *)buf[0], sqr ? (uint64_t *)buf[0] : (uint64_t *)b);
        t0 = (now() - t0) / n; if (t0 < best_l) best_l = t0;
        for (i = 0; i < 4; i++) memcpy(buf[i], x0, sz);
        t0 = now();
        for (i = 0; i < n / 4; i++) {
            f((uint64_t *)buf[0], (uint64_t *)buf[0], sqr ? (uint64_t *)buf[0] : (uint64_t *)b);
            f((uint64_t *)buf[1], (uint64_t *)buf[1], sqr ? (uint64_t *)buf[1] : (uint64_t *)b);
            f((uint64_t *)buf[2], (uint64_t *)buf[2], sqr ? (uint64_t *)buf[2] : (uint64_t *)b);
            f((uint64_t *)buf[3], (uint64_t *)buf[3], sqr ? (uint64_t *)buf[3] : (uint64_t *)b);
        }
        t0 = (now() - t0) / (n / 4 * 4); if (t0 < best_t) best_t = t0;
    }
    printf("%-22s lat %7.2f ns %6.0f cyc   tput %7.2f ns %6.0f cyc\n", name, best_l, best_l * ghz, best_t, best_t * ghz);
}

int main(void) {
    int i, k, bad;
    long n = 2000000;
    double t0, best;
    /* calibrate: dependent add chain = 1 cycle per add */
    best = 1e30;
    for (k = 0; k < 5; k++) { t0 = now(); probe_add_lat(n); t0 = now() - t0; if (t0 < best) best = t0; }
    ghz = (16.0 * n) / best;
    printf("clock (add chain) %.2f GHz\n\nprobe                                   cycles/insn  insn/cycle\n", ghz);
    for (i = 0; i < (int)(sizeof(probes) / sizeof(probes[0])); i++) {
        best = 1e30;
        for (k = 0; k < 5; k++) { t0 = now(); probes[i].fn(n); t0 = now() - t0; if (t0 < best) best = t0; }
        printf("%-40s %8.3f %8.2f\n", probes[i].name, best * ghz / ((double)probes[i].per_iter * n), ((double)probes[i].per_iter * n) / (best * ghz));
    }
    printf("\ncorrectness (20000 inputs each, incl. 0, 1, 2^63, 2^64-1 limbs):\n");
    for (k = 0; k < (int)(sizeof(lab_variants) / sizeof(lab_variants[0])); k++) {
        bad = 0;
        for (i = 0; i < 20000; i++) {
            uint64_t a[8], b[8], x[8], y[8];
            int j;
            static const uint64_t edge[4] = {0, 1, 0x8000000000000000ULL, ~0ULL};
            for (j = 0; j < 8; j++) { uint64_t r = rnd(); a[j] = (r & 3) ? edge[r >> 62] : rnd(); r = rnd(); b[j] = (r & 3) ? edge[r >> 62] : rnd(); }
            if (i % 9 == 0) for (j = 0; j < 8; j++) a[j] = ~0ULL;
            if (lab_variants[k].sqr) memcpy(b, a, 64);
            ref(x, a, b);
            if (i & 1) { memcpy(y, a, 64); lab_variants[k].fn(y, y, lab_variants[k].sqr ? y : b); }
            else lab_variants[k].fn(y, a, b);
            canon(x); canon(y);
            if (memcmp(x, y, 64)) bad++;
        }
        printf("  %-20s %s\n", lab_variants[k].name, bad ? "MISMATCH" : "ok");
        if (bad) return 1;
    }
    printf("\ntimings (ns; cycles at the add-chain clock):\n");
    {
        uint64_t a[8], b[8];
        unsigned char x9[128], y9[128], bytes[64];
        for (i = 0; i < 8; i++) { a[i] = rnd(); b[i] = rnd(); }
        for (i = 0; i < 64; i++) bytes[i] = (unsigned char)(0x3c + 7 * i);
        bytes[0] = 0x1f;
        lab_nxr_set(x9, bytes);
        bytes[5] ^= 0x55;
        lab_nxr_set(y9, bytes);
        timeit("9x57 C mul", (fn3)lab_nxr_mul, 0, x9, y9, (size_t)lab_nxr_size());
        timeit("9x57 C sqr", (fn3)lab_nxr_sqr, 1, x9, y9, (size_t)lab_nxr_size());
        timeit("8x64 C mul", ref, 0, a, b, 64);
        {   /* 9x57 asm: exact limbs against the compiled C, then timings */
            unsigned char p9[128], q9[128];
            int bad = 0, it;
            for (it = 0; it < 20000; it++) {
                uint64_t xa[9], xb[9], u[16], v[16];
                int j;
                for (j = 0; j < 9; j++) { xa[j] = rnd() >> (j == 8 ? 12 : 4); xb[j] = rnd() >> (j == 8 ? 12 : 4); }
                if (it % 7 == 0) for (j = 0; j < 9; j++) xa[j] = j == 8 ? 0x0fffffffffffffffULL >> 4 : 0x0fffffffffffffffULL;
                memset(u, 0, sizeof(u)); memset(v, 0, sizeof(v));
                memcpy(p9, xa, 72); memcpy(q9, xb, 72);
                lab_nxr_mul(u, p9, q9);
                nxr_asm_mul(v, xa, xb);
                if (memcmp(u, v, 72)) bad++;
                lab_nxr_sqr(u, p9, p9);
                nxr_asm_sqr(v, xa, xa);
                if (memcmp(u, v, 72)) bad++;
            }
            printf("9x57 asm vs C, exact limbs: %s\n", bad ? "MISMATCH" : "ok");
            if (bad) return 1;
        }
        timeit("9x57 asm mul", (fn3)nxr_asm_mul, 0, x9, y9, (size_t)lab_nxr_size());
        timeit("9x57 asm sqr", (fn3)nxr_asm_sqr, 1, x9, y9, (size_t)lab_nxr_size());
        for (k = 0; k < (int)(sizeof(lab_variants) / sizeof(lab_variants[0])); k++)
            timeit(lab_variants[k].name, lab_variants[k].fn, lab_variants[k].sqr, a, b, 64);
    }
    printf("\nsmall ops (latency, through an out-of-line call each):\n");
#define OPS_ROW(t, label) \
    time_op(label " add", ops_##t##_add, ops_##t##_set); \
    time_op(label " negate", ops_##t##_negate, ops_##t##_set); \
    time_op(label " half", ops_##t##_half, ops_##t##_set); \
    time_op(label " sub", ops_##t##_sub, ops_##t##_set); \
    time_op(label " negate+add", ops_##t##_negadd, ops_##t##_set); \
    time_op(label " mul_int", ops_##t##_mul_int, ops_##t##_set);
    OPS_ROW(nxr, "9x57 C")
    OPS_ROW(f8c, "8x64 C")
    OPS_ROW(f8a, "8x64 asm")
    return 0;
}
