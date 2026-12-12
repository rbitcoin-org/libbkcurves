/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Group, hash and Schnorr verification tests for one curve
 * (-DBK_CURVE=383|511). Data from bk/tools/gen_sigdata.py. */

#include <stdio.h>

#include "bk_impl.h"

#if BK_CURVE == 383
#include "testdata/bk383_sigs.h"
#else
#include "testdata/bk511_sigs.h"
#endif

static int failures = 0;
#define CHECK_T(cond, what, i) do { if (!(cond)) { \
    fprintf(stderr, "FAIL: %s (case %d) at %s:%d\n", what, (int)(i), __FILE__, __LINE__); failures++; } } while (0)

static int verify_case(const unsigned char *pk, const unsigned char *sig, size_t siglen,
                       const unsigned char *msg, size_t msglen) {
    BK_PUBKEY p;
    if (siglen != 2 * BK_L) {
        return 0;
    }
    if (!BK_FN(pubkey_parse)(&p, pk)) {
        return 0;
    }
    return BK_FN(schnorr_verify)(sig, msg, msglen, &p);
}

static void test_xmd(void) {
    int i;
    for (i = 0; i < TD_XMD_COUNT; i++) {
        unsigned char out[256];
        const unsigned char *piece = td_xmd[i].msg;
        size_t len = td_xmd[i].msglen;
        bk_xmd(out, td_xmd[i].outlen, td_xmd_dst, sizeof(td_xmd_dst), &piece, &len, 1);
        CHECK_T(memcmp(out, td_xmd[i].out, td_xmd[i].outlen) == 0, "expand_message_xmd RFC 9380 K.1", i);
    }
}

static int gej_is_ge(secp256k1_gej *a, const secp256k1_ge *b) {
    secp256k1_ge t;
    if (secp256k1_gej_is_infinity(a)) return 0;
    secp256k1_ge_set_gej_var(&t, a);
    return secp256k1_ge_eq_var(&t, b);
}

static void test_group(void) {
    secp256k1_gej r, gj;
    secp256k1_ge lg;
    secp256k1_scalar k, zero;
    int i;

    CHECK_T(secp256k1_ge_is_valid_var(&secp256k1_ge_const_g), "G on curve", 0);
    secp256k1_scalar_set_int(&zero, 0);
    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);

    /* lambda * G == (beta * Gx, Gy), via both the G tables and the A path. */
    secp256k1_ge_mul_lambda(&lg, &secp256k1_ge_const_g);
    {
        static const uint64_t lam[BK_SC_WORDS] = BK_SC_LAMBDA;
        for (i = 0; i < BK_SC_WORDS; i++) k.d[i] = lam[i];
    }
    secp256k1_ecmult(&r, &gj, &zero, &k);
    CHECK_T(gej_is_ge(&r, &lg), "lambda*G via G tables", 0);
    secp256k1_ecmult(&r, &gj, &k, NULL);
    CHECK_T(gej_is_ge(&r, &lg), "lambda*G via point path", 0);

    /* (n-1) * G == -G both ways; n-1 + 1 = n gives infinity. */
    secp256k1_scalar_set_int(&k, 1);
    secp256k1_scalar_negate(&k, &k);
    secp256k1_ge_neg(&lg, &secp256k1_ge_const_g);
    secp256k1_ecmult(&r, &gj, &zero, &k);
    CHECK_T(gej_is_ge(&r, &lg), "(n-1)*G via G tables", 0);
    secp256k1_ecmult(&r, &gj, &k, NULL);
    CHECK_T(gej_is_ge(&r, &lg), "(n-1)*G via point path", 0);
    {
        secp256k1_scalar one;
        secp256k1_scalar_set_int(&one, 1);
        secp256k1_ecmult(&r, &gj, &k, &one);
        CHECK_T(secp256k1_gej_is_infinity(&r), "(n-1)*G + G is infinity", 0);
    }
}

static void test_precomputed_ecmult(void) {
    secp256k1_ge p, q, d2;
    secp256k1_gej gj, acc;
    size_t k, n_entries;
    int i;

    n_entries = ECMULT_TABLE_SIZE(WINDOW_G);

    /* bk_pre_g[0] == G */
    secp256k1_ge_from_storage(&p, &bk_pre_g[0]);
    CHECK_T(secp256k1_ge_eq_var(&p, &secp256k1_ge_const_g), "bk_pre_g[0] == G", 0);

    /* Walk every entry: bk_pre_g[k] == (2*k + 1) * G */
    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
    secp256k1_gej_double_var(&acc, &gj, NULL);
    secp256k1_ge_set_gej_var(&d2, &acc);
    acc = gj;
    for (k = 1; k < n_entries; k++) {
        secp256k1_gej_add_ge_var(&acc, &acc, &d2, NULL);
        secp256k1_ge_from_storage(&p, &bk_pre_g[k]);
        CHECK_T(secp256k1_gej_eq_ge_var(&acc, &p), "bk_pre_g[k] == (2k+1)G", k);
    }

    /* bk_pre_g_split[0] == 2^BK_SC_SPLIT_G4 * G */
    acc = gj;
    for (i = 0; i < BK_SC_SPLIT_G4; i++) {
        secp256k1_gej_double_var(&acc, &acc, NULL);
    }
    secp256k1_ge_from_storage(&q, &bk_pre_g_split[0]);
    CHECK_T(secp256k1_gej_eq_ge_var(&acc, &q), "bk_pre_g_split[0] == 2^S*G", 0);

    /* Walk every entry: bk_pre_g_split[k] == (2*k + 1) * 2^BK_SC_SPLIT_G4 * G */
    secp256k1_gej_double_var(&gj, &acc, NULL);
    secp256k1_ge_set_gej_var(&d2, &gj);
    for (k = 1; k < n_entries; k++) {
        secp256k1_gej_add_ge_var(&acc, &acc, &d2, NULL);
        secp256k1_ge_from_storage(&p, &bk_pre_g_split[k]);
        CHECK_T(secp256k1_gej_eq_ge_var(&acc, &p), "bk_pre_g_split[k]", k);
    }
}

static void test_err_cb(const char *msg, void *data) {
    int *count = (int *)data;
    (void)msg;
    (*count)++;
}

static void test_scratch(void) {
    int err_count = 0;
    secp256k1_callback cb;
    secp256k1_scratch *s;
    size_t cp1, cp2, max_alloc;
    void *p1, *p2, *p3;
    unsigned char *bytes;
    size_t i;

    cb.fn = test_err_cb;
    cb.data = &err_count;

    /* Ensure bk/src/scratch.h (curve-specific struct tag) was included, not upstream's. */
    STATIC_ASSERT(sizeof(struct BK_SCRATCH_SPACE_STRUCT) == sizeof(secp256k1_scratch));

    s = secp256k1_scratch_create(&cb, 4096);
    CHECK_T(s != NULL, "scratch_create", 0);
    max_alloc = secp256k1_scratch_max_allocation(&cb, s, 4);
    CHECK_T(max_alloc > 0 && max_alloc <= 4096, "scratch_max_allocation", 0);

    cp1 = secp256k1_scratch_checkpoint(&cb, s);
    CHECK_T(cp1 == 0, "scratch initial checkpoint", 0);

    p1 = secp256k1_scratch_alloc(&cb, s, 100);
    CHECK_T(p1 != NULL, "scratch_alloc 100", 0);
    bytes = (unsigned char *)p1;
    for (i = 0; i < 100; i++) {
        CHECK_T(bytes[i] == 0, "scratch_alloc zeroed", i);
        bytes[i] = 0xa5;
    }

    cp2 = secp256k1_scratch_checkpoint(&cb, s);
    CHECK_T(cp2 >= 100, "scratch second checkpoint", 0);

    p2 = secp256k1_scratch_alloc(&cb, s, 4097);
    CHECK_T(p2 == NULL, "scratch_alloc overflow returns NULL", 0);
    p3 = secp256k1_scratch_alloc(&cb, s, SIZE_MAX);
    CHECK_T(p3 == NULL, "scratch_alloc SIZE_MAX returns NULL", 0);

    secp256k1_scratch_apply_checkpoint(&cb, s, cp2);
    secp256k1_scratch_apply_checkpoint(&cb, s, cp1);
    CHECK_T(err_count == 0, "scratch no unexpected errors", 0);

    /* Invalid checkpoint invokes error callback. */
    secp256k1_scratch_apply_checkpoint(&cb, s, 100);
    CHECK_T(err_count == 1, "scratch invalid checkpoint error", 0);

    /* Corrupt magic invokes error callback without freeing. */
    s->magic[0] ^= 1;
    CHECK_T(secp256k1_scratch_alloc(&cb, s, 16) == NULL, "scratch bad magic alloc", 0);
    CHECK_T(err_count == 2, "scratch bad magic error", 0);
    s->magic[0] ^= 1;

    secp256k1_scratch_destroy(&cb, s);
    CHECK_T(err_count == 2, "scratch destroy clean", 0);
}

static uint64_t test_rng_state = 0x9e3779b97f4a7c15ULL;

static uint64_t test_rng_u64(void) {
    uint64_t x = test_rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    test_rng_state = x;
    return x;
}

static void test_rng_scalar(secp256k1_scalar *r) {
    unsigned char buf[BK_FE_BYTES];
    int i;
    for (i = 0; i < BK_FE_BYTES; i += 8) {
        uint64_t v = test_rng_u64();
        int j;
        for (j = 0; j < 8 && i + j < BK_FE_BYTES; j++) {
            buf[i + j] = (unsigned char)(v >> (8 * j));
        }
    }
    secp256k1_scalar_set_bytes(r, buf, NULL);
}

static void test_wnaf_fixed(void) {
    int w;
    secp256k1_scalar cases[8];
    int n_cases = 0;
    int c;

    secp256k1_scalar_set_int(&cases[n_cases++], 0);
    secp256k1_scalar_set_int(&cases[n_cases++], 1);
    secp256k1_scalar_set_int(&cases[n_cases++], 2);
    /* 2^(WNAF_BITS - 1) */
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], WNAF_BITS - 1, 1);
    n_cases++;
    /* 2^WNAF_BITS - 1 */
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], WNAF_BITS, 1);
    {
        secp256k1_scalar neg1;
        secp256k1_scalar_set_int(&neg1, 1);
        secp256k1_scalar_negate(&neg1, &neg1);
        secp256k1_scalar_add(&cases[n_cases], &cases[n_cases], &neg1);
    }
    n_cases++;
    /* 2^WNAF_BITS - 2 */
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], WNAF_BITS, 1);
    {
        secp256k1_scalar neg2;
        secp256k1_scalar_set_int(&neg2, 2);
        secp256k1_scalar_negate(&neg2, &neg2);
        secp256k1_scalar_add(&cases[n_cases], &cases[n_cases], &neg2);
    }
    n_cases++;
    /* Two random scalars masked below 2^WNAF_BITS. */
    while (n_cases < 8) {
        secp256k1_scalar s, s1, s2;
        test_rng_scalar(&s);
        secp256k1_scalar_split_lambda(&s1, &s2, &s);
        if (secp256k1_scalar_is_high(&s1)) {
            secp256k1_scalar_negate(&s1, &s1);
        }
        cases[n_cases++] = s1;
    }

    for (w = 2; w <= PIPPENGER_MAX_BUCKET_WINDOW + 1; w++) {
        int n_wnaf = WNAF_SIZE(w);
        int wnaf[WNAF_BITS];
        for (c = 0; c < n_cases; c++) {
            int skew = secp256k1_wnaf_fixed(wnaf, &cases[c], w);
            secp256k1_scalar acc, pow2w, term;
            int i;
            CHECK_T(skew == 0 || skew == 1, "wnaf_fixed skew range", c * 32 + w);
            secp256k1_scalar_set_int(&acc, 0);
            secp256k1_scalar_set_int(&pow2w, 1U << w);
            for (i = n_wnaf - 1; i >= 0; i--) {
                int d = wnaf[i];
                CHECK_T(d == 0 || ((d & 1) != 0 && d > -(1 << w) && d < (1 << w)), "wnaf_fixed digit range", i);
                secp256k1_scalar_mul(&acc, &acc, &pow2w);
                if (d > 0) {
                    secp256k1_scalar_set_int(&term, (unsigned int)d);
                    secp256k1_scalar_add(&acc, &acc, &term);
                } else if (d < 0) {
                    secp256k1_scalar_set_int(&term, (unsigned int)(-d));
                    secp256k1_scalar_negate(&term, &term);
                    secp256k1_scalar_add(&acc, &acc, &term);
                }
            }
            if (skew) {
                secp256k1_scalar_set_int(&term, 1);
                secp256k1_scalar_negate(&term, &term);
                secp256k1_scalar_add(&acc, &acc, &term);
            }
            CHECK_T(secp256k1_scalar_eq(&acc, &cases[c]), "wnaf_fixed reconstruction", c * 32 + w);
        }
    }
}

typedef struct {
    const secp256k1_scalar *sc;
    const secp256k1_ge *pt;
    size_t fail_at;
} test_multi_data;

static int test_multi_cb(secp256k1_scalar *sc, secp256k1_ge *pt, size_t idx, void *data) {
    const test_multi_data *d = (const test_multi_data *)data;
    if (idx == d->fail_at) {
        return 0;
    }
    *sc = d->sc[idx];
    *pt = d->pt[idx];
    return 1;
}

static void test_ecmult_multi(void) {
    enum { MAX_N = 200 };
    static const size_t sizes[] = {0, 1, 2, 5, 17, 50, 88, 95, 130, 200};
    secp256k1_scalar sc[MAX_N];
    secp256k1_scalar dlog[MAX_N];
    secp256k1_ge pt[MAX_N];
    secp256k1_scalar g_sc;
    int err_count = 0;
    secp256k1_callback cb;
    secp256k1_scratch *scratch_large, *scratch_pipp_batch, *scratch_small, *scratch_tiny;
    size_t pipp_batch_sz, pipp_max;
    size_t i, s_idx;

    cb.fn = test_err_cb;
    cb.data = &err_count;

    /* Prepare MAX_N test (scalar, point = dlog * G) pairs, including zeros & infinities. */
    {
        secp256k1_gej cur, gj;
        secp256k1_scalar step;
        secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
        test_rng_scalar(&g_sc);
        test_rng_scalar(&step);
        secp256k1_gej_set_infinity(&cur);
        for (i = 0; i < MAX_N; i++) {
            test_rng_scalar(&sc[i]);
            if (i % 13 == 3) {
                /* Zero scalar */
                secp256k1_scalar_set_int(&sc[i], 0);
            } else if (i % 13 == 7) {
                /* n - 1 */
                secp256k1_scalar_set_int(&sc[i], 1);
                secp256k1_scalar_negate(&sc[i], &sc[i]);
            }
            if (i % 17 == 5) {
                /* Infinity point */
                secp256k1_scalar_set_int(&dlog[i], 0);
                secp256k1_ge_set_infinity(&pt[i]);
            } else {
                secp256k1_scalar_set_int(&dlog[i], (unsigned int)(i + 1));
                secp256k1_scalar_mul(&dlog[i], &dlog[i], &step);
                secp256k1_ecmult(&cur, &gj, &secp256k1_scalar_zero, &dlog[i]);
                secp256k1_ge_set_gej_var(&pt[i], &cur);
            }
        }
    }

    /* Size scratch_pipp_batch so pippenger_max_points is in [THRESHOLD, 120],
     * exercising multi-batch Pippenger on n = 200. */
    pipp_batch_sz = secp256k1_pippenger_scratch_size(100, secp256k1_pippenger_bucket_window(100))
                    + PIPPENGER_SCRATCH_OBJECTS * ALIGNMENT;
    scratch_large = secp256k1_scratch_create(&cb, 4 * 1024 * 1024);
    scratch_pipp_batch = secp256k1_scratch_create(&cb, pipp_batch_sz);
    scratch_small = secp256k1_scratch_create(&cb, 64 * 1024);
    scratch_tiny = secp256k1_scratch_create(&cb, 64);
    CHECK_T(scratch_large != NULL && scratch_pipp_batch != NULL && scratch_small != NULL && scratch_tiny != NULL, "multi scratch create", 0);
    pipp_max = secp256k1_pippenger_max_points(&cb, scratch_pipp_batch);
    CHECK_T(pipp_max >= ECMULT_PIPPENGER_THRESHOLD && pipp_max < MAX_N, "multi pippenger batch cap", pipp_max);
    CHECK_T(CEIL_DIV((size_t)MAX_N, CEIL_DIV((size_t)MAX_N, pipp_max)) >= ECMULT_PIPPENGER_THRESHOLD, "multi pippenger batch threshold", pipp_max);

    for (s_idx = 0; s_idx < sizeof(sizes) / sizeof(sizes[0]); s_idx++) {
        size_t n = sizes[s_idx];
        int use_g;
        for (use_g = 0; use_g <= 1; use_g++) {
            const secp256k1_scalar *inp_g = use_g ? &g_sc : NULL;
            secp256k1_scalar total;
            secp256k1_gej expected, r_null, r_large, r_small, r_tiny, r_strauss, r_pipp;
            test_multi_data md;

            md.sc = sc;
            md.pt = pt;
            md.fail_at = SIZE_MAX;

            /* Ground truth: total * G */
            if (use_g) {
                total = g_sc;
            } else {
                secp256k1_scalar_set_int(&total, 0);
            }
            for (i = 0; i < n; i++) {
                secp256k1_scalar term;
                secp256k1_scalar_mul(&term, &sc[i], &dlog[i]);
                secp256k1_scalar_add(&total, &total, &term);
            }
            secp256k1_gej_set_infinity(&expected);
            secp256k1_ecmult(&expected, &expected, &secp256k1_scalar_zero, &total);

            CHECK_T(secp256k1_ecmult_multi_var(&cb, NULL, &r_null, inp_g, test_multi_cb, &md, n) == 1, "multi NULL scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_null, &expected), "multi NULL scratch eq", n);

            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_large, &r_large, inp_g, test_multi_cb, &md, n) == 1, "multi large scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_large, &expected), "multi large scratch eq", n);

            if (n == MAX_N) {
                secp256k1_gej r_pbatch;
                CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_pipp_batch, &r_pbatch, inp_g, test_multi_cb, &md, n) == 1, "multi pippenger batched", n);
                CHECK_T(secp256k1_gej_eq_var(&r_pbatch, &expected), "multi pippenger batched eq", n);
            }

            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_small, &r_small, inp_g, test_multi_cb, &md, n) == 1, "multi small scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_small, &expected), "multi small scratch eq", n);

            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_tiny, &r_tiny, inp_g, test_multi_cb, &md, n) == 1, "multi tiny scratch", n);
            CHECK_T(secp256k1_gej_eq_var(&r_tiny, &expected), "multi tiny scratch eq", n);

            CHECK_T(secp256k1_ecmult_strauss_batch_single(&cb, scratch_large, &r_strauss, inp_g, test_multi_cb, &md, n) == 1, "strauss single", n);
            CHECK_T(secp256k1_gej_eq_var(&r_strauss, &expected), "strauss single eq", n);

            CHECK_T(secp256k1_ecmult_pippenger_batch_single(&cb, scratch_large, &r_pipp, inp_g, test_multi_cb, &md, n) == 1, "pippenger single", n);
            CHECK_T(secp256k1_gej_eq_var(&r_pipp, &expected), "pippenger single eq", n);
        }
    }

    /* Cancellation to infinity: P + (-1)*P == O across all algorithms. */
    {
        secp256k1_scalar c_sc[2];
        secp256k1_ge c_pt[2];
        secp256k1_gej r1, r2, r3;
        test_multi_data md;
        secp256k1_scalar_set_int(&c_sc[0], 1);
        secp256k1_scalar_set_int(&c_sc[1], 1);
        secp256k1_scalar_negate(&c_sc[1], &c_sc[1]);
        c_pt[0] = pt[0];
        c_pt[1] = pt[0];
        md.sc = c_sc;
        md.pt = c_pt;
        md.fail_at = SIZE_MAX;
        CHECK_T(secp256k1_ecmult_multi_var(&cb, NULL, &r1, NULL, test_multi_cb, &md, 2) == 1, "multi cancel simple", 0);
        CHECK_T(secp256k1_gej_is_infinity(&r1), "multi cancel simple inf", 0);
        CHECK_T(secp256k1_ecmult_strauss_batch_single(&cb, scratch_large, &r2, NULL, test_multi_cb, &md, 2) == 1, "multi cancel strauss", 0);
        CHECK_T(secp256k1_gej_is_infinity(&r2), "multi cancel strauss inf", 0);
        CHECK_T(secp256k1_ecmult_pippenger_batch_single(&cb, scratch_large, &r3, NULL, test_multi_cb, &md, 2) == 1, "multi cancel pippenger", 0);
        CHECK_T(secp256k1_gej_is_infinity(&r3), "multi cancel pippenger inf", 0);
    }

    /* Callback failure returns 0 and restores scratch checkpoints cleanly. */
    {
        size_t fail_cases[] = {0, 10, 94};
        size_t fc;
        for (fc = 0; fc < sizeof(fail_cases) / sizeof(fail_cases[0]); fc++) {
            secp256k1_gej r;
            test_multi_data md;
            md.sc = sc;
            md.pt = pt;
            md.fail_at = fail_cases[fc];
            CHECK_T(secp256k1_ecmult_multi_var(&cb, NULL, &r, &g_sc, test_multi_cb, &md, 95) == 0, "multi cb fail simple", fc);
            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_large, &r, &g_sc, test_multi_cb, &md, 95) == 0, "multi cb fail pippenger", fc);
            CHECK_T(secp256k1_ecmult_multi_var(&cb, scratch_small, &r, &g_sc, test_multi_cb, &md, 95) == 0, "multi cb fail strauss", fc);
        }
    }

    secp256k1_scratch_destroy(&cb, scratch_tiny);
    secp256k1_scratch_destroy(&cb, scratch_small);
    secp256k1_scratch_destroy(&cb, scratch_pipp_batch);
    secp256k1_scratch_destroy(&cb, scratch_large);
    CHECK_T(err_count == 0, "multi no scratch errors", 0);
}

static void test_ecmult_gen(void) {
    secp256k1_hash_ctx hctx;
    secp256k1_ecmult_gen_context ctx;
    secp256k1_gej gj;
    secp256k1_scalar cases[40];
    int n_cases = 0;
    int round, i;

    secp256k1_hash_ctx_init(&hctx);
    secp256k1_ecmult_gen_context_build(&ctx, &hctx);
    CHECK_T(secp256k1_ecmult_gen_context_is_built(&ctx) == 1, "ecmult_gen built", 0);
    secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);

    /* Edge scalars: 0, 1, 2, n-1, n-2, lambda, -lambda, 2^HALF_BITS, random. */
    secp256k1_scalar_set_int(&cases[n_cases++], 0);
    secp256k1_scalar_set_int(&cases[n_cases++], 1);
    secp256k1_scalar_set_int(&cases[n_cases++], 2);
    secp256k1_scalar_set_int(&cases[n_cases], 1);
    secp256k1_scalar_negate(&cases[n_cases], &cases[n_cases]);
    n_cases++;
    secp256k1_scalar_set_int(&cases[n_cases], 2);
    secp256k1_scalar_negate(&cases[n_cases], &cases[n_cases]);
    n_cases++;
    {
        static const uint64_t lam[BK_SC_WORDS] = BK_SC_LAMBDA;
        for (i = 0; i < BK_SC_WORDS; i++) cases[n_cases].d[i] = lam[i];
        n_cases++;
        secp256k1_scalar_negate(&cases[n_cases], &cases[n_cases - 1]);
        n_cases++;
    }
    secp256k1_scalar_set_int(&cases[n_cases], 0);
    secp256k1_scalar_cadd_bit(&cases[n_cases], BK_SC_HALF_BITS, 1);
    n_cases++;
    while (n_cases < 40) {
        test_rng_scalar(&cases[n_cases++]);
    }

    /* Test unblinded, two chained random blindings, and reset to unblinded. */
    for (round = 0; round < 4; round++) {
        if (round == 1 || round == 2) {
            unsigned char seed[32];
            for (i = 0; i < 32; i++) {
                seed[i] = (unsigned char)(round * 37 + i * 13);
            }
            secp256k1_ecmult_gen_blind(&ctx, &hctx, seed);
        } else if (round == 3) {
            secp256k1_ecmult_gen_blind(&ctx, &hctx, NULL);
        }

        for (i = 0; i < n_cases; i++) {
            secp256k1_gej rj, expected;
            secp256k1_ge rge;
            secp256k1_ecmult(&expected, &gj, &secp256k1_scalar_zero, &cases[i]);
            secp256k1_ecmult_gen_gej(&ctx, &rj, &cases[i]);
            CHECK_T(secp256k1_gej_eq_var(&rj, &expected), "ecmult_gen_gej", round * 100 + i);
            secp256k1_ecmult_gen_ge(&ctx, &rge, &cases[i]);
            CHECK_T(secp256k1_gej_eq_ge_var(&expected, &rge), "ecmult_gen_ge", round * 100 + i);
        }
    }

    secp256k1_ecmult_gen_context_clear(&ctx);
    CHECK_T(secp256k1_ecmult_gen_context_is_built(&ctx) == 0, "ecmult_gen cleared", 0);
}

static void test_ecmult_const(void) {
    secp256k1_ge pts[4];
    secp256k1_scalar scalars[32];
    int n_sc = 0;
    int p_idx, s_idx;

    /* Prepare test points: G, -G, lambda*G, random*G. */
    pts[0] = secp256k1_ge_const_g;
    secp256k1_ge_neg(&pts[1], &secp256k1_ge_const_g);
    secp256k1_ge_mul_lambda(&pts[2], &secp256k1_ge_const_g);
    {
        secp256k1_scalar rk;
        secp256k1_gej rj, gj;
        test_rng_scalar(&rk);
        secp256k1_gej_set_ge(&gj, &secp256k1_ge_const_g);
        secp256k1_ecmult(&rj, &gj, &secp256k1_scalar_zero, &rk);
        secp256k1_ge_set_gej_var(&pts[3], &rj);
    }

    /* Edge scalars: 0, 1, 2, n-1, K, -K, S_OFFSET, -S_OFFSET, random. */
    secp256k1_scalar_set_int(&scalars[n_sc++], 0);
    secp256k1_scalar_set_int(&scalars[n_sc++], 1);
    secp256k1_scalar_set_int(&scalars[n_sc++], 2);
    secp256k1_scalar_set_int(&scalars[n_sc], 1);
    secp256k1_scalar_negate(&scalars[n_sc], &scalars[n_sc]);
    n_sc++;
    scalars[n_sc++] = secp256k1_ecmult_const_K;
    secp256k1_scalar_negate(&scalars[n_sc], &secp256k1_ecmult_const_K);
    n_sc++;
    secp256k1_scalar_set_int(&scalars[n_sc], 0);
    secp256k1_scalar_cadd_bit(&scalars[n_sc], BK_SC_HALF_BITS, 1);
    n_sc++;
    secp256k1_scalar_negate(&scalars[n_sc], &scalars[n_sc - 1]);
    n_sc++;
    while (n_sc < 32) {
        test_rng_scalar(&scalars[n_sc++]);
    }

    /* Infinity base point always yields infinity. */
    {
        secp256k1_ge inf;
        secp256k1_gej r;
        secp256k1_ge_set_infinity(&inf);
        for (s_idx = 0; s_idx < 4; s_idx++) {
            secp256k1_ecmult_const(&r, &inf, &scalars[s_idx]);
            CHECK_T(secp256k1_gej_is_infinity(&r), "ecmult_const inf", s_idx);
        }
    }

    for (p_idx = 0; p_idx < 4; p_idx++) {
        secp256k1_gej aj;
        secp256k1_gej_set_ge(&aj, &pts[p_idx]);
        for (s_idx = 0; s_idx < n_sc; s_idx++) {
            secp256k1_gej r, expected;
            secp256k1_ecmult_const(&r, &pts[p_idx], &scalars[s_idx]);
            secp256k1_ecmult(&expected, &aj, &scalars[s_idx], NULL);
            CHECK_T(secp256k1_gej_eq_var(&r, &expected), "ecmult_const eq", p_idx * 100 + s_idx);
        }
    }

    /* Test secp256k1_ecmult_const_xonly with d == NULL and d != NULL, known_on_curve 0/1. */
    for (p_idx = 0; p_idx < 4; p_idx++) {
        secp256k1_fe d, num;
        secp256k1_gej aj;
        secp256k1_gej_set_ge(&aj, &pts[p_idx]);
        secp256k1_fe_set_int(&d, 17 + p_idx * 29);
        secp256k1_fe_mul(&d, &d, &secp256k1_const_beta);
        secp256k1_fe_mul(&num, &pts[p_idx].x, &d);

        for (s_idx = 1; s_idx < 10; s_idx++) {
            secp256k1_gej expected_j;
            secp256k1_ge expected;
            secp256k1_fe rx;
            int known;
            if (secp256k1_scalar_is_zero(&scalars[s_idx])) {
                continue;
            }
            secp256k1_ecmult(&expected_j, &aj, &scalars[s_idx], NULL);
            secp256k1_ge_set_gej_var(&expected, &expected_j);
            for (known = 0; known <= 1; known++) {
                CHECK_T(secp256k1_ecmult_const_xonly(&rx, &pts[p_idx].x, NULL, &scalars[s_idx], known) == 1, "xonly d=NULL ok", s_idx);
                CHECK_T(secp256k1_fe_equal(&rx, &expected.x), "xonly d=NULL eq", s_idx);
                CHECK_T(secp256k1_ecmult_const_xonly(&rx, &num, &d, &scalars[s_idx], known) == 1, "xonly d!=NULL ok", s_idx);
                CHECK_T(secp256k1_fe_equal(&rx, &expected.x), "xonly d!=NULL eq", s_idx);
            }
        }
    }

    /* Off-curve x must return 0 when known_on_curve == 0 (both d == NULL and d != NULL). */
    {
        secp256k1_fe x_bad, d, num, rx;
        int tries = 0;
        secp256k1_fe_set_int(&x_bad, 1);
        while (secp256k1_ge_x_on_curve_var(&x_bad)) {
            secp256k1_fe_add_int(&x_bad, 1);
            secp256k1_fe_normalize_weak(&x_bad);
            tries++;
            CHECK_T(tries < 100, "find off-curve x", tries);
        }
        secp256k1_fe_set_int(&d, 42);
        secp256k1_fe_mul(&d, &d, &secp256k1_const_beta);
        secp256k1_fe_mul(&num, &x_bad, &d);
        CHECK_T(secp256k1_ecmult_const_xonly(&rx, &x_bad, NULL, &scalars[1], 0) == 0, "xonly off-curve d=NULL", 0);
        CHECK_T(secp256k1_ecmult_const_xonly(&rx, &num, &d, &scalars[1], 0) == 0, "xonly off-curve d!=NULL", 0);
    }
}

static void test_verify(void) {
    int i;
    for (i = 0; i < TD_BIP_COUNT; i++) {
        int got = verify_case(td_bip[i].pk, td_bip[i].sig, td_bip[i].siglen,
                              td_bip_msgs + td_bip[i].msgoff, td_bip[i].msglen);
        CHECK_T(got == td_bip[i].expect, "BIP test vector", i);
    }
    for (i = 0; i < TD_BENCH_COUNT; i++) {
        unsigned char sig[2 * BK_L], msg[32];
        const unsigned char *m = td_bench_msgs + td_bench[i].msgoff;
        CHECK_T(verify_case(td_bench[i].pk, td_bench[i].sig, 2 * BK_L, m, 32), "reference signature", i);
        memcpy(msg, m, 32);
        msg[i % 32] ^= (unsigned char)(1 << (i % 8));
        CHECK_T(!verify_case(td_bench[i].pk, td_bench[i].sig, 2 * BK_L, msg, 32), "altered message", i);
        memcpy(sig, td_bench[i].sig, 2 * BK_L);
        sig[BK_L + 1 + i % (BK_L - 1)] ^= 1;
        CHECK_T(!verify_case(td_bench[i].pk, sig, 2 * BK_L, m, 32), "altered s", i);
        memcpy(sig, td_bench[i].sig, 2 * BK_L);
        sig[1 + i % (BK_L - 1)] ^= 1;
        CHECK_T(!verify_case(td_bench[i].pk, sig, 2 * BK_L, m, 32), "altered r", i);
    }
}

int main(void) {
    BK_FN(init)();
    test_xmd();
    test_group();
    test_precomputed_ecmult();
    test_scratch();
    test_wnaf_fixed();
    test_ecmult_multi();
    test_ecmult_gen();
    test_ecmult_const();
    test_verify();
    if (failures) {
        printf("%s: %d verify tests FAILED\n", BK_NAME, failures);
        return 1;
    }
    printf("%s: all verify tests passed\n", BK_NAME);
    return 0;
}
