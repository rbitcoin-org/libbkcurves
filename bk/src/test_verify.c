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

#ifdef ENABLE_MODULE_SCHNORRSIG
static int verify_case(const unsigned char *pk, const unsigned char *sig, size_t siglen,
                       const unsigned char *msg, size_t msglen) {
    BK_PUBKEY p;
    if (siglen != 2 * BK_L) {
        return 0;
    }
    if (!BK_FN(ec_pubkey_parse)(BK_FN(context_static), &p, pk, BK_L)) {
        return 0;
    }
    return BK_FN(schnorrsig_verify)(BK_FN(context_static), sig, msg, msglen, &p);
}
#endif

static void test_xmd(void) {
    int i;
    for (i = 0; i < TD_XMD_COUNT; i++) {
        unsigned char out[256];
        const unsigned char *piece = td_xmd[i].msg;
        size_t len = td_xmd[i].msglen;
        bk_xmd(secp256k1_get_hash_context(BK_FN(context_static)),
               out, td_xmd[i].outlen, td_xmd_dst, sizeof(td_xmd_dst), &piece, &len, 1);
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

#ifdef ENABLE_MODULE_SCHNORRSIG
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
#endif

static void test_counting_cb(const char *str, void *data) {
    int *count = (int *)data;
    (void)str;
    (*count)++;
}

static size_t test_sha256_count = 0;
static void test_sha256_counting_compression(uint32_t *state, const unsigned char *blocks64, size_t n_blocks) {
    test_sha256_count += n_blocks;
    secp256k1_sha256_transform(state, blocks64, n_blocks);
}

static void test_sha256_broken_compression(uint32_t *state, const unsigned char *blocks64, size_t n_blocks) {
    (void)blocks64;
    (void)n_blocks;
    state[0] ^= 1;
}

static int test_nonce_fail(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                           const unsigned char *algo16, void *data, unsigned int attempt) {
    (void)nonce; (void)msg; (void)key; (void)algo16; (void)data; (void)attempt;
    return 0;
}

static int test_nonce_retry(unsigned char *nonce, const unsigned char *msg, const unsigned char *key,
                            const unsigned char *algo16, void *data, unsigned int attempt) {
    int *calls = (int *)data;
    (void)msg; (void)key; (void)algo16;
    (*calls)++;
    if (attempt == 0) {
        /* Write an all-zero (invalid) nonce on first attempt to test retry path. */
        memset(nonce, 0, BK_L);
        return 1;
    }
    if (attempt == 1) {
        /* Return 0xff..ff (overflow >= n) on second attempt. */
        memset(nonce, 0xff, BK_L);
        return 1;
    }
    memset(nonce, 0, BK_L);
    nonce[BK_L - 1] = 42;
    return 1;
}

static void test_context_api(void) {
    BK_CONTEXT *ctx, *clone, *pctx, *pclone, static_copy;
    void *buf1, *buf2;
    size_t sz, csz;
    int ecount = 0;
    unsigned char seed[32];
    unsigned char sk[BK_L], msg[BK_L], h1[32], h2[32];
    BK_PUBKEY pk1, pk2;
    BK_ECDSA_SIGNATURE sig1, sig2;
    unsigned char c1[2 * BK_L], c2[2 * BK_L];
    int i;

    BK_FN(selftest)();

    /* Create with NONE, SIGN, VERIFY (deprecated equivalents) and destroy(NULL). */
    ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    CHECK_T(ctx != NULL, "context_create NONE", 0);
    {
        BK_CONTEXT *csign = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_SIGN);
        BK_CONTEXT *cver = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT | BK_FLAGS_BIT_CONTEXT_VERIFY);
        CHECK_T(csign != NULL && cver != NULL, "context_create SIGN/VERIFY", 0);
        BK_FN(context_destroy)(csign);
        BK_FN(context_destroy)(cver);
    }
    BK_FN(context_destroy)(NULL);
    BK_FN(context_preallocated_destroy)(NULL);

    memset(sk, 0, BK_L);
    sk[BK_L - 1] = 7;
    memset(msg, 0x33, BK_L);

    /* Preallocated create / clone / destroy + actual sign & verify through them. */
    sz = BK_FN(context_preallocated_size)(BK_FLAGS_TYPE_CONTEXT);
    CHECK_T(sz > 0, "preallocated_size", 0);
    csz = BK_FN(context_preallocated_clone_size)(ctx);
    CHECK_T(csz == sz, "preallocated_clone_size", 0);
    buf1 = malloc(sz);
    buf2 = malloc(csz);
    CHECK_T(buf1 != NULL && buf2 != NULL, "malloc prealloc", 0);
    pctx = BK_FN(context_preallocated_create)(buf1, BK_FLAGS_TYPE_CONTEXT);
    CHECK_T(pctx == (BK_CONTEXT *)buf1, "preallocated_create", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(pctx, &pk1, sk) == 1, "prealloc pubkey_create", 0);
    CHECK_T(BK_FN(ecdsa_sign)(pctx, &sig1, msg, sk, NULL, NULL) == 1, "prealloc ecdsa_sign", 0);
    pclone = BK_FN(context_preallocated_clone)(pctx, buf2);
    CHECK_T(pclone == (BK_CONTEXT *)buf2, "preallocated_clone", 0);
    CHECK_T(BK_FN(ecdsa_verify)(pclone, &sig1, msg, &pk1) == 1, "prealloc clone verify", 0);
    BK_FN(context_preallocated_destroy)(pclone);
    BK_FN(context_preallocated_destroy)(pctx);
    free(buf2);
    free(buf1);

    /* Copy of static context allows installing callbacks for testing illegal-arg paths. */
    static_copy = *BK_FN(context_static);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);
    BK_FN(context_set_error_callback)(&static_copy, test_counting_cb, &ecount);

    /* Operations requiring a proper context must trigger illegal_callback on static_copy. */
    ecount = 0;
    CHECK_T(BK_FN(context_preallocated_clone_size)(&static_copy) == 0 && ecount == 1, "clone_size on static", 0);
    CHECK_T(BK_FN(context_clone)(&static_copy) == NULL && ecount == 2, "clone on static", 0);
    CHECK_T(BK_FN(context_randomize)(&static_copy, NULL) == 0 && ecount == 3, "randomize on static", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(&static_copy, &pk1, sk) == 0 && ecount == 4, "pubkey_create on static", 0);
    CHECK_T(BK_FN(ecdsa_sign)(&static_copy, &sig1, msg, sk, NULL, NULL) == 0 && ecount == 5, "ecdsa_sign on static", 0);
    BK_FN(context_set_sha256_compression)(&static_copy, test_sha256_counting_compression);
    CHECK_T(ecount == 6, "set_sha256_compression on static", 0);

    /* Context randomization preserves deterministic results. */
    for (i = 0; i < 32; i++) {
        seed[i] = (unsigned char)(i * 13 + 5);
    }
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk1, sk) == 1, "pubkey_create pre-rand", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig1, msg, sk, NULL, NULL) == 1, "ecdsa_sign pre-rand", 0);
    CHECK_T(BK_FN(context_randomize)(ctx, seed) == 1, "context_randomize seed", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk2, sk) == 1, "pubkey_create post-rand", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, NULL, NULL) == 1, "ecdsa_sign post-rand", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk1, &pk2) == 0, "pubkey same after rand", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, c1, &sig1) == 1, "ser c1", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, c2, &sig2) == 1, "ser c2", 0);
    CHECK_T(memcmp(c1, c2, sizeof(c1)) == 0, "ecdsa sig same after rand", 0);
    CHECK_T(BK_FN(context_randomize)(ctx, NULL) == 1, "context_randomize NULL", 0);

    /* Custom SHA256 compression callback + broken callback rejection + clone preserves callbacks/SHA256 + reset. */
    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    ecount = 0;
    test_sha256_count = 0;
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_counting_compression);
    CHECK_T(ecount == 0 && test_sha256_count > 0, "custom sha256 selftest ran", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(tagged_sha256)(ctx, h1, (const unsigned char *)"tag", 3, (const unsigned char *)"msg", 3) == 1, "tagged_sha256 custom", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 used in tagged_sha256", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, NULL, NULL) == 1, "ecdsa_sign custom sha256", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 used in ecdsa_sign", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(context_randomize)(ctx, seed) == 1, "randomize custom sha256", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 used in randomize", 0);

    /* Cloned context inherits illegal_callback and custom SHA256, and signs/verifies cleanly. */
    clone = BK_FN(context_clone)(ctx);
    CHECK_T(clone != NULL, "context_clone", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(ecdsa_sign)(clone, &sig2, msg, sk, NULL, NULL) == 1, "clone ecdsa_sign", 0);
    CHECK_T(test_sha256_count > 0, "clone preserved custom sha256", 0);
    CHECK_T(BK_FN(ecdsa_verify)(clone, &sig2, msg, &pk1) == 1, "clone ecdsa_verify", 0);
    ecount = 0;
    CHECK_T(BK_FN(ec_seckey_verify)(clone, NULL) == 0 && ecount == 1, "clone preserved illegal_cb", 0);
    BK_FN(context_destroy)(clone);

    /* NULL-argument illegal-callback coverage across public API. */
    ecount = 0;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, NULL, sk, BK_L) == 0 && ecount == 1, "null parse pk", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, NULL, BK_L) == 0 && ecount == 2, "null parse in", 0);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, NULL, &sz, &pk1, BK_EC_COMPRESSED) == 0 && ecount == 3, "null ser out", 0);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, c1, NULL, &pk1, BK_EC_COMPRESSED) == 0 && ecount == 4, "null ser len", 0);
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, NULL) == 0 && ecount == 5, "null pubkey_negate", 0);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, NULL) == 0 && ecount == 6, "null seckey_negate", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, NULL, sk) == 0 && ecount == 7, "null sk_tweak_add sk", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk, NULL) == 0 && ecount == 8, "null sk_tweak_add tw", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, NULL, sk) == 0 && ecount == 9, "null pk_tweak_add pk", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, NULL) == 0 && ecount == 10, "null pk_tweak_add tw", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, NULL, sk) == 0 && ecount == 11, "null sk_tweak_mul sk", 0);
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk, NULL) == 0 && ecount == 12, "null sk_tweak_mul tw", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, NULL, sk) == 0 && ecount == 13, "null pk_tweak_mul pk", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, NULL) == 0 && ecount == 14, "null pk_tweak_mul tw", 0);
    CHECK_T(BK_FN(ec_pubkey_sort)(ctx, NULL, 1) == 0 && ecount == 15, "null pubkey_sort", 0);
    {
        const BK_PUBKEY *null_entry[2];
        null_entry[0] = &pk1;
        null_entry[1] = NULL;
        CHECK_T(BK_FN(ec_pubkey_sort)(ctx, null_entry, 2) == 0 && ecount == 16, "null entry pubkey_sort", 0);
    }
    CHECK_T(BK_FN(ecdsa_sign)(ctx, NULL, msg, sk, NULL, NULL) == 0 && ecount == 17, "null ecdsa_sign sig", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, NULL, sk, NULL, NULL) == 0 && ecount == 18, "null ecdsa_sign msg", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, NULL, NULL, NULL) == 0 && ecount == 19, "null ecdsa_sign sk", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, NULL, msg, &pk1) == 0 && ecount == 20, "null ecdsa_verify sig", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig1, NULL, &pk1) == 0 && ecount == 21, "null ecdsa_verify msg", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig1, msg, NULL) == 0 && ecount == 22, "null ecdsa_verify pk", 0);
    CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig2, NULL) == 0 && ecount == 23, "null normalize sigin", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, NULL, c1) == 0 && ecount == 24, "null parse_compact sig", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, NULL) == 0 && ecount == 25, "null parse_compact in", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, NULL, c1, 8) == 0 && ecount == 26, "null parse_der sig", 0);
    CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, NULL, 8) == 0 && ecount == 27, "null parse_der in", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, NULL, &sig1) == 0 && ecount == 28, "null ser_compact out", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, c1, NULL) == 0 && ecount == 29, "null ser_compact sig", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, NULL, &sz, &sig1) == 0 && ecount == 30, "null ser_der out", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, c1, NULL, &sig1) == 0 && ecount == 31, "null ser_der len", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, c1, &sz, NULL) == 0 && ecount == 32, "null ser_der sig", 0);
    CHECK_T(BK_FN(tagged_sha256)(ctx, NULL, (const unsigned char *)"a", 1, (const unsigned char *)"b", 1) == 0 && ecount == 33, "null tagged out", 0);
    CHECK_T(BK_FN(tagged_sha256)(ctx, h1, NULL, 0, (const unsigned char *)"b", 1) == 0 && ecount == 34, "null tagged tag", 0);
    CHECK_T(BK_FN(tagged_sha256)(ctx, h1, (const unsigned char *)"a", 1, NULL, 0) == 0 && ecount == 35, "null tagged msg", 0);
    ecount = 0;

    /* Broken SHA256 must be rejected via illegal_callback and not installed. */
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_broken_compression);
    CHECK_T(ecount == 1, "broken sha256 rejected", 0);
    /* Reset to default and confirm identical digest. */
    BK_FN(context_set_sha256_compression)(ctx, NULL);
    test_sha256_count = 0;
    CHECK_T(BK_FN(tagged_sha256)(ctx, h2, (const unsigned char *)"tag", 3, (const unsigned char *)"msg", 3) == 1, "tagged_sha256 default", 0);
    CHECK_T(test_sha256_count == 0, "default sha256 restored", 0);
    CHECK_T(memcmp(h1, h2, 32) == 0, "tagged_sha256 matches", 0);

    /* Verify tagged_sha256 matches manual SHA256(SHA256(tag)||SHA256(tag)||msg). */
    {
        secp256k1_sha256 sha;
        unsigned char th[32], expected[32];
        const secp256k1_hash_ctx *hctx = secp256k1_get_hash_context(ctx);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hctx, &sha, (const unsigned char *)"tag", 3);
        secp256k1_sha256_finalize(hctx, &sha, th);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_write(hctx, &sha, (const unsigned char *)"msg", 3);
        secp256k1_sha256_finalize(hctx, &sha, expected);
        CHECK_T(memcmp(h2, expected, 32) == 0, "tagged_sha256 exact", 0);

        /* Empty tag and empty msg. */
        CHECK_T(BK_FN(tagged_sha256)(ctx, h1, (const unsigned char *)"", 0, (const unsigned char *)"", 0) == 1, "tagged_sha256 empty", 0);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_finalize(hctx, &sha, th);
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_write(hctx, &sha, th, 32);
        secp256k1_sha256_finalize(hctx, &sha, expected);
        CHECK_T(memcmp(h1, expected, 32) == 0, "tagged_sha256 empty exact", 0);
    }

    /* Restore default callbacks via NULL. */
    BK_FN(context_set_illegal_callback)(ctx, NULL, NULL);
    BK_FN(context_set_error_callback)(ctx, NULL, NULL);
    BK_FN(context_destroy)(ctx);
}

static void test_ec_keys_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    int ecount = 0;
    unsigned char sk[BK_L], sk2[BK_L], zero[BK_L], order[BK_L], tweak[BK_L], bad[BK_L];
    unsigned char comp[BK_L], uncomp[2 * BK_L + 1], hybrid[2 * BK_L + 1];
    BK_PUBKEY pk, pk2, pk_neg, pk_comb, pk_zero;
    size_t len;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);

    memset(zero, 0, BK_L);
    memset(bad, 0xff, BK_L);
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        /* order = n - 1 -> valid; increment to get exact n -> invalid. */
        CHECK_T(BK_FN(ec_seckey_verify)(ctx, order) == 1, "seckey n-1 valid", 0);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
        CHECK_T(BK_FN(ec_seckey_verify)(ctx, order) == 0, "seckey n invalid", 0);
    }
    CHECK_T(BK_FN(ec_seckey_verify)(ctx, zero) == 0, "seckey 0 invalid", 0);
    CHECK_T(BK_FN(ec_seckey_verify)(ctx, bad) == 0, "seckey 0xff invalid", 0);

    for (i = 0; i < BK_L; i++) {
        sk[i] = (unsigned char)(i * 19 + 3);
    }
    sk[0] &= 0x3f;
    CHECK_T(BK_FN(ec_seckey_verify)(ctx, sk) == 1, "seckey random valid", 0);

    /* ec_pubkey_create: invalid seckey returns 0 and zeroes entire pubkey struct. */
    memset(&pk_zero, 0, sizeof(pk_zero));
    memset(&pk, 0xaa, sizeof(pk));
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, zero) == 0, "pubkey_create zero fails", 0);
    CHECK_T(memcmp(&pk, &pk_zero, sizeof(pk)) == 0, "pubkey_create zero clears out", 0);
    memset(&pk, 0xaa, sizeof(pk));
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, order) == 0, "pubkey_create n fails", 0);
    CHECK_T(memcmp(&pk, &pk_zero, sizeof(pk)) == 0, "pubkey_create n clears out", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "pubkey_create valid", 0);

    /* Serialize compressed and uncompressed, parse compressed / uncompressed / hybrid. */
    len = sizeof(comp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk, BK_EC_COMPRESSED) == 1 && len == BK_L, "ser comp", 0);
    len = sizeof(uncomp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk, BK_FLAGS_TYPE_COMPRESSION) == 1 && len == 2 * BK_L + 1, "ser uncomp", 0);
    CHECK_T(uncomp[0] == 0x04, "uncomp prefix 0x04", 0);

    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, comp, BK_L) == 1, "parse comp", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0, "parse comp eq", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, uncomp, 2 * BK_L + 1) == 1, "parse uncomp", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0, "parse uncomp eq", 0);

    /* Hybrid encoding: 0x06 for even y, 0x07 for odd y. */
    memcpy(hybrid, uncomp, sizeof(hybrid));
    hybrid[0] = (unsigned char)((uncomp[2 * BK_L] & 1) ? 0x07 : 0x06);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, hybrid, 2 * BK_L + 1) == 1, "parse hybrid ok", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk2) == 0, "parse hybrid eq", 0);
    /* Wrong hybrid parity must fail. */
    hybrid[0] ^= 1;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, hybrid, 2 * BK_L + 1) == 0, "parse hybrid wrong parity fails", 0);
    /* Bad prefix, bad lengths, off-curve point, x >= p, x == 0. */
    hybrid[0] = 0x05;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, hybrid, 2 * BK_L + 1) == 0, "parse bad prefix fails", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, comp, BK_L - 1) == 0, "parse short fails", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, comp, BK_L + 1) == 0, "parse bad len fails", 0);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, zero, BK_L) == 0, "parse x=0 comp fails", 0);
    uncomp[2 * BK_L] ^= 1;
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, uncomp, 2 * BK_L + 1) == 0, "parse off-curve uncomp fails", 0);
    uncomp[2 * BK_L] ^= 1;
    memset(uncomp + 1, 0xff, BK_L);
    CHECK_T(BK_FN(ec_pubkey_parse)(ctx, &pk2, uncomp, 2 * BK_L + 1) == 0, "parse x>=p uncomp fails", 0);

    /* Undersized outputlen / bad flags / uninitialized pubkey trigger illegal_callback. */
    ecount = 0;
    len = BK_L - 1;
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk, BK_EC_COMPRESSED) == 0 && ecount == 1, "ser comp too small", 0);
    len = 2 * BK_L;
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk, BK_FLAGS_TYPE_COMPRESSION) == 0 && ecount == 2, "ser uncomp too small", 0);
    len = sizeof(uncomp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &len, &pk, 0) == 0 && ecount == 3, "ser bad flags", 0);
    memset(&pk_zero, 0, sizeof(pk_zero));
    len = sizeof(comp);
    CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk_zero, BK_EC_COMPRESSED) == 0 && ecount == 4, "ser zero pk", 0);
    /* Invalid (all-zero) pubkey compares strictly < any valid pubkey, and fails negate. */
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_zero, &pk) < 0 && ecount == 5, "cmp zero < valid", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_zero) > 0 && ecount == 6, "cmp valid > zero", 0);
    pk2 = pk_zero;
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk2) == 0 && ecount == 7, "negate zero pk illegal", 0);
    ecount = 0;

    /* Negation: (-sk)*G == -(sk*G), double negation restores original. */
    memcpy(sk2, sk, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, sk2) == 1, "seckey_negate", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk2, sk2) == 1, "pubkey_create(-sk)", 0);
    pk_neg = pk;
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "pubkey_negate", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk_neg) == 0, "(-sk)*G == -(sk*G)", 0);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, sk2) == 1, "seckey_negate 2", 0);
    CHECK_T(memcmp(sk2, sk, BK_L) == 0, "double seckey_negate", 0);
    CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "pubkey_negate 2", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_neg, &pk) == 0, "double pubkey_negate", 0);
    memcpy(sk2, order, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, sk2) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_negate invalid zeroes", 0);

    /* Tweak add: (sk + t)*G == sk*G + t*G, t=0 identity, t=-sk fails, t>=n fails. */
    for (i = 0; i < BK_L; i++) {
        tweak[i] = (unsigned char)(i * 7 + 11);
    }
    tweak[0] &= 0x3f;
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, tweak) == 1, "seckey_tweak_add", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, tweak) == 1, "pubkey_tweak_add", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_comb, sk2) == 1, "pubkey_create(sk+t)", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk_comb) == 0, "(sk+t)*G == P+t*G", 0);
    /* Tweak 0 is identity. */
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, zero) == 1 && memcmp(sk2, sk, BK_L) == 0, "seckey_tweak_add 0", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, zero) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk) == 0, "pubkey_tweak_add 0", 0);
    /* Tweak -sk gives 0 / infinity -> fails and zeroes. */
    memcpy(tweak, sk, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, tweak) == 1, "negate for tweak", 0);
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, tweak) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_add -sk fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, tweak) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_add -sk fails", 0);
    /* Tweak >= n fails and zeroes output. */
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk2, order) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_add n fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk2, order) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_add n fails", 0);

    /* Tweak mul: (sk * t)*G == t*(sk*G), t=0 fails, t>=n fails. */
    for (i = 0; i < BK_L; i++) {
        tweak[i] = (unsigned char)(i * 23 + 9);
    }
    tweak[0] &= 0x3f;
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk2, tweak) == 1, "seckey_tweak_mul", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, tweak) == 1, "pubkey_tweak_mul", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_comb, sk2) == 1, "pubkey_create(sk*t)", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk2, &pk_comb) == 0, "(sk*t)*G == t*P", 0);
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk2, zero) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_mul 0 fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, zero) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_mul 0 fails", 0);
    memcpy(sk2, sk, BK_L);
    pk2 = pk;
    CHECK_T(BK_FN(ec_seckey_tweak_mul)(ctx, sk2, order) == 0 && memcmp(sk2, zero, BK_L) == 0, "seckey_tweak_mul n fails", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk2, order) == 0 && memcmp(&pk2, &pk_zero, sizeof(pk2)) == 0, "pubkey_tweak_mul n fails", 0);

    /* Combine and sort. */
    {
        BK_PUBKEY pks[5];
        const BK_PUBKEY *ptrs[5];
        unsigned char s[5][BK_L];
        secp256k1_scalar sum, sc;
        unsigned char sum_bytes[BK_L];
        secp256k1_scalar_set_int(&sum, 0);
        for (i = 0; i < 5; i++) {
            int j;
            for (j = 0; j < BK_L; j++) {
                s[i][j] = (unsigned char)((i + 1) * 37 + j * 11);
            }
            s[i][0] &= 0x3f;
            CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pks[i], s[i]) == 1, "combine create", i);
            ptrs[i] = &pks[i];
            secp256k1_scalar_set_bytes(&sc, s[i], NULL);
            secp256k1_scalar_add(&sum, &sum, &sc);
        }
        secp256k1_scalar_get_bytes(sum_bytes, &sum);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk2, sum_bytes) == 1, "combine expected", 0);
        CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, ptrs, 5) == 1, "combine 5", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk_comb, &pk2) == 0, "combine 5 eq", 0);

        /* P + (-P) = O fails and zeroes output. */
        pk_neg = pks[0];
        CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &pk_neg) == 1, "combine neg", 0);
        {
            const BK_PUBKEY *pair[2];
            pair[0] = &pks[0];
            pair[1] = &pk_neg;
            memset(&pk_comb, 0xaa, sizeof(pk_comb));
            CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, pair, 2) == 0, "combine P+(-P) fails", 0);
            CHECK_T(memcmp(&pk_comb, &pk_zero, sizeof(pk_comb)) == 0, "combine P+(-P) clears out", 0);
        }
        /* n == 0 triggers illegal_callback. */
        ecount = 0;
        CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, ptrs, 0) == 0 && ecount == 1, "combine n=0 illegal", 0);
        /* Uninitialized pubkey in combine triggers illegal_callback and returns 0. */
        {
            const BK_PUBKEY *bad_pair[2];
            bad_pair[0] = &pks[0];
            bad_pair[1] = &pk_zero;
            CHECK_T(BK_FN(ec_pubkey_combine)(ctx, &pk_comb, bad_pair, 2) == 0 && ecount == 2, "combine zero pk illegal", 0);
        }

        /* Sort 5 keys and verify both non-decreasing compressed order and exact permutation. */
        {
            int seen[5] = {0, 0, 0, 0, 0};
            int j;
            CHECK_T(BK_FN(ec_pubkey_sort)(ctx, ptrs, 5) == 1, "pubkey_sort 5", 0);
            for (i = 0; i < 5; i++) {
                int matched = 0;
                for (j = 0; j < 5; j++) {
                    if (ptrs[i] == &pks[j]) {
                        seen[j]++;
                        matched = 1;
                    }
                }
                CHECK_T(matched == 1, "sorted ptr from original set", i);
            }
            for (j = 0; j < 5; j++) {
                CHECK_T(seen[j] == 1, "sorted permutation exact", j);
            }
            for (i = 0; i < 4; i++) {
                unsigned char b0[BK_L], b1[BK_L];
                size_t l0 = BK_L, l1 = BK_L;
                CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, ptrs[i], ptrs[i + 1]) <= 0, "sorted cmp", i);
                CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, b0, &l0, ptrs[i], BK_EC_COMPRESSED) == 1, "sort ser 0", i);
                CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, b1, &l1, ptrs[i + 1], BK_EC_COMPRESSED) == 1, "sort ser 1", i);
                CHECK_T(memcmp(b0, b1, BK_L) <= 0, "sorted bytes", i);
            }
        }
        CHECK_T(BK_FN(ec_pubkey_sort)(ctx, ptrs, 0) == 1, "pubkey_sort 0", 0);
    }

    BK_FN(context_destroy)(ctx);
}

static void test_ecdsa_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    unsigned char sk[BK_L], msg[BK_L], extra[32], compact[2 * BK_L], compact2[2 * BK_L];
    unsigned char der[2 * BK_L + 16];
    BK_PUBKEY pk;
    BK_ECDSA_SIGNATURE sig, sig2, sig_high, sig_norm;
    size_t derlen;
    int i;

    CHECK_T(BK_FN(nonce_function_default) == BK_FN(nonce_function_rfc6979), "default noncefp == rfc6979", 0);

    for (i = 0; i < BK_L; i++) {
        sk[i] = (unsigned char)(i * 29 + 7);
        msg[i] = (unsigned char)(i * 41 + 13);
    }
    sk[0] &= 0x3f;
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "ecdsa pubkey_create", 0);

    /* Basic sign + verify + compact & DER round-trip. */
    for (i = 0; i < 8; i++) {
        msg[BK_L - 1] = (unsigned char)i;
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, NULL, NULL) == 1, "ecdsa_sign", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == 1, "ecdsa_verify", i);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig) == 0, "ecdsa_sign already low-S", i);

        /* Flip a bit in message -> verify fails. */
        msg[0] ^= 1;
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk) == 0, "ecdsa_verify wrong msg", i);
        msg[0] ^= 1;

        /* Compact round-trip. */
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "ecdsa ser compact", i);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "ecdsa parse compact", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "ecdsa verify compact", i);

        /* DER round-trip. */
        derlen = sizeof(der);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig) == 1, "ecdsa ser der", i);
        CHECK_T(derlen <= (size_t)((4 + 2 * BK_L >= 128 ? 3 : 2) + 4 + 2 * BK_L), "ecdsa der <= max", i);
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, der, derlen) == 1, "ecdsa parse der", i);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "ecdsa verify der", i);
    }

    /* Extra entropy changes signature; custom noncefp failure and retry. */
    memset(extra, 0x5a, sizeof(extra));
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, NULL, NULL) == 1, "sign no extra", 0);
    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, NULL, extra) == 1, "sign with extra", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "verify with extra", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "ser no extra", 0);
    CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig2) == 1, "ser extra", 0);
    CHECK_T(memcmp(compact, compact2, sizeof(compact)) != 0, "extra changes sig", 0);

    CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, test_nonce_fail, NULL) == 0, "noncefp fail", 0);
    {
        int calls = 0;
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, msg, sk, test_nonce_retry, &calls) == 1, "noncefp retry ok", 0);
        CHECK_T(calls == 3, "noncefp retry count == 3", calls);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 1, "noncefp retry verify", 0);
    }

    /* High-S rejection and normalization (including exact half-order boundary). */
    {
        secp256k1_scalar r, s, half_n;
        secp256k1_ecdsa_signature_load(ctx, &r, &s, &sig);
        secp256k1_scalar_negate(&s, &s);
        secp256k1_ecdsa_signature_save(&sig_high, &r, &s);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_high, msg, &pk) == 0, "high-S rejected", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig_high) == 1, "normalize check high", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig_high) == 1, "normalize high->low", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_norm, msg, &pk) == 1, "normalized verifies", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig_norm) == 0, "normalize low->low", 0);

        /* Exact floor(n/2) vs floor(n/2)+1 boundary. */
        secp256k1_scalar_set_int(&half_n, 1);
        secp256k1_scalar_negate(&half_n, &half_n);
        secp256k1_scalar_half(&half_n, &half_n); /* (n-1)/2 == floor(n/2) */
        secp256k1_ecdsa_signature_save(&sig2, &r, &half_n);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, NULL, &sig2) == 0, "floor(n/2) is low", 0);
        secp256k1_scalar_add(&s, &half_n, &secp256k1_scalar_one);
        secp256k1_ecdsa_signature_save(&sig2, &r, &s);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig2) == 1, "floor(n/2)+1 is high", 0);
        secp256k1_ecdsa_signature_load(ctx, &r, &s, &sig_norm);
        CHECK_T(secp256k1_scalar_eq(&s, &half_n), "neg(floor(n/2)+1) == floor(n/2)", 0);
    }

    /* Compact parse overflow / zero edge cases. */
    memset(compact, 0xff, sizeof(compact));
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 0, "compact overflow fails", 0);
    memset(compact, 0, sizeof(compact));
    CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "compact zero parses", 0);
    CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, msg, &pk) == 0, "compact zero fails verify", 0);

    /* DER boundary tests: small values, 0x80 sign pad, and bk511 long-form 127/128/132. */
    {
        unsigned char rbuf[BK_L], sbuf[BK_L];
        size_t want_len;
        /* Case 0: r=0, s=1 -> minimal DER (8 bytes). */
        memset(rbuf, 0, BK_L);
        memset(sbuf, 0, BK_L);
        sbuf[BK_L - 1] = 1;
        memcpy(compact, rbuf, BK_L);
        memcpy(compact + BK_L, sbuf, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der small parse", 0);
        derlen = sizeof(der);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 8, "der small len 8", (int)derlen);
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der small roundtrip", 0);

        /* Case 1: r=0x80 (needs leading 0x00), s=0x7f (no leading 0x00). */
        rbuf[BK_L - 1] = 0x80;
        sbuf[BK_L - 1] = 0x7f;
        memcpy(compact, rbuf, BK_L);
        memcpy(compact + BK_L, sbuf, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der 0x80 parse", 0);
        derlen = sizeof(der);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 9, "der 0x80 len 9", (int)derlen);
        CHECK_T(der[3] == 2 && der[4] == 0x00 && der[5] == 0x80, "der 0x80 pad", 0);
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der 0x80 roundtrip", 0);

        /* Case 2: Max-length (r, s) -> tests max DER size (102 for bk383, 135 long-form for bk511). */
        memset(rbuf, 0x55, BK_L);
        memset(sbuf, 0x66, BK_L);
        rbuf[0] = 0x7f;
        sbuf[0] = 0x3f;
        memcpy(compact, rbuf, BK_L);
        memcpy(compact + BK_L, sbuf, BK_L);
        CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der max parse", 0);
        want_len = (size_t)((4 + 2 * BK_L >= 128 ? 3 : 2) + 4 + 2 * BK_L);
        /* Undersized buffer returns 0 and sets *outputlen = want_len. */
        derlen = want_len - 1;
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 0 && derlen == want_len, "der undersized", (int)derlen);
        CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == want_len, "der exact max", (int)derlen);
        if (4 + 2 * BK_L >= 128) {
            CHECK_T(der[0] == 0x30 && der[1] == 0x81 && der[2] == (unsigned char)(4 + 2 * BK_L), "der long-form header", 0);
        } else {
            CHECK_T(der[0] == 0x30 && der[1] == (unsigned char)(4 + 2 * BK_L), "der short-form header", 0);
        }
        CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der max roundtrip", 0);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig_norm) == 1, "der max ser", 0);
        CHECK_T(memcmp(compact, compact2, sizeof(compact)) == 0, "der max eq", 0);

        /* Case 3 (bk511): exact seqlen == 127 (short-form) vs seqlen == 128 (long-form). */
#if BK_CURVE == 511
        {
            /* lenR = 64, lenS = 59 -> seqlen = 4 + 64 + 59 = 127 (short-form, total 129). */
            memset(sbuf, 0, BK_L);
            memset(sbuf + 5, 0x44, 59);
            memcpy(compact + BK_L, sbuf, BK_L);
            CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der 127 parse", 0);
            derlen = sizeof(der);
            CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 129, "der seqlen 127", (int)derlen);
            CHECK_T(der[0] == 0x30 && der[1] == 127, "der 127 short header", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der 127 roundtrip", 0);

            /* lenR = 64, lenS = 60 -> seqlen = 4 + 64 + 60 = 128 (long-form 0x81 0x80, total 131). */
            memset(sbuf, 0, BK_L);
            memset(sbuf + 4, 0x44, 60);
            memcpy(compact + BK_L, sbuf, BK_L);
            CHECK_T(BK_FN(ecdsa_signature_parse_compact)(ctx, &sig2, compact) == 1, "der 128 parse", 0);
            derlen = sizeof(der);
            CHECK_T(BK_FN(ecdsa_signature_serialize_der)(ctx, der, &derlen, &sig2) == 1 && derlen == 131, "der seqlen 128", (int)derlen);
            CHECK_T(der[0] == 0x30 && der[1] == 0x81 && der[2] == 0x80, "der 128 long header", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig_norm, der, derlen) == 1, "der 128 roundtrip", 0);
        }
#endif

        /* Malformed DER cases must be rejected. */
        {
            static const unsigned char bad_empty[1] = { 0x30 };
            static const unsigned char bad_nonmin[9] = { 0x30, 0x81, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_indef[8] = { 0x30, 0x80, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_fflen[8] = { 0x30, 0xff, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_pad[9] = { 0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01 };
            static const unsigned char bad_trail[9] = { 0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x00 };
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_empty, 0) == 0, "der empty", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_empty, 1) == 0, "der trunc", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_nonmin, sizeof(bad_nonmin)) == 0, "der non-minimal len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_indef, sizeof(bad_indef)) == 0, "der indefinite len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_fflen, sizeof(bad_fflen)) == 0, "der 0xff len", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_pad, sizeof(bad_pad)) == 0, "der excess 0x00 pad", 0);
            CHECK_T(BK_FN(ecdsa_signature_parse_der)(ctx, &sig2, bad_trail, sizeof(bad_trail)) == 0, "der trailing byte", 0);
        }
    }

    /* Deterministic test of the xr + n == X(pr) branch in inversion-free ecdsa_verify:
     * Find a curve point R with R.x >= n (n < R.x < p), set sigr = R.x - n, sigs = 1,
     * msg = 1, and P = sigr^{-1} * (R - G), so u1*G + u2*P = G + sigr*P = R. */
    {
        secp256k1_fe x = secp256k1_ecdsa_const_order_as_fe;
        secp256k1_ge R, P;
        secp256k1_gej Rj, Pj, negG;
        secp256k1_scalar sigr, sigs, rinv, m;
        unsigned char xbytes[BK_L], mbytes[BK_L];
        int over = 0, tries = 0;

        secp256k1_fe_add_int(&x, 1);
        secp256k1_fe_normalize_var(&x);
        while (!secp256k1_ge_set_xo_var(&R, &x, 0)) {
            secp256k1_fe_add_int(&x, 1);
            secp256k1_fe_normalize_var(&x);
            tries++;
            CHECK_T(tries < 100, "find point with x > n", tries);
        }
        secp256k1_fe_get_bytes(xbytes, &R.x);
        secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
        CHECK_T(over == 1 && !secp256k1_scalar_is_zero(&sigr), "R.x overflows n", 0);

        /* Note: ecdsa_verify applies bits2int (>> 1) to mbytes, so set mbytes = 2
         * so that bits2int(mbytes) == 1. */
        secp256k1_scalar_set_int(&sigs, 1);
        secp256k1_scalar_set_int(&m, 2);
        secp256k1_scalar_get_bytes(mbytes, &m);

        secp256k1_ge_neg(&P, &secp256k1_ge_const_g);
        secp256k1_gej_set_ge(&negG, &P);
        secp256k1_gej_add_ge_var(&Rj, &negG, &R, NULL); /* R - G */
        secp256k1_scalar_inverse_var(&rinv, &sigr);
        secp256k1_ecmult(&Pj, &Rj, &rinv, NULL); /* r^{-1} * (R - G) */
        secp256k1_ge_set_gej_var(&P, &Pj);
        secp256k1_pubkey_save(&pk, &P);
        secp256k1_ecdsa_signature_save(&sig2, &sigr, &sigs);

        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 1, "ecdsa_verify xr+n==X(R) branch", 0);
        mbytes[BK_L - 1] ^= 4;
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 0, "ecdsa_verify xr+n wrong msg", 0);

        /* Test the xr >= p - n guard in inversion-free ecdsa_verify:
         * (1) Valid signature with R.x >= p - n (r + n >= p) must still accept via xr == X(R).
         * (2) Forgery attempt with R = -G (X(R) = G.x), sigr = (p - n) + G.x (< n, >= p - n),
         *     sigs = 1, bits2int(m) = 1, P = sigr^{-1}*(R - G): u1*G + u2*P = R has
         *     X(R) = G.x == (sigr + n) mod p, so without the xr >= p - n guard it would
         *     falsely verify; with the guard it must reject. */
        {
            secp256k1_fe xhi = secp256k1_ecdsa_const_p_minus_order;
            secp256k1_fe xwrap;
            secp256k1_ge Rhi, Ptest, RnegG;
            int tries2 = 0;

            while (!secp256k1_ge_set_xo_var(&Rhi, &xhi, 0)) {
                secp256k1_fe_add_int(&xhi, 1);
                secp256k1_fe_normalize_var(&xhi);
                tries2++;
                CHECK_T(tries2 < 100, "find point with x >= p - n", tries2);
            }
            secp256k1_fe_get_bytes(xbytes, &Rhi.x);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0 && !secp256k1_scalar_is_zero(&sigr), "Rhi.x in [p-n, n)", 0);
            secp256k1_scalar_set_int(&m, 2);
            secp256k1_scalar_get_bytes(mbytes, &m);
            secp256k1_gej_add_ge_var(&Rj, &negG, &Rhi, NULL);
            secp256k1_scalar_inverse_var(&rinv, &sigr);
            secp256k1_ecmult(&Pj, &Rj, &rinv, NULL);
            secp256k1_ge_set_gej_var(&Ptest, &Pj);
            secp256k1_pubkey_save(&pk, &Ptest);
            secp256k1_ecdsa_signature_save(&sig2, &sigr, &sigs);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 1, "ecdsa_verify valid r >= p-n accepts", 0);
            mbytes[BK_L - 1] ^= 4;
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 0, "ecdsa_verify valid r >= p-n wrong msg rejects", 0);

            /* (2) Wrap-mod-p forgery guard test: sigr = (p - n) + G.x, R = -G. */
            secp256k1_ge_neg(&RnegG, &secp256k1_ge_const_g);
            xwrap = secp256k1_ecdsa_const_p_minus_order;
            secp256k1_fe_add(&xwrap, &RnegG.x);
            secp256k1_fe_normalize_var(&xwrap);
            secp256k1_fe_get_bytes(xbytes, &xwrap);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0 && !secp256k1_scalar_is_zero(&sigr), "(p-n)+G.x < n", 0);
            secp256k1_scalar_set_int(&m, 2);
            secp256k1_scalar_get_bytes(mbytes, &m);
            secp256k1_gej_add_ge_var(&Rj, &negG, &RnegG, NULL); /* -2*G */
            secp256k1_scalar_inverse_var(&rinv, &sigr);
            secp256k1_ecmult(&Pj, &Rj, &rinv, NULL); /* sigr^{-1} * (-G - G) */
            secp256k1_ge_set_gej_var(&Ptest, &Pj);
            secp256k1_pubkey_save(&pk, &Ptest);
            secp256k1_ecdsa_signature_save(&sig2, &sigr, &sigs);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, mbytes, &pk) == 0, "ecdsa_verify wrap-mod-p forgery rejected", 0);
        }
    }

    /* Zeroed pubkey passed to ecdsa_verify triggers illegal_callback and returns 0. */
    {
        BK_PUBKEY pk_zero;
        int ecount = 0;
        memset(&pk_zero, 0, sizeof(pk_zero));
        BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, msg, &pk_zero) == 0 && ecount == 1, "ecdsa_verify zero pk illegal", 0);
        BK_FN(context_set_illegal_callback)(ctx, NULL, NULL);
    }

    /* Independent Python-generated Known-Answer Tests (SEC1 bits2int + RFC 6979 HMAC-SHA256 + low-S ECDSA). */
    {
#if BK_CURVE == 383
        static const unsigned char kat_sk[48] = {
            0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc,
            0xcd, 0xde, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x21, 0x32, 0x43, 0x54,
            0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x20
        };
        static const unsigned char kat_msg[48] = {
            0x85, 0x25, 0x43, 0x63, 0x81, 0xa1, 0xbf, 0xdf, 0xfd, 0x1d, 0x3b, 0x5b,
            0x79, 0x99, 0xb7, 0xd7, 0xf5, 0x15, 0x33, 0x53, 0x71, 0x91, 0xaf, 0xcf,
            0xed, 0x0d, 0x2b, 0x4b, 0x69, 0x89, 0xa7, 0xc7, 0xe5, 0x05, 0x23, 0x43,
            0x61, 0x81, 0x9f, 0xbf, 0xdd, 0xfd, 0x1b, 0x3b, 0x59, 0x79, 0x97, 0xb7
        };
        static const unsigned char kat_extra[32] = {
            0x03, 0x0e, 0x19, 0x24, 0x2f, 0x3a, 0x45, 0x50, 0x5b, 0x66, 0x71, 0x7c,
            0x87, 0x92, 0x9d, 0xa8, 0xb3, 0xbe, 0xc9, 0xd4, 0xdf, 0xea, 0xf5, 0x00,
            0x0b, 0x16, 0x21, 0x2c, 0x37, 0x42, 0x4d, 0x58
        };
        static const unsigned char kat_pk_comp[48] = {
            0x39, 0xbd, 0xf1, 0x96, 0xa0, 0x90, 0xc3, 0x11, 0x4b, 0xd8, 0x0d, 0xca,
            0x94, 0x31, 0x53, 0x07, 0x7c, 0xd8, 0x0c, 0xe9, 0x48, 0x90, 0xda, 0x84,
            0xb9, 0x15, 0x0c, 0xf8, 0x36, 0xe7, 0xb5, 0x26, 0x7d, 0x87, 0x38, 0x52,
            0x44, 0x88, 0xaf, 0x6e, 0xa0, 0xe0, 0x4b, 0xd8, 0xb1, 0x80, 0x5c, 0x28
        };
        static const unsigned char kat_nonce0[48] = {
            0x3a, 0x2d, 0xd6, 0xb3, 0xbb, 0x93, 0x27, 0x2e, 0x77, 0xad, 0xb4, 0x8e,
            0xa2, 0xa0, 0x55, 0x2b, 0x54, 0x85, 0x03, 0x36, 0xe4, 0xfe, 0x78, 0x78,
            0x25, 0x62, 0xfe, 0xa4, 0x22, 0x34, 0x0a, 0x18, 0xd1, 0x06, 0xef, 0x66,
            0xdd, 0xaf, 0xe7, 0x08, 0xa1, 0xf0, 0x65, 0xe7, 0x57, 0xd6, 0xe2, 0x38
        };
        static const unsigned char kat_sig0[96] = {
            0x2f, 0x97, 0xf0, 0xcd, 0x9b, 0x7d, 0x6e, 0x02, 0xa7, 0x63, 0x33, 0xcb,
            0xf7, 0x22, 0x6a, 0x61, 0xd4, 0x38, 0x92, 0x62, 0xe4, 0xab, 0xab, 0xd7,
            0x0d, 0x62, 0x5d, 0x38, 0x15, 0x5f, 0xca, 0x61, 0x27, 0x83, 0x39, 0x46,
            0xce, 0xda, 0x1f, 0x8b, 0xee, 0x4a, 0xaf, 0xc7, 0xf1, 0xde, 0x07, 0x6c,
            0x2d, 0xa4, 0xa3, 0x30, 0xa3, 0xd4, 0xde, 0xf9, 0xff, 0xe3, 0x34, 0x9a,
            0x7c, 0x90, 0x97, 0xbd, 0x7d, 0x2a, 0xf5, 0xa9, 0x42, 0xc1, 0xca, 0x17,
            0x78, 0xdd, 0x6f, 0xf9, 0x3e, 0xd8, 0x6e, 0xcd, 0x33, 0x90, 0x3e, 0x73,
            0x25, 0xd2, 0xb9, 0x88, 0x0d, 0xee, 0xcd, 0xf5, 0x87, 0xe5, 0x05, 0x66
        };
        static const unsigned char kat_sig1[96] = {
            0x0b, 0xca, 0xe8, 0x15, 0x45, 0x3e, 0xea, 0xa7, 0xbd, 0x82, 0x48, 0xee,
            0x4a, 0x6f, 0x4c, 0xdf, 0xc4, 0x21, 0xb5, 0x35, 0xec, 0x4d, 0x67, 0x7b,
            0xda, 0x6a, 0x1a, 0xa6, 0x3b, 0x63, 0xb5, 0x5d, 0x39, 0x77, 0x95, 0x52,
            0x7a, 0x9b, 0xd8, 0xc7, 0x7c, 0xf9, 0x0d, 0x88, 0x44, 0x66, 0xce, 0x94,
            0x2e, 0x96, 0x48, 0xd0, 0x23, 0x38, 0xb7, 0x48, 0xbc, 0x18, 0xb7, 0x3f,
            0xff, 0xae, 0x54, 0xbc, 0xd1, 0x0d, 0x04, 0x16, 0x26, 0x22, 0xfd, 0x00,
            0x04, 0x44, 0xcd, 0xf8, 0x7c, 0x65, 0x7c, 0x51, 0x28, 0x8e, 0x6e, 0x98,
            0xb7, 0xd8, 0x10, 0xdf, 0x99, 0xd1, 0xfd, 0x5b, 0xec, 0xc9, 0x5d, 0xe2
        };
#else
        static const unsigned char kat_sk[64] = {
            0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc,
            0xcd, 0xde, 0xef, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x21, 0x32, 0x43, 0x54,
            0x65, 0x76, 0x87, 0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f, 0x20,
            0x31, 0x42, 0x53, 0x64, 0x75, 0x86, 0x97, 0xa8, 0xb9, 0xca, 0xdb, 0xec,
            0xfd, 0x0e, 0x1f, 0x30
        };
        static const unsigned char kat_msg[64] = {
            0x85, 0x25, 0x43, 0x63, 0x81, 0xa1, 0xbf, 0xdf, 0xfd, 0x1d, 0x3b, 0x5b,
            0x79, 0x99, 0xb7, 0xd7, 0xf5, 0x15, 0x33, 0x53, 0x71, 0x91, 0xaf, 0xcf,
            0xed, 0x0d, 0x2b, 0x4b, 0x69, 0x89, 0xa7, 0xc7, 0xe5, 0x05, 0x23, 0x43,
            0x61, 0x81, 0x9f, 0xbf, 0xdd, 0xfd, 0x1b, 0x3b, 0x59, 0x79, 0x97, 0xb7,
            0xd5, 0xf5, 0x13, 0x33, 0x51, 0x71, 0x8f, 0xaf, 0xcd, 0xed, 0x0b, 0x2b,
            0x49, 0x69, 0x87, 0xa7
        };
        static const unsigned char kat_extra[32] = {
            0x03, 0x0e, 0x19, 0x24, 0x2f, 0x3a, 0x45, 0x50, 0x5b, 0x66, 0x71, 0x7c,
            0x87, 0x92, 0x9d, 0xa8, 0xb3, 0xbe, 0xc9, 0xd4, 0xdf, 0xea, 0xf5, 0x00,
            0x0b, 0x16, 0x21, 0x2c, 0x37, 0x42, 0x4d, 0x58
        };
        static const unsigned char kat_pk_comp[64] = {
            0x1f, 0x3c, 0xab, 0x25, 0x27, 0x6a, 0xca, 0x33, 0xa9, 0xe9, 0x45, 0x4e,
            0x70, 0x72, 0x5e, 0xc0, 0xcb, 0x5f, 0x54, 0x6c, 0x39, 0x90, 0x72, 0x97,
            0xd9, 0xb4, 0x4c, 0x85, 0x88, 0xf2, 0x27, 0xbf, 0xd0, 0x78, 0xdb, 0x1a,
            0x56, 0x98, 0x1c, 0xed, 0x63, 0x84, 0xd2, 0x5e, 0x42, 0xb8, 0x2b, 0xb8,
            0xca, 0x78, 0xd4, 0x91, 0x12, 0x09, 0x81, 0xb2, 0xaa, 0x18, 0xd3, 0x78,
            0x1b, 0xb7, 0x1e, 0x89
        };
        static const unsigned char kat_nonce0[64] = {
            0x72, 0x53, 0x96, 0x4a, 0x6e, 0x7e, 0xa4, 0x8a, 0x26, 0x07, 0x66, 0xba,
            0x15, 0xc5, 0x7a, 0x0e, 0x71, 0x6c, 0xb2, 0x05, 0xaa, 0x91, 0x58, 0x5c,
            0xfd, 0x04, 0x91, 0x76, 0x0d, 0x18, 0x6c, 0xfa, 0x26, 0x43, 0x4e, 0xb7,
            0x2d, 0xaf, 0x1f, 0x85, 0x2e, 0x96, 0xd3, 0x2e, 0x5e, 0xa5, 0x58, 0xce,
            0x2d, 0x16, 0xf7, 0x68, 0x81, 0x69, 0xe0, 0xcc, 0x76, 0x8a, 0x80, 0x69,
            0x49, 0xef, 0xac, 0x65
        };
        static const unsigned char kat_sig0[128] = {
            0x1b, 0x52, 0x9c, 0xdc, 0xc0, 0x0e, 0xc5, 0x62, 0xb8, 0x0c, 0x7a, 0x8a,
            0xad, 0x10, 0x3c, 0xc5, 0x35, 0x51, 0x93, 0xa5, 0x93, 0x5a, 0x69, 0xa5,
            0x85, 0x2c, 0xcb, 0xf3, 0xa9, 0x2e, 0x0f, 0x1f, 0x55, 0x33, 0xff, 0x17,
            0x52, 0x93, 0x78, 0xbc, 0x6f, 0xc8, 0xe6, 0xdd, 0xc7, 0x58, 0x08, 0x05,
            0xaa, 0x57, 0x55, 0xaf, 0x5d, 0xcd, 0x86, 0xea, 0x94, 0xd9, 0x66, 0xc6,
            0x97, 0x2d, 0x51, 0x47, 0x19, 0x23, 0xe1, 0xe1, 0x92, 0x6d, 0x96, 0x61,
            0xe6, 0x89, 0x82, 0x2f, 0xcf, 0x07, 0x1d, 0xeb, 0xb6, 0x2d, 0x6c, 0xf3,
            0xa7, 0x2d, 0x3f, 0x2d, 0xf9, 0xbb, 0x50, 0xe4, 0x21, 0x1b, 0x63, 0xf2,
            0x40, 0x22, 0x4d, 0xd8, 0xe1, 0x51, 0xa2, 0xd1, 0x47, 0x56, 0x4c, 0x89,
            0x1b, 0x8b, 0x86, 0x08, 0x0b, 0x4b, 0x2b, 0xea, 0x7e, 0x47, 0x05, 0x0b,
            0x9f, 0x02, 0x77, 0xfb, 0xdb, 0xbd, 0x75, 0xbd
        };
        static const unsigned char kat_sig1[128] = {
            0x0c, 0xb2, 0xa6, 0xc1, 0x64, 0x6b, 0xf1, 0xb9, 0xe0, 0x3a, 0x8a, 0xe3,
            0x3b, 0x81, 0xfb, 0x98, 0xbc, 0xd7, 0x20, 0xa1, 0xc1, 0xe2, 0x6a, 0x97,
            0x7e, 0x8a, 0xf9, 0x70, 0x23, 0x18, 0xc4, 0x3a, 0xa8, 0xc1, 0x85, 0x60,
            0x9d, 0x5f, 0x92, 0xaa, 0x58, 0xae, 0x07, 0x2b, 0xe7, 0xc0, 0x4f, 0x53,
            0x4e, 0xae, 0xdc, 0x4f, 0xcd, 0xda, 0xc2, 0xd6, 0x26, 0xfe, 0xef, 0x87,
            0x77, 0x87, 0xbf, 0xcb, 0x16, 0x58, 0xa5, 0x94, 0x7e, 0x9d, 0x5a, 0x0b,
            0xa0, 0xe9, 0x4c, 0x1c, 0x93, 0x85, 0x38, 0xe4, 0x2c, 0x21, 0xa7, 0xe6,
            0x36, 0x68, 0xe6, 0x6e, 0x27, 0x76, 0xbe, 0x4b, 0x7a, 0x49, 0xb8, 0x92,
            0xcf, 0xda, 0xd4, 0x92, 0x4e, 0x07, 0xe4, 0xae, 0x27, 0xd5, 0xb0, 0x71,
            0x40, 0x2e, 0xe7, 0x22, 0xd8, 0xf4, 0xdf, 0x80, 0x9c, 0xf9, 0x5a, 0x36,
            0xe7, 0x2a, 0xe8, 0xc8, 0xc8, 0xb5, 0xee, 0xdb
        };
#endif
        unsigned char pk_out[BK_L], nonce_out[BK_L];
        size_t pk_len = sizeof(pk_out);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, kat_sk) == 1, "kat pubkey_create", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, pk_out, &pk_len, &pk, BK_EC_COMPRESSED) == 1 && pk_len == BK_L, "kat pubkey ser", 0);
        CHECK_T(memcmp(pk_out, kat_pk_comp, BK_L) == 0, "kat pubkey exact", 0);
        CHECK_T(BK_FN(nonce_function_rfc6979)(nonce_out, kat_msg, kat_sk, NULL, NULL, 0) == 1, "kat rfc6979 nonce", 0);
        CHECK_T(memcmp(nonce_out, kat_nonce0, BK_L) == 0, "kat rfc6979 nonce exact", 0);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, kat_msg, kat_sk, NULL, NULL) == 1, "kat ecdsa_sign 0", 0);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "kat ser 0", 0);
        CHECK_T(memcmp(compact, kat_sig0, 2 * BK_L) == 0, "kat ecdsa_sig0 exact", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig, kat_msg, &pk) == 1, "kat verify 0", 0);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig2, kat_msg, kat_sk, NULL, kat_extra) == 1, "kat ecdsa_sign 1", 0);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig2) == 1, "kat ser 1", 0);
        CHECK_T(memcmp(compact2, kat_sig1, 2 * BK_L) == 0, "kat ecdsa_sig1 exact", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig2, kat_msg, &pk) == 1, "kat verify 1", 0);
    }

    BK_FN(context_destroy)(ctx);
}

#ifdef ENABLE_MODULE_EXTRAKEYS
static void test_extrakeys_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sk[BK_L], sk_out[BK_L], sk_tw[BK_L], tweak[BK_L], zero[BK_L], order[BK_L];
    BK_KEYPAIR kp, kp_zero;
    BK_PUBKEY pk, pk_expected;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);

    memset(zero, 0, sizeof(zero));
    memset(&kp_zero, 0, sizeof(kp_zero));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }
    for (i = 0; i < BK_L; i++) {
        sk[i] = (unsigned char)(i * 31 + 5);
        tweak[i] = (unsigned char)(i * 13 + 7);
    }
    sk[0] &= 0x3f;
    tweak[0] &= 0x3f;

    /* Invalid secret keys fail and zero entire keypair. */
    memset(&kp, 0xaa, sizeof(kp));
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, zero) == 0, "keypair_create zero fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_create zero clears", 0);
    memset(&kp, 0xaa, sizeof(kp));
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, order) == 0, "keypair_create n fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_create n clears", 0);

    /* Static context rejected via illegal_callback. */
    ecount = 0;
    CHECK_T(BK_FN(keypair_create)(&static_copy, &kp, sk) == 0 && ecount == 1, "keypair_create static illegal", 0);

    /* Valid create + sec + pub. */
    ecount = 0;
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "keypair_create valid", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1, "keypair_sec", 0);
    CHECK_T(memcmp(sk_out, sk, BK_L) == 0, "keypair_sec eq", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "keypair_pub", 0);
    CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk_expected, sk) == 1, "ec_pubkey_create", 0);
    CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_expected) == 0, "keypair_pub eq", 0);

    /* keypair_tweak_add matches ec_seckey_tweak_add and ec_pubkey_tweak_add. */
    memcpy(sk_tw, sk, BK_L);
    CHECK_T(BK_FN(ec_seckey_tweak_add)(ctx, sk_tw, tweak) == 1, "ref seckey tweak", 0);
    CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk_expected, tweak) == 1, "ref pubkey tweak", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, tweak) == 1, "keypair_tweak_add", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1 && memcmp(sk_out, sk_tw, BK_L) == 0, "tweaked kp sec eq", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1 && BK_FN(ec_pubkey_cmp)(ctx, &pk, &pk_expected) == 0, "tweaked kp pub eq", 0);

    /* Tweak by zero is identity. */
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, zero) == 1, "keypair_tweak_add 0", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, &kp) == 1 && memcmp(sk_out, sk_tw, BK_L) == 0, "tweaked 0 sec eq", 0);

    /* Tweak by -sk_tw fails and zeroes keypair. */
    memcpy(tweak, sk_tw, BK_L);
    CHECK_T(BK_FN(ec_seckey_negate)(ctx, tweak) == 1, "negate sk_tw", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, tweak) == 0, "keypair_tweak_add -sk fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_tweak_add -sk clears", 0);

    /* Tweak by n fails and zeroes keypair. */
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, sk) == 1, "keypair recreate", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, order) == 0, "keypair_tweak_add n fails", 0);
    CHECK_T(memcmp(&kp, &kp_zero, sizeof(kp)) == 0, "keypair_tweak_add n clears", 0);

    /* Tweak on zeroed keypair triggers illegal_callback. */
    ecount = 0;
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp_zero, zero) == 0 && ecount == 1, "tweak zero kp illegal", 0);
    CHECK_T(BK_FN(keypair_create)(ctx, NULL, sk) == 0 && ecount == 2, "null kp_create kp", 0);
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, NULL) == 0 && ecount == 3, "null kp_create sk", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, NULL, &kp) == 0 && ecount == 4, "null kp_sec out", 0);
    CHECK_T(BK_FN(keypair_sec)(ctx, sk_out, NULL) == 0 && ecount == 5, "null kp_sec kp", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, NULL, &kp) == 0 && ecount == 6, "null kp_pub out", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, NULL) == 0 && ecount == 7, "null kp_pub kp", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, NULL, zero) == 0 && ecount == 8, "null kp_tweak kp", 0);
    CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, NULL) == 0 && ecount == 9, "null kp_tweak tw", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_SCHNORRSIG
static int test_schnorr_nonce_fail(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)nonce; (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    return 0;
}

static int test_schnorr_nonce_zero(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    memset(nonce, 0, BK_L);
    return 1;
}

static int test_schnorr_nonce_fixed(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    const unsigned char *val = (const unsigned char *)data;
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen;
    memcpy(nonce, val, BK_L);
    return 1;
}

static int test_schnorr_nonce_overflow(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    (void)msg; (void)msglen; (void)key; (void)pk; (void)algo; (void)algolen; (void)data;
    memset(nonce, 0xff, BK_L);
    return 1;
}

/* Distinct function pointer forwarding to the public bk*_nonce_function_bkschnorr
 * so sign_internal exercises the external noncefp path rather than its fast check. */
static int test_schnorr_nonce_forward(
    unsigned char *nonce, const unsigned char *msg, size_t msglen,
    const unsigned char *key, const unsigned char *pk,
    const unsigned char *algo, size_t algolen, void *data
) {
    return BK_FN(nonce_function_bkschnorr)(nonce, msg, msglen, key, pk, algo, algolen, data);
}

static void test_schnorrsig_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sig[2 * BK_L], sig2[2 * BK_L], zero_sig[2 * BK_L];
    unsigned char pk_ser[BK_L], fixed_k[BK_L], seed[32];
    BK_KEYPAIR kp, kp_zero;
    BK_PUBKEY pk, pk_zero;
    BK_SCHNORRSIG_EXTRAPARAMS ep = { BK_SCHNORRSIG_EXTRAPARAMS_MAGIC_INIT, NULL, NULL };
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);
    memset(zero_sig, 0, sizeof(zero_sig));
    memset(&kp_zero, 0, sizeof(kp_zero));
    memset(&pk_zero, 0, sizeof(pk_zero));

    /* Vector assumptions used by targeted checks below. */
    {
        unsigned char zero32[32] = { 0 };
        CHECK_T(TD_SIGN_COUNT >= 2, "td_sign has >= 2 vectors", 0);
        CHECK_T(memcmp(td_sign[0].aux, zero32, 32) == 0, "td_sign[0] has all-zero aux", 0);
        CHECK_T(td_sign[1].msglen == 32, "td_sign[1] has 32-byte msg", 0);
    }

    /* Official bip-bk-schnorr signing vectors from bk/vectors/test-vectors.csv:
     * byte-for-byte match for pubkey, sign32, sign_custom (including empty/1B/100B
     * messages and NULL aux_rand == all-zero aux_rand). */
    for (i = 0; i < TD_SIGN_COUNT; i++) {
        const unsigned char *m = td_sign[i].msglen ? (td_sign_msgs + td_sign[i].msgoff) : NULL;
        size_t pk_len = sizeof(pk_ser);
        CHECK_T(BK_FN(keypair_create)(ctx, &kp, td_sign[i].sk) == 1, "bip sign kp_create", i);
        CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "bip sign kp_pub", i);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, pk_ser, &pk_len, &pk, BK_EC_COMPRESSED) == 1 && pk_len == BK_L, "bip sign pk ser", i);
        CHECK_T(memcmp(pk_ser, td_sign[i].pk, BK_L) == 0, "bip sign pk exact", i);

        ep.noncefp = NULL;
        ep.ndata = (void *)td_sign[i].aux;
        CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, m, td_sign[i].msglen, &kp, &ep) == 1, "bip sign_custom", i);
        CHECK_T(memcmp(sig, td_sign[i].sig, 2 * BK_L) == 0, "bip sign_custom exact", i);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, m, td_sign[i].msglen, &pk) == 1, "bip sign verify", i);

        if (td_sign[i].msglen == 32) {
            CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig2, m, &kp, td_sign[i].aux) == 1, "bip sign32", i);
            CHECK_T(memcmp(sig2, td_sign[i].sig, 2 * BK_L) == 0, "bip sign32 exact", i);
        }
        /* Vector 0 has all-zero aux_rand: NULL aux_rand / NULL extraparams must match identically. */
        if (i == 0) {
            CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig2, m, &kp, NULL) == 1, "bip sign32 NULL aux", i);
            CHECK_T(memcmp(sig2, td_sign[i].sig, 2 * BK_L) == 0, "bip sign32 NULL aux exact", i);
            CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig2, m, td_sign[i].msglen, &kp, NULL) == 1, "bip sign_custom NULL ep", i);
            CHECK_T(memcmp(sig2, td_sign[i].sig, 2 * BK_L) == 0, "bip sign_custom NULL ep exact", i);
        }
    }

    /* Sign with a tweaked keypair (covering odd/even y) and verify with tweaked pubkey. */
    {
        unsigned char tweak[BK_L];
        unsigned char msg32[32];
        for (i = 0; i < BK_L; i++) tweak[i] = (unsigned char)(i * 7 + 3);
        tweak[0] &= 0x3f;
        for (i = 0; i < 32; i++) msg32[i] = (unsigned char)(i + 9);
        CHECK_T(BK_FN(keypair_create)(ctx, &kp, td_sign[1].sk) == 1, "tweak sign kp", 0);
        CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "tweak sign pk", 0);
        CHECK_T(BK_FN(keypair_tweak_add)(ctx, &kp, tweak) == 1, "tweak sign kp_tweak", 0);
        CHECK_T(BK_FN(ec_pubkey_tweak_add)(ctx, &pk, tweak) == 1, "tweak sign pk_tweak", 0);
        CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, msg32, &kp, NULL) == 1, "tweak sign32", 0);
        CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, msg32, 32, &pk) == 1, "tweak verify", 0);
        /* Context randomization preserves deterministic signature. */
        for (i = 0; i < 32; i++) seed[i] = (unsigned char)(i * 17 + 1);
        CHECK_T(BK_FN(context_randomize)(ctx, seed) == 1, "schnorr randomize", 0);
        CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig2, msg32, &kp, NULL) == 1, "schnorr sign post-rand", 0);
        CHECK_T(memcmp(sig, sig2, 2 * BK_L) == 0, "schnorr sign deterministic post-rand", 0);
    }

    /* Custom noncefp: fail, zero nonce, exact-n nonce (0 mod n), overflowing 0xff..ff
     * nonce (full multi-subtraction reduction), fixed nonce, and forwarding wrapper. */
    CHECK_T(BK_FN(keypair_create)(ctx, &kp, td_sign[1].sk) == 1, "custom nonce kp", 0);
    CHECK_T(BK_FN(keypair_pub)(ctx, &pk, &kp) == 1, "custom nonce pk", 0);
    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_fail;
    ep.ndata = NULL;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp fail", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp fail clears sig", 0);

    memset(sig, 0xaa, sizeof(sig));
    ep.noncefp = test_schnorr_nonce_zero;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp zero", 0);
    CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp zero clears sig", 0);

    /* Exact n: reduces to 0 mod n -> sign must fail and zero sig. */
    {
        unsigned char order[BK_L];
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
        memset(sig, 0xaa, sizeof(sig));
        ep.noncefp = test_schnorr_nonce_fixed;
        ep.ndata = order;
        CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 0, "noncefp exact n fails", 0);
        CHECK_T(memcmp(sig, zero_sig, sizeof(sig)) == 0, "noncefp exact n clears sig", 0);
    }

    /* Overflowing 0xff..ff nonce (8*L-bit input >= 2*n): reduces mod n to valid k != 0. */
    ep.noncefp = test_schnorr_nonce_overflow;
    ep.ndata = NULL;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 1, "noncefp overflow ok", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 1, "noncefp overflow verify", 0);

    /* Public bk*_nonce_function_bkschnorr forwarded via distinct pointer matches internal path. */
    ep.noncefp = test_schnorr_nonce_forward;
    ep.ndata = (void *)td_sign[1].aux;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 1, "noncefp forward ok", 0);
    CHECK_T(memcmp(sig, td_sign[1].sig, 2 * BK_L) == 0, "noncefp forward exact", 0);

    memset(fixed_k, 0, sizeof(fixed_k));
    fixed_k[BK_L - 1] = 19;
    ep.noncefp = test_schnorr_nonce_fixed;
    ep.ndata = fixed_k;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &kp, &ep) == 1, "noncefp fixed", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 1, "noncefp fixed verify", 0);

    /* Verify rejects s == 0xff..ff (td_bip row 13 already covers s == n). */
    memcpy(sig2, td_sign[1].sig, 2 * BK_L);
    memset(sig2 + BK_L, 0xff, BK_L);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig2, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 0, "verify rejects s=0xff..ff", 0);

    /* Direct nonce_function_bkschnorr argument & bit-flip checks. */
    {
        unsigned char nbase[BK_L], nout[BK_L];
        unsigned char m[32], k[BK_L], p[BK_L], a[32], algo_buf[16];
        static const unsigned char algo[] = BK_NAME "/nonce";
        size_t alen = sizeof(algo) - 1;

        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, NULL, alen, NULL) == 0, "noncefn null algo", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, 0, NULL) == 0, "noncefn empty algo", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, 256, NULL) == 0, "noncefn algolen>255", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 1, td_sign[0].sk, td_sign[0].pk, algo, alen, NULL) == 0, "noncefn null msg nonzero", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(NULL, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, alen, NULL) == 0, "noncefn null out", 0);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, NULL, 0, td_sign[0].sk, td_sign[0].pk, algo, alen, NULL) == 1, "noncefn valid empty", 0);

        memcpy(m, td_sign_msgs + td_sign[1].msgoff, 32);
        memcpy(k, td_sign[1].sk, BK_L);
        memcpy(p, td_sign[1].pk, BK_L);
        memcpy(a, td_sign[1].aux, 32);
        memcpy(algo_buf, algo, alen);
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nbase, m, 32, k, p, algo_buf, alen, a) == 1, "noncefn base", 0);

        m[15] ^= 0x04;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip msg", 0);
        m[15] ^= 0x04;

        k[BK_L - 1] ^= 0x01;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip key", 0);
        k[BK_L - 1] ^= 0x01;

        p[0] ^= 0x80;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip pk", 0);
        p[0] ^= 0x80;

        algo_buf[alen - 1] ^= 0x01;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip algo", 0);
        algo_buf[alen - 1] ^= 0x01;

        a[0] ^= 0x01;
        CHECK_T(BK_FN(nonce_function_bkschnorr)(nout, m, 32, k, p, algo_buf, alen, a) == 1 && memcmp(nout, nbase, BK_L) != 0, "noncefn flip aux", 0);
    }

    /* Deterministic pseudo-random loop: sign, verify, tamper R/s/msg/pk, and assert
     * both even and odd y parities are exercised for both pubkey and R. */
    {
        int seen_pk_parity = 0, seen_r_parity = 0;
        unsigned char rsk[BK_L], rmsg[32], raux[32], rpk_ser[BK_L];
        BK_KEYPAIR rkp;
        BK_PUBKEY rpk, rpk_bad;
        for (i = 0; i < 16; i++) {
            size_t j, rpk_len = sizeof(rpk_ser);
            for (j = 0; j < BK_L; j++) rsk[j] = (unsigned char)((i + 1) * 43 + j * 19);
            rsk[0] &= 0x3f;
            for (j = 0; j < 32; j++) {
                rmsg[j] = (unsigned char)((i + 3) * 29 + j * 7);
                raux[j] = (unsigned char)((i + 5) * 17 + j * 13);
            }
            CHECK_T(BK_FN(keypair_create)(ctx, &rkp, rsk) == 1, "rand loop kp", i);
            CHECK_T(BK_FN(keypair_pub)(ctx, &rpk, &rkp) == 1, "rand loop pk", i);
            CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, rpk_ser, &rpk_len, &rpk, BK_EC_COMPRESSED) == 1, "rand loop ser", i);
            seen_pk_parity |= (rpk_ser[0] & 0x80) ? 2 : 1;

            CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, rmsg, &rkp, raux) == 1, "rand loop sign", i);
            seen_r_parity |= (sig[0] & 0x80) ? 2 : 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, rmsg, 32, &rpk) == 1, "rand loop verify", i);

            /* Tamper R parity bit -> must fail. */
            memcpy(sig2, sig, 2 * BK_L);
            sig2[0] ^= 0x80;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig2, rmsg, 32, &rpk) == 0, "rand loop bad R parity", i);

            /* Tamper s -> must fail. */
            memcpy(sig2, sig, 2 * BK_L);
            sig2[2 * BK_L - 1] ^= 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig2, rmsg, 32, &rpk) == 0, "rand loop bad s", i);

            /* Tamper msg -> must fail. */
            rmsg[i % 32] ^= 1;
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, rmsg, 32, &rpk) == 0, "rand loop bad msg", i);
            rmsg[i % 32] ^= 1;

            /* Tamper pubkey (negate -> flipped y parity) -> must fail. */
            rpk_bad = rpk;
            CHECK_T(BK_FN(ec_pubkey_negate)(ctx, &rpk_bad) == 1, "rand loop neg pk", i);
            CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, rmsg, 32, &rpk_bad) == 0, "rand loop bad pk", i);
        }
        CHECK_T(seen_pk_parity == 3, "rand loop hit both pk y parities", seen_pk_parity);
        CHECK_T(seen_r_parity == 3, "rand loop hit both R y parities", seen_r_parity);
    }

    /* Custom SHA256 compression callback is honored in both sign and verify. */
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_counting_compression);
    test_sha256_count = 0;
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, &kp, td_sign[1].aux) == 1, "custom sha256 sign32", 0);
    CHECK_T(test_sha256_count > 0 && memcmp(sig, td_sign[1].sig, 2 * BK_L) == 0, "custom sha256 sign32 used & exact", 0);
    test_sha256_count = 0;
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, sig, td_sign_msgs + td_sign[1].msgoff, 32, &pk) == 1, "custom sha256 verify", 0);
    CHECK_T(test_sha256_count > 0, "custom sha256 verify used", 0);
    BK_FN(context_set_sha256_compression)(ctx, NULL);

    /* Direct check of bk_schnorr_verify_2d cold fallback (including e == 0 edge case). */
    {
        secp256k1_ge pk_ge, r_ge;
        secp256k1_scalar zero_e, s_val;
        secp256k1_pubkey_load(ctx, &pk_ge, &pk);
        secp256k1_scalar_set_int(&zero_e, 0);
        secp256k1_scalar_set_int(&s_val, 5);
        secp256k1_ecmult_gen_ge(&ctx->ecmult_gen_ctx, &r_ge, &s_val);
        secp256k1_fe_normalize_var(&r_ge.x);
        secp256k1_fe_normalize_var(&r_ge.y);
        CHECK_T(bk_schnorr_verify_2d(&r_ge, &pk_ge, &zero_e, &s_val) == 1, "verify_2d e==0 ok", 0);
        secp256k1_ge_neg(&r_ge, &r_ge);
        secp256k1_fe_normalize_var(&r_ge.y);
        CHECK_T(bk_schnorr_verify_2d(&r_ge, &pk_ge, &zero_e, &s_val) == 0, "verify_2d e==0 neg y fails", 0);
    }

    /* Illegal-argument callback coverage for sign32, sign_custom, verify. */
    ecount = 0;
    CHECK_T(BK_FN(schnorrsig_sign32)(&static_copy, sig, td_sign_msgs, &kp, NULL) == 0 && ecount == 1, "sign32 static illegal", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, NULL, td_sign_msgs, &kp, NULL) == 0 && ecount == 2, "sign32 null sig", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, NULL, &kp, NULL) == 0 && ecount == 3, "sign32 null msg32", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, td_sign_msgs, NULL, NULL) == 0 && ecount == 4, "sign32 null kp", 0);
    CHECK_T(BK_FN(schnorrsig_sign32)(ctx, sig, td_sign_msgs, &kp_zero, NULL) == 0 && ecount == 5, "sign32 zero kp", 0);
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, NULL, 1, &kp, NULL) == 0 && ecount == 6, "sign_custom null msg len 1", 0);
    ep.magic[0] ^= 1;
    CHECK_T(BK_FN(schnorrsig_sign_custom)(ctx, sig, NULL, 0, &kp, &ep) == 0 && ecount == 7, "sign_custom bad magic", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, NULL, NULL, 0, &pk) == 0 && ecount == 8, "verify null sig", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, td_sign[0].sig, NULL, 1, &pk) == 0 && ecount == 9, "verify null msg len 1", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, td_sign[0].sig, NULL, 0, NULL) == 0 && ecount == 10, "verify null pk", 0);
    CHECK_T(BK_FN(schnorrsig_verify)(ctx, td_sign[0].sig, NULL, 0, &pk_zero) == 0 && ecount == 11, "verify zero pk", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_ECDH
static int test_ecdh_hash_fail(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    (void)out; (void)x; (void)y; (void)data;
    return 0;
}

static int test_ecdh_hash_raw(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    int *calls = (int *)data;
    (*calls)++;
    memcpy(out, x, BK_L);
    memcpy(out + BK_L, y, BK_L);
    return 1;
}

static int test_ecdh_hash_forward(unsigned char *out, const unsigned char *x, const unsigned char *y, void *data) {
    return BK_FN(ecdh_hash_function_sha256)(out, x, y, data);
}

static void test_ecdh_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    int ecount = 0;
    unsigned char ska[BK_L], skb[BK_L], zero[BK_L], order[BK_L], over_sk[BK_L];
    unsigned char sec1[32], sec2[32], sec_ref[32], raw[2 * BK_L], uncomp[2 * BK_L + 1];
    BK_PUBKEY pka, pkb, pk_shared, pk_zero;
    int seen_y_parity = 0;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    CHECK_T(BK_FN(ecdh_hash_function_default) == BK_FN(ecdh_hash_function_sha256), "ecdh default == sha256", 0);

    memset(zero, 0, sizeof(zero));
    memset(over_sk, 0xff, sizeof(over_sk));
    memset(&pk_zero, 0, sizeof(pk_zero));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }

    /* Commutativity + exact match with SHA256(compressed(ska*pkb)) across 12 keypairs
     * covering both even and odd shared-point y parities. */
    for (i = 0; i < 12; i++) {
        unsigned char comp[BK_L];
        size_t len;
        secp256k1_sha256 sha;
        int j;
        for (j = 0; j < BK_L; j++) {
            ska[j] = (unsigned char)((i + 1) * 37 + j * 13);
            skb[j] = (unsigned char)((i + 2) * 53 + j * 17);
        }
        ska[0] &= 0x3f;
        skb[0] &= 0x3f;
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pka, ska) == 1, "ecdh pka", i);
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pkb, skb) == 1, "ecdh pkb", i);
        CHECK_T(BK_FN(ecdh)(ctx, sec1, &pkb, ska, NULL, NULL) == 1, "ecdh a*B", i);
        CHECK_T(BK_FN(ecdh)(ctx, sec2, &pka, skb, NULL, NULL) == 1, "ecdh b*A", i);
        CHECK_T(memcmp(sec1, sec2, 32) == 0, "ecdh commutative", i);

        pk_shared = pkb;
        CHECK_T(BK_FN(ec_pubkey_tweak_mul)(ctx, &pk_shared, ska) == 1, "ecdh ref mul", i);
        len = sizeof(comp);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, comp, &len, &pk_shared, BK_EC_COMPRESSED) == 1, "ecdh ref comp", i);
        seen_y_parity |= (comp[0] & 0x80) ? 2 : 1;
        secp256k1_sha256_initialize(&sha);
        secp256k1_sha256_write(secp256k1_get_hash_context(ctx), &sha, comp, BK_L);
        secp256k1_sha256_finalize(secp256k1_get_hash_context(ctx), &sha, sec_ref);
        CHECK_T(memcmp(sec1, sec_ref, 32) == 0, "ecdh == SHA256(comp)", i);
    }
    CHECK_T(seen_y_parity == 3, "ecdh hit both shared y parities", seen_y_parity);

    /* Forwarding wrapper and context_static both match default; custom raw hashfp matches uncompressed coords; fail hashfp returns 0. */
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, ska, test_ecdh_hash_forward, NULL) == 1, "ecdh forward", 0);
    CHECK_T(memcmp(sec1, sec2, 32) == 0, "ecdh forward eq", 0);
    CHECK_T(BK_FN(ecdh)(BK_FN(context_static), sec2, &pkb, ska, NULL, NULL) == 1, "ecdh static ctx", 0);
    CHECK_T(memcmp(sec1, sec2, 32) == 0, "ecdh static ctx eq", 0);
    {
        int calls = 0;
        size_t ulen = sizeof(uncomp);
        CHECK_T(BK_FN(ecdh)(ctx, raw, &pkb, ska, test_ecdh_hash_raw, &calls) == 1 && calls == 1, "ecdh raw", 0);
        CHECK_T(BK_FN(ec_pubkey_serialize)(ctx, uncomp, &ulen, &pk_shared, BK_EC_UNCOMPRESSED) == 1, "ecdh uncomp", 0);
        CHECK_T(memcmp(raw, uncomp + 1, 2 * BK_L) == 0, "ecdh raw x||y exact", 0);
    }
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, ska, test_ecdh_hash_fail, NULL) == 0, "ecdh hashfp fail", 0);

    /* Custom SHA256 compression callback is honored by default ecdh. */
    BK_FN(context_set_sha256_compression)(ctx, test_sha256_counting_compression);
    test_sha256_count = 0;
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, ska, NULL, NULL) == 1, "ecdh custom sha256", 0);
    CHECK_T(test_sha256_count > 0 && memcmp(sec1, sec2, 32) == 0, "ecdh custom sha256 used & exact", 0);
    BK_FN(context_set_sha256_compression)(ctx, NULL);

    /* Invalid scalars (0, n, 0xff..ff) return 0. */
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, zero, NULL, NULL) == 0, "ecdh sk=0 fails", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, order, NULL, NULL) == 0, "ecdh sk=n fails", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, over_sk, NULL, NULL) == 0, "ecdh sk=0xff fails", 0);

    /* Illegal-argument callback checks. */
    ecount = 0;
    CHECK_T(BK_FN(ecdh)(ctx, NULL, &pkb, ska, NULL, NULL) == 0 && ecount == 1, "ecdh null out", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, NULL, ska, NULL, NULL) == 0 && ecount == 2, "ecdh null pk", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pkb, NULL, NULL, NULL) == 0 && ecount == 3, "ecdh null sk", 0);
    CHECK_T(BK_FN(ecdh)(ctx, sec2, &pk_zero, ska, NULL, NULL) == 0 && ecount == 4, "ecdh zero pk", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

#ifdef ENABLE_MODULE_RECOVERY
static void test_recovery_api(void) {
    BK_CONTEXT *ctx = BK_FN(context_create)(BK_FLAGS_TYPE_CONTEXT);
    BK_CONTEXT static_copy = *BK_FN(context_static);
    int ecount = 0;
    unsigned char sk[BK_L], msg[BK_L], zero[BK_L], order[BK_L];
    unsigned char compact[2 * BK_L], compact2[2 * BK_L];
    BK_PUBKEY pk, rec_pk, pk_zero;
    BK_ECDSA_SIGNATURE sig, sig_conv, sig_norm;
    BK_ECDSA_RECOVERABLE_SIGNATURE rsig, rsig2, rsig_zero;
    int recid, recid2, seen_recid = 0;
    int i;

    BK_FN(context_set_illegal_callback)(ctx, test_counting_cb, &ecount);
    BK_FN(context_set_illegal_callback)(&static_copy, test_counting_cb, &ecount);
    memset(zero, 0, sizeof(zero));
    memset(&pk_zero, 0, sizeof(pk_zero));
    memset(&rsig_zero, 0, sizeof(rsig_zero));
    {
        secp256k1_scalar minus_one;
        secp256k1_scalar_set_int(&minus_one, 1);
        secp256k1_scalar_negate(&minus_one, &minus_one);
        secp256k1_scalar_get_bytes(order, &minus_one);
        for (i = BK_L - 1; i >= 0; i--) {
            order[i]++;
            if (order[i] != 0) break;
        }
    }

    /* Sign + recover + serialize/parse + convert across 16 keys/messages. */
    for (i = 0; i < 16; i++) {
        int j;
        for (j = 0; j < BK_L; j++) {
            sk[j] = (unsigned char)((i + 1) * 29 + j * 11);
            msg[j] = (unsigned char)((i + 3) * 41 + j * 7) | 1;
        }
        sk[0] &= 0x3f;
        CHECK_T(BK_FN(ec_pubkey_create)(ctx, &pk, sk) == 1, "rec pk_create", i);
        CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig, msg, sk, NULL, NULL) == 1, "rec sign", i);
        CHECK_T(BK_FN(ecdsa_sign)(ctx, &sig, msg, sk, NULL, NULL) == 1, "rec ref sign", i);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig_conv, &rsig) == 1, "rec convert", i);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact, &sig) == 1, "rec ser ref", i);
        CHECK_T(BK_FN(ecdsa_signature_serialize_compact)(ctx, compact2, &sig_conv) == 1, "rec ser conv", i);
        CHECK_T(memcmp(compact, compact2, 2 * BK_L) == 0, "rec convert == ecdsa_sign", i);

        CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact2, &recid, &rsig) == 1, "rec ser compact", i);
        CHECK_T(recid >= 0 && recid <= 3 && memcmp(compact, compact2, 2 * BK_L) == 0, "rec ser compact eq", i);
        seen_recid |= (1 << recid);

        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact2, recid) == 1, "rec parse compact", i);
        CHECK_T(memcmp(&rsig, &rsig2, sizeof(rsig)) == 0, "rec memcmp identical", i);

        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1, "rec recover", i);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "rec recovered pk == pk", i);

        /* Wrong parity recid recovers a different pubkey. */
        CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact2, recid ^ 1) == 1, "rec parse wrong recid", i);
        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1, "rec wrong recid recovers other", i);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) != 0, "rec wrong recid != pk", i);
    }
    CHECK_T((seen_recid & 3) == 3, "rec hit both recid 0 and 1", seen_recid);

    /* High-S recoverable signature: negate s and flip recid^1 -> recovers same pk,
     * fails verify until normalized. */
    {
        secp256k1_scalar r, s;
        secp256k1_ecdsa_recoverable_signature_load(ctx, &r, &s, &recid, &rsig);
        secp256k1_scalar_negate(&s, &s);
        secp256k1_ecdsa_recoverable_signature_save(&rsig2, &r, &s, recid ^ 1);
        CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 1, "rec high-S recovers", 0);
        CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "rec high-S pk == pk", 0);
        CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig_conv, &rsig2) == 1, "rec high-S convert", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_conv, msg, &pk) == 0, "rec high-S unnormalized fails verify", 0);
        CHECK_T(BK_FN(ecdsa_signature_normalize)(ctx, &sig_norm, &sig_conv) == 1, "rec high-S normalize", 0);
        CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_norm, msg, &pk) == 1, "rec high-S normalized verifies", 0);
    }

    /* Deterministic test of recid == 2 and recid == 3 (R.x >= n) and recid >= 2
     * overflow rejection when sigr >= p - n. */
    {
        secp256k1_fe x = secp256k1_ecdsa_const_order_as_fe;
        secp256k1_ge R, P, negG_ge;
        secp256k1_gej Rj, Pj, negG;
        secp256k1_scalar sigr, sigs, rinv, m;
        unsigned char xbytes[BK_L], mbytes[BK_L];
        int over = 0, tries = 0, odd;

        secp256k1_fe_add_int(&x, 1);
        secp256k1_fe_normalize_var(&x);
        while (!secp256k1_ge_set_xo_var(&R, &x, 0)) {
            secp256k1_fe_add_int(&x, 1);
            secp256k1_fe_normalize_var(&x);
            tries++;
            CHECK_T(tries < 100, "rec find x > n", tries);
        }
        secp256k1_fe_get_bytes(xbytes, &R.x);
        secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
        CHECK_T(over == 1 && !secp256k1_scalar_is_zero(&sigr), "rec R.x > n", 0);
        secp256k1_scalar_set_int(&sigs, 1);
        secp256k1_scalar_set_int(&m, 2); /* bits2int(2) == 1 */
        secp256k1_scalar_get_bytes(mbytes, &m);
        secp256k1_ge_neg(&negG_ge, &secp256k1_ge_const_g);
        secp256k1_gej_set_ge(&negG, &negG_ge);
        secp256k1_scalar_inverse_var(&rinv, &sigr);

        for (odd = 0; odd <= 1; odd++) {
            CHECK_T(secp256k1_ge_set_xo_var(&R, &x, odd) == 1, "rec set R parity", odd);
            secp256k1_gej_add_ge_var(&Rj, &negG, &R, NULL);
            secp256k1_ecmult(&Pj, &Rj, &rinv, NULL);
            secp256k1_ge_set_gej_var(&P, &Pj);
            secp256k1_pubkey_save(&pk, &P);
            secp256k1_ecdsa_recoverable_signature_save(&rsig2, &sigr, &sigs, 2 | odd);
            CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, mbytes) == 1, "rec recid 2/3 ok", odd);
            CHECK_T(BK_FN(ec_pubkey_cmp)(ctx, &rec_pk, &pk) == 0, "rec recid 2/3 pk exact", odd);
            CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig_conv, &rsig2) == 1, "rec recid 2/3 convert", odd);
            CHECK_T(BK_FN(ecdsa_verify)(ctx, &sig_conv, mbytes, &pk) == 1, "rec recid 2/3 verifies", odd);
        }

        /* recid = 2 with sigr = (p - n) + G.x (>= p - n) must fail and zero pubkey. */
        {
            secp256k1_fe xwrap = secp256k1_ecdsa_const_p_minus_order;
            secp256k1_fe_add(&xwrap, &secp256k1_ge_const_g.x);
            secp256k1_fe_normalize_var(&xwrap);
            secp256k1_fe_get_bytes(xbytes, &xwrap);
            secp256k1_scalar_set_bytes(&sigr, xbytes, &over);
            CHECK_T(over == 0, "rec wrap sigr < n", 0);
            secp256k1_ecdsa_recoverable_signature_save(&rsig2, &sigr, &sigs, 2);
            memset(&rec_pk, 0xaa, sizeof(rec_pk));
            CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, mbytes) == 0, "rec recid>=2 r>=p-n fails", 0);
            CHECK_T(memcmp(&rec_pk, &pk_zero, sizeof(rec_pk)) == 0, "rec fail clears pk", 0);
        }
    }

    /* Zero r/s and overflow r/s edge cases. */
    memset(compact, 0, sizeof(compact));
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 1, "rec parse zero", 0);
    memset(&rec_pk, 0xaa, sizeof(rec_pk));
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 0, "rec zero fails", 0);
    CHECK_T(memcmp(&rec_pk, &pk_zero, sizeof(rec_pk)) == 0, "rec zero clears pk", 0);

    memset(compact, 0xff, sizeof(compact));
    memset(&rsig2, 0xaa, sizeof(rsig2));
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 0) == 0, "rec parse overflow fails", 0);
    CHECK_T(memcmp(&rsig2, &rsig_zero, sizeof(rsig2)) == 0, "rec parse overflow clears", 0);

    /* Sign failures: invalid seckey (0, n) and failing noncefp. */
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, zero, NULL, NULL) == 0, "rec sign sk=0 fails", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, order, NULL, NULL) == 0, "rec sign sk=n fails", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, sk, test_nonce_fail, NULL) == 0, "rec sign noncefp fail", 0);

    /* Illegal-argument callback checks. */
    ecount = 0;
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(&static_copy, &rsig2, msg, sk, NULL, NULL) == 0 && ecount == 1, "rec sign static", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, -1) == 0 && ecount == 2, "rec parse recid -1", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, compact, 4) == 0 && ecount == 3, "rec parse recid 4", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, NULL, compact, 0) == 0 && ecount == 4, "rec parse null sig", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_parse_compact)(ctx, &rsig2, NULL, 0) == 0 && ecount == 5, "rec parse null in", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, NULL, &recid2, &rsig) == 0 && ecount == 6, "rec ser null out", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact, NULL, &rsig) == 0 && ecount == 7, "rec ser null recid", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_serialize_compact)(ctx, compact, &recid2, NULL) == 0 && ecount == 8, "rec ser null sig", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, NULL, &rsig) == 0 && ecount == 9, "rec conv null out", 0);
    CHECK_T(BK_FN(ecdsa_recoverable_signature_convert)(ctx, &sig, NULL) == 0 && ecount == 10, "rec conv null in", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, NULL, msg, sk, NULL, NULL) == 0 && ecount == 11, "rec sign null sig", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, NULL, sk, NULL, NULL) == 0 && ecount == 12, "rec sign null msg", 0);
    CHECK_T(BK_FN(ecdsa_sign_recoverable)(ctx, &rsig2, msg, NULL, NULL, NULL) == 0 && ecount == 13, "rec sign null sk", 0);
    CHECK_T(BK_FN(ecdsa_recover)(ctx, NULL, &rsig, msg) == 0 && ecount == 14, "rec recover null pk", 0);
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, NULL, msg) == 0 && ecount == 15, "rec recover null sig", 0);
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig, NULL) == 0 && ecount == 16, "rec recover null msg", 0);
    /* Corrupted recid >= 4 in opaque struct triggers ARG_CHECK. */
    rsig2 = rsig;
    rsig2.data[2 * BK_L] = 4;
    CHECK_T(BK_FN(ecdsa_recover)(ctx, &rec_pk, &rsig2, msg) == 0 && ecount == 17, "rec recover bad recid", 0);

    BK_FN(context_destroy)(ctx);
}
#endif

int main(void) {
    BK_FN(selftest)();
    test_xmd();
    test_group();
    test_precomputed_ecmult();
    test_scratch();
    test_wnaf_fixed();
    test_ecmult_multi();
    test_ecmult_gen();
    test_ecmult_const();
    test_context_api();
    test_ec_keys_api();
    test_ecdsa_api();
#ifdef ENABLE_MODULE_ECDH
    test_ecdh_api();
#endif
#ifdef ENABLE_MODULE_RECOVERY
    test_recovery_api();
#endif
#ifdef ENABLE_MODULE_EXTRAKEYS
    test_extrakeys_api();
#endif
#ifdef ENABLE_MODULE_SCHNORRSIG
    test_schnorrsig_api();
    test_verify();
#endif
    if (failures) {
        printf("%s: %d verify tests FAILED\n", BK_NAME, failures);
        return EXIT_FAILURE;
    }
    printf("%s: all verify tests passed\n", BK_NAME);
    return EXIT_SUCCESS;
}
