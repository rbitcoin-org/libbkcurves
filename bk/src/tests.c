/***********************************************************************
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Unit tests for one curve, selected with -DBK_CURVE=383|511|256. Expected
 * values come from bk/tools/gen_testdata.py (Python integers). */

#include <stdio.h>
#include <string.h>

#include "bk_curve.h"
#include "field_impl.h"

#if BK_CURVE == 383
#include "testdata/bk383.h"
#define CURVE_NAME "bk383"
#elif BK_CURVE == 511
#include "testdata/bk511.h"
#define CURVE_NAME "bk511"
#else
#include "testdata/secp256k1.h"
#define CURVE_NAME "secp256k1 (generic field)"
#endif

static int failures = 0;

#define CHECK_T(cond, what, idx) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d %s [%d]\n", __FILE__, __LINE__, what, (int)(idx)); \
        failures++; \
    } \
} while (0)

static void load(secp256k1_fe *r, const unsigned char *b) {
    int ok = secp256k1_fe_set_bytes_limit(r, b);
    if (!ok) {
        fprintf(stderr, "FAIL: test input not below p\n");
        failures++;
    }
}

static int fe_is(secp256k1_fe *a, const unsigned char *want) {
    unsigned char got[BK_FE_BYTES];
    secp256k1_fe_normalize(a);
    secp256k1_fe_get_bytes(got, a);
    return memcmp(got, want, BK_FE_BYTES) == 0;
}

static void test_field(void) {
    int i;
    for (i = 0; i < TD_FE_COUNT; i++) {
        secp256k1_fe a, b, r, t;
        unsigned char buf[BK_FE_BYTES];
        load(&a, td_fe_a[i]);
        load(&b, td_fe_b[i]);

        secp256k1_fe_get_bytes(buf, &a);
        CHECK_T(memcmp(buf, td_fe_a[i], BK_FE_BYTES) == 0, "bytes roundtrip", i);

        secp256k1_fe_mul(&r, &a, &b);
        CHECK_T(fe_is(&r, td_fe_mul[i]), "mul", i);
        secp256k1_fe_sqr(&r, &a);
        CHECK_T(fe_is(&r, td_fe_sqr[i]), "sqr", i);
        r = a;
        secp256k1_fe_add(&r, &b);
        CHECK_T(fe_is(&r, td_fe_add[i]), "add", i);
        secp256k1_fe_negate(&r, &a, 1);
        CHECK_T(fe_is(&r, td_fe_neg[i]), "negate", i);
        r = a;
        secp256k1_fe_half(&r);
        CHECK_T(fe_is(&r, td_fe_half[i]), "half", i);
        secp256k1_fe_inv(&r, &a);
        CHECK_T(fe_is(&r, td_fe_inv[i]), "inv", i);
        secp256k1_fe_inv_var(&r, &a);
        CHECK_T(fe_is(&r, td_fe_inv[i]), "inv_var", i);
        CHECK_T(secp256k1_fe_sqrt(&r, &a) == td_fe_is_square[i], "sqrt flag", i);
        CHECK_T(fe_is(&r, td_fe_sqrt[i]), "sqrt value", i);
        CHECK_T(secp256k1_fe_is_square_var(&a) == td_fe_is_square[i], "is_square_var", i);

        /* normalizes_to_zero on a + (-a), at magnitude 2. */
        secp256k1_fe_negate(&t, &a, 1);
        secp256k1_fe_add(&t, &a);
        CHECK_T(secp256k1_fe_normalizes_to_zero(&t), "normalizes_to_zero", i);
        CHECK_T(secp256k1_fe_normalizes_to_zero_var(&t), "normalizes_to_zero_var", i);
        t = a;
        secp256k1_fe_add_int(&t, 1);
        /* a + 1 is zero only for a = p - 1 (index 3). */
        CHECK_T(secp256k1_fe_normalizes_to_zero(&t) == (i == 3), "a+1 zero test", i);
        CHECK_T(secp256k1_fe_normalizes_to_zero_var(&t) == (i == 3), "a+1 zero test var", i);

        /* storage roundtrip */
        {
            secp256k1_fe_storage s;
            secp256k1_fe_to_storage(&s, &a);
            secp256k1_fe_from_storage(&r, &s);
            CHECK_T(fe_is(&r, td_fe_a[i]), "storage", i);
        }
        /* normalize_var agrees */
        secp256k1_fe_mul(&r, &a, &b);
        secp256k1_fe_normalize_var(&r);
        secp256k1_fe_get_bytes(buf, &r);
        CHECK_T(memcmp(buf, td_fe_mul[i], BK_FE_BYTES) == 0, "normalize_var", i);
    }
    /* Limbs at their magnitude bounds. */
    {
        secp256k1_fe a, r, pm1;
        secp256k1_fe_get_bounds(&a, 8);
        secp256k1_fe_sqr(&r, &a);
        CHECK_T(fe_is(&r, td_fe_bounds[0]), "bounds(8) sqr", 0);
        {
            secp256k1_fe a2;
            secp256k1_fe_get_bounds(&a2, 8);
            secp256k1_fe_mul(&r, &a, &a2);
            CHECK_T(fe_is(&r, td_fe_bounds[0]), "bounds(8) mul", 0);
        }
        load(&pm1, td_fe_a[3]);
        secp256k1_fe_mul(&r, &a, &pm1);
        CHECK_T(fe_is(&r, td_fe_bounds[1]), "bounds(8) * (p-1)", 1);
        secp256k1_fe_get_bounds(&r, 32);
        CHECK_T(fe_is(&r, td_fe_bounds[2]), "normalize bounds(32)", 2);
        secp256k1_fe_get_bounds(&r, 32);
        secp256k1_fe_normalize_var(&r);
        {
            unsigned char buf[BK_FE_BYTES];
            secp256k1_fe_get_bytes(buf, &r);
            CHECK_T(memcmp(buf, td_fe_bounds[2], BK_FE_BYTES) == 0, "normalize_var bounds(32)", 2);
        }
        secp256k1_fe_get_bounds(&a, 31);
        secp256k1_fe_negate(&r, &a, 31);
        CHECK_T(fe_is(&r, td_fe_bounds[3]), "negate bounds(31)", 3);
        secp256k1_fe_get_bounds(&r, 31);
        secp256k1_fe_half(&r);
        CHECK_T(fe_is(&r, td_fe_bounds[4]), "half bounds(31)", 4);
        secp256k1_fe_get_bounds(&r, 8);
        secp256k1_fe_normalize_weak(&r);
        CHECK_T(fe_is(&r, td_fe_bounds[5]), "normalize_weak bounds(8)", 5);
    }
    {
        int i;
        for (i = 0; i < TD_FE_REJECT_COUNT; i++) {
            secp256k1_fe r;
            CHECK_T(!secp256k1_fe_set_bytes_limit(&r, td_fe_reject[i]), "reject >= p", i);
        }
    }
}

int main(void) {
    test_field();
    if (failures) {
        fprintf(stderr, "%s: %d failures\n", CURVE_NAME, failures);
        return 1;
    }
    printf("%s: all tests passed\n", CURVE_NAME);
    return 0;
}
