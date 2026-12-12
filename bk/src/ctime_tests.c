/***********************************************************************
 * Copyright (c) 2020 Gregory Maxwell                                  *
 * Distributed under the MIT software license, see the accompanying    *
 * file COPYING or https://www.opensource.org/licenses/mit-license.php.*
 ***********************************************************************/

/* Constant-time verification harness for bk383/bk511 using Valgrind memcheck
 * or MemorySanitizer (via upstream's checkmem.h). Compile with -DBK_CURVE=383
 * or -DBK_CURVE=511 and -DVALGRIND (or -fsanitize=memory), then run under
 * valgrind --error-exitcode=42. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bk_curve.h"
#include "checkmem.h"
#include "field_impl.h"

#if !SECP256K1_CHECKMEM_ENABLED
#  error "This tool cannot be compiled without memory-checking interface (valgrind or msan)"
#endif

static void run_modinv_ctime_tests(void) {
    unsigned char buf[BK_FE_BYTES];
    secp256k1_fe a, inv, prod, one;
    int i, ok;

    for (i = 0; i < BK_FE_BYTES; i++) {
        buf[i] = (unsigned char)(i + 65);
    }
    buf[0] &= 0x3f;
    ok = secp256k1_fe_set_bytes_limit(&a, buf);
    CHECK(ok);

    /* Test constant-time field inversion (modinv64 / modinv32 on p). */
    SECP256K1_CHECKMEM_UNDEFINE(&a, sizeof(a));
    secp256k1_fe_inv(&inv, &a);
    SECP256K1_CHECKMEM_DEFINE(&a, sizeof(a));
    SECP256K1_CHECKMEM_DEFINE(&inv, sizeof(inv));
    secp256k1_fe_mul(&prod, &a, &inv);
    secp256k1_fe_set_int(&one, 1);
    CHECK(secp256k1_fe_equal(&prod, &one));

    /* Test constant-time inversion of 0 (edge case). */
    secp256k1_fe_set_int(&a, 0);
    SECP256K1_CHECKMEM_UNDEFINE(&a, sizeof(a));
    secp256k1_fe_inv(&inv, &a);
    SECP256K1_CHECKMEM_DEFINE(&inv, sizeof(inv));
    CHECK(secp256k1_fe_normalizes_to_zero(&inv));

    /* Test constant-time modinv directly on group order n (dense modulus). */
#if defined(SECP256K1_WIDEMUL_INT128)
    {
        static const secp256k1_modinv64_modinfo modinfo_n = {
            {BK_MODINV64_N},
            BK_MODINV64_N_INV62
        };
        secp256k1_modinv64_signed62 x, orig;
        memset(&orig, 0, sizeof(orig));
        for (i = 0; i < BK_MODINV64_LIMBS - 1; i++) {
            orig.v[i] = (int64_t)(0x123456789abcdef1ULL + (uint64_t)i * 0x1010101010101ULL) & (int64_t)(UINT64_MAX >> 2);
        }
        orig.v[BK_MODINV64_LIMBS - 1] = modinfo_n.modulus.v[BK_MODINV64_LIMBS - 1] >> 1;
        x = orig;
        SECP256K1_CHECKMEM_UNDEFINE(&x, sizeof(x));
        secp256k1_modinv64(&x, &modinfo_n);
        secp256k1_modinv64(&x, &modinfo_n);
        SECP256K1_CHECKMEM_DEFINE(&x, sizeof(x));
        CHECK(secp256k1_memcmp_var(&x, &orig, sizeof(x)) == 0);
    }
#elif defined(SECP256K1_WIDEMUL_INT64)
    {
        static const secp256k1_modinv32_modinfo modinfo_n = {
            {BK_MODINV32_N},
            BK_MODINV32_N_INV30
        };
        secp256k1_modinv32_signed30 x, orig;
        memset(&orig, 0, sizeof(orig));
        for (i = 0; i < BK_MODINV32_LIMBS - 1; i++) {
            orig.v[i] = (int32_t)(0x12345679UL + (uint32_t)i * 0x01010101UL) & (int32_t)(UINT32_MAX >> 2);
        }
        orig.v[BK_MODINV32_LIMBS - 1] = modinfo_n.modulus.v[BK_MODINV32_LIMBS - 1] >> 1;
        x = orig;
        SECP256K1_CHECKMEM_UNDEFINE(&x, sizeof(x));
        secp256k1_modinv32(&x, &modinfo_n);
        secp256k1_modinv32(&x, &modinfo_n);
        SECP256K1_CHECKMEM_DEFINE(&x, sizeof(x));
        CHECK(secp256k1_memcmp_var(&x, &orig, sizeof(x)) == 0);
    }
#endif
}

int main(void) {
    if (!SECP256K1_CHECKMEM_RUNNING()) {
        fprintf(stderr, "This test can only usefully be run inside valgrind because it was not compiled under msan.\n");
        fprintf(stderr, "Usage: valgrind --error-exitcode=42 ./ctime_tests\n");
        return EXIT_FAILURE;
    }

    run_modinv_ctime_tests();
    printf("bk%d: ctime tests passed\n", BK_CURVE);
    return EXIT_SUCCESS;
}
