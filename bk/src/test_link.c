/* Headers-only link test verifying that libbk383 and libbk511 static archives
 * co-link cleanly with zero symbol collisions and that all public headers
 * compile standalone in strict C89 and C++ alongside secp256k1.h. */

#include <stdio.h>

#include "secp256k1.h"
#include "bk383.h"
#include "bk383_preallocated.h"
#include "bk383_ecdh.h"
#include "bk383_recovery.h"
#include "bk383_extrakeys.h"
#include "bk383_schnorrsig.h"
#include "bk383_musig.h"
#include "bk383_ellswift.h"
#include "bk383_silentpayments.h"
#include "bk511.h"
#include "bk511_preallocated.h"
#include "bk511_ecdh.h"
#include "bk511_recovery.h"
#include "bk511_extrakeys.h"
#include "bk511_schnorrsig.h"
#include "bk511_musig.h"
#include "bk511_ellswift.h"
#include "bk511_silentpayments.h"

int main(void) {
    static const unsigned char sk383[48] = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08
    };
    static const unsigned char sk511[64] = {
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18
    };
    static const unsigned char msg383[48] = {
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28
    };
    static const unsigned char msg511[64] = {
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38
    };
    bk383_context *ctx383;
    bk511_context *ctx511;
    bk383_pubkey pk383;
    bk511_pubkey pk511;
    bk383_ecdsa_signature sig383;
    bk511_ecdsa_signature sig511;

    bk383_selftest();
    bk511_selftest();

    ctx383 = bk383_context_create(BK383_CONTEXT_NONE);
    ctx511 = bk511_context_create(BK511_CONTEXT_NONE);
    if (ctx383 == NULL || ctx511 == NULL) {
        fprintf(stderr, "test_link: context creation failed\n");
        return 1;
    }

    if (!bk383_ec_pubkey_create(ctx383, &pk383, sk383) ||
        !bk383_ecdsa_sign(ctx383, &sig383, msg383, sk383, NULL, NULL) ||
        !bk383_ecdsa_verify(ctx383, &sig383, msg383, &pk383)) {
        fprintf(stderr, "test_link: bk383 archive check failed\n");
        bk383_context_destroy(ctx383);
        bk511_context_destroy(ctx511);
        return 1;
    }

    if (!bk511_ec_pubkey_create(ctx511, &pk511, sk511) ||
        !bk511_ecdsa_sign(ctx511, &sig511, msg511, sk511, NULL, NULL) ||
        !bk511_ecdsa_verify(ctx511, &sig511, msg511, &pk511)) {
        fprintf(stderr, "test_link: bk511 archive check failed\n");
        bk383_context_destroy(ctx383);
        bk511_context_destroy(ctx511);
        return 1;
    }

    bk383_context_destroy(ctx383);
    bk511_context_destroy(ctx511);
    printf("test_link: bk383 + bk511 static archive link test passed\n");
    return 0;
}
