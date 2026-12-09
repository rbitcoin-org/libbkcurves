/* Small field ops of one backend, for lab.c. Compiled three times:
 * -DTAG=nxr (9x57 C), -DTAG=f8c (-DBK_FE_8X64), -DTAG=f8a (-DBK_FE_8X64
 * -DBK_FE8_ASM). */
#include "bk_curve.h"
#include "field_impl.h"
#define CAT2(a, b) a##b
#define CAT(a, b) CAT2(a, b)
#define F(name) CAT(CAT(ops_, TAG), name)

void F(_add)(void *r, const void *a) { secp256k1_fe_add((secp256k1_fe *)r, (const secp256k1_fe *)a); }
void F(_negate)(void *r, const void *a) { secp256k1_fe_negate((secp256k1_fe *)r, (const secp256k1_fe *)a, 1); }
void F(_sub)(void *r, const void *a) { secp256k1_fe_sub((secp256k1_fe *)r, (const secp256k1_fe *)r, (const secp256k1_fe *)a, 1); }
void F(_negadd)(void *r, const void *a) { secp256k1_fe t; secp256k1_fe_negate(&t, (const secp256k1_fe *)a, 1); secp256k1_fe_add((secp256k1_fe *)r, &t); }
void F(_half)(void *r, const void *a) { (void)a; secp256k1_fe_half((secp256k1_fe *)r); }
void F(_mul_int)(void *r, const void *a) { (void)a; secp256k1_fe_mul_int((secp256k1_fe *)r, 3); }
void F(_nweak)(void *r, const void *a) { (void)a; secp256k1_fe_normalize_weak((secp256k1_fe *)r); }
void F(_set)(void *r, const unsigned char *b64) { secp256k1_fe_set_bytes_limit((secp256k1_fe *)r, b64); }
int F(_size)(void) { return (int)sizeof(secp256k1_fe); }
