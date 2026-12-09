/* The 9x57 C field (the portable default), as a reference for lab.c. */
#include "bk_curve.h"
#include "field_impl.h"

void lab_nxr_mul(void *r, const void *a, const void *b) { secp256k1_fe_mul((secp256k1_fe *)r, (const secp256k1_fe *)a, (const secp256k1_fe *)b); }
void lab_nxr_sqr(void *r, const void *a, const void *b) { (void)b; secp256k1_fe_sqr((secp256k1_fe *)r, (const secp256k1_fe *)a); }
void lab_nxr_set(void *r, const unsigned char *b64) { secp256k1_fe_set_bytes_limit((secp256k1_fe *)r, b64); }
int lab_nxr_size(void) { return (int)sizeof(secp256k1_fe); }
