/* Micro-probes of one AArch64 core: each loop body is 16 instructions. */
#define REP16(x) x x x x x x x x x x x x x x x x
#define PROBE(name, setup, body, ...) \
    static void probe_##name(long n) { \
        __asm__ __volatile__(setup "1:\n" body "subs %[n], %[n], #1\n b.ne 1b\n" \
            : [n] "+r"(n) : : __VA_ARGS__, "cc", "memory"); \
    }
#define R8 "x8","x9","x10","x11","x12","x13","x14","x15","x16","x17"
#define SETUP "mov x8, #3\n mov x9, #5\n mov x10, #7\n mov x11, #9\n mov x12, #11\n mov x13, #13\n mov x14, #15\n mov x15, #17\n mov x16, #19\n mov x17, #21\n"

PROBE(add_lat, SETUP, REP16("add x8, x8, x9\n"), R8)
PROBE(add_tp, SETUP, REP16("add x10, x8, x9\n add x11, x8, x9\n add x12, x8, x9\n add x13, x8, x9\n"), R8)
PROBE(mul_lat, SETUP, REP16("mul x8, x8, x9\n"), R8)
PROBE(umulh_lat, SETUP, REP16("umulh x8, x8, x9\n"), R8)
PROBE(mul_tp, SETUP, REP16("mul x10, x8, x9\n mul x11, x8, x9\n mul x12, x8, x9\n mul x13, x8, x9\n"), R8)
PROBE(umulh_tp, SETUP, REP16("umulh x10, x8, x9\n umulh x11, x8, x9\n umulh x12, x8, x9\n umulh x13, x8, x9\n"), R8)
PROBE(mulpair_tp, SETUP, REP16("mul x10, x8, x9\n umulh x11, x8, x9\n mul x12, x8, x9\n umulh x13, x8, x9\n"), R8)
PROBE(adds_tp, SETUP, REP16("adds x10, x8, x9\n adds x11, x8, x9\n adds x12, x8, x9\n adds x13, x8, x9\n"), R8)
PROBE(adcs_chain, SETUP, REP16("adcs x10, x8, x9\n adcs x11, x8, x9\n adcs x12, x8, x9\n adcs x13, x8, x9\n"), R8)
PROBE(adc_tp, SETUP "adds xzr, x8, x9\n", REP16("adc x10, x8, x9\n adc x11, x8, x9\n adc x12, x8, x9\n adc x13, x8, x9\n"), R8)
PROBE(triple_tp, SETUP, REP16("adds x10, x10, x8\n adcs x11, x11, x9\n adc x12, x12, xzr\n adds x13, x13, x8\n adcs x14, x14, x9\n adc x15, x15, xzr\n"), R8)
PROBE(comba_unit, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n adds x10, x10, x16\n adcs x11, x11, x17\n adc x12, x12, xzr\n"), R8)
PROBE(extr_tp, SETUP, REP16("extr x10, x8, x9, #57\n extr x11, x8, x9, #57\n extr x12, x8, x9, #57\n extr x13, x8, x9, #57\n"), R8)
PROBE(ldr_tp, SETUP "mov x16, sp\n", REP16("ldr x10, [x16]\n ldr x11, [x16, #8]\n ldr x12, [x16]\n ldr x13, [x16, #8]\n"), R8)
PROBE(umlal_tp, "movi v0.2d, #0\n movi v1.2d, #0\n movi v2.2d, #0\n movi v3.2d, #0\n movi v4.2d, #0\n movi v5.2d, #0\n movi v6.2d, #0\n movi v7.2d, #0\n",
      REP16("umlal v0.2d, v16.2s, v17.2s\n umlal v1.2d, v16.2s, v17.2s\n umlal v2.2d, v16.2s, v17.2s\n umlal v3.2d, v16.2s, v17.2s\n umlal v4.2d, v16.2s, v17.2s\n umlal v5.2d, v16.2s, v17.2s\n umlal v6.2d, v16.2s, v17.2s\n umlal v7.2d, v16.2s, v17.2s\n"),
      "v0","v1","v2","v3","v4","v5","v6","v7","v16","v17")
PROBE(umlal_lat, "movi v0.2d, #0\n", REP16("umlal v0.2d, v16.2s, v17.2s\n"), "v0","v16","v17")

PROBE(unit_noflags, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n add x10, x10, x16\n add x11, x11, x17\n add x12, x12, x9\n"), R8)
PROBE(unit_indepflags, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n adds x10, x8, x9\n adcs x11, x8, x9\n adc x12, x8, xzr\n"), R8)
PROBE(mul_adds_pair, SETUP, REP16("mul x16, x8, x9\n adds x10, x10, x16\n"), R8)
PROBE(rowchain, SETUP, REP16("mul x16, x8, x9\n adcs x10, x10, x16\n mul x16, x8, x9\n adcs x11, x11, x16\n mul x16, x8, x9\n adcs x12, x12, x16\n mul x16, x8, x9\n adcs x13, x13, x16\n"), R8)
PROBE(rowchain_h, SETUP, REP16("umulh x16, x8, x9\n adcs x10, x10, x16\n umulh x16, x8, x9\n adcs x11, x11, x16\n umulh x16, x8, x9\n adcs x12, x12, x16\n umulh x16, x8, x9\n adcs x13, x13, x16\n"), R8)
PROBE(adcs_only, SETUP, REP16("adcs x10, x10, x8\n adcs x11, x11, x8\n adcs x12, x12, x8\n adcs x13, x13, x8\n"), R8)
PROBE(muls_plus_adcs, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n adcs x10, x10, x8\n adcs x11, x11, x8\n"), R8)
PROBE(cmp_cinc, SETUP, REP16("add x10, x10, x16\n cmp x10, x16\n cinc x11, x11, lo\n add x12, x12, x16\n cmp x12, x16\n cinc x13, x13, lo\n"), R8)
PROBE(umaddl_tp, SETUP, REP16("umaddl x10, w8, w9, x10\n umaddl x11, w8, w9, x11\n umaddl x12, w8, w9, x12\n umaddl x13, w8, w9, x13\n"), R8)
PROBE(madd_tp, SETUP, REP16("madd x10, x8, x9, x10\n madd x11, x8, x9, x11\n madd x12, x8, x9, x12\n madd x13, x8, x9, x13\n"), R8)

PROBE(u_adds_adc, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n adds x10, x10, x16\n adc x11, x11, x17\n"), R8)
PROBE(u_2adds_2adc, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n adds x10, x10, x16\n adc x11, x11, xzr\n adds x12, x12, x17\n adc x13, x13, xzr\n"), R8)
PROBE(u_adds_adc_2acc, SETUP, REP16("mul x16, x8, x9\n umulh x17, x8, x9\n adds x10, x10, x16\n adc x11, x11, x17\n mul x14, x8, x9\n umulh x15, x8, x9\n adds x12, x12, x14\n adc x13, x13, x15\n"), R8)
PROBE(adds_adc_pairs, SETUP, REP16("adds x10, x10, x8\n adc x11, x11, x9\n adds x12, x12, x8\n adc x13, x13, x9\n"), R8)

PROBE(umulh_batch4, SETUP, REP16("umulh x14, x8, x9\n umulh x15, x8, x9\n umulh x16, x8, x9\n umulh x17, x8, x9\n adcs x10, x10, x14\n adcs x11, x11, x15\n adcs x12, x12, x16\n adcs x13, x13, x17\n"), R8)

static const struct { void (*fn)(long); const char *name; int per_iter; } probes[] = {
    {probe_add_lat, "add latency (chain)", 16},
    {probe_add_tp, "add throughput", 64},
    {probe_mul_lat, "mul latency", 16},
    {probe_umulh_lat, "umulh latency", 16},
    {probe_mul_tp, "mul throughput", 64},
    {probe_umulh_tp, "umulh throughput", 64},
    {probe_mulpair_tp, "mul+umulh mixed throughput", 64},
    {probe_adds_tp, "adds (flag write) throughput", 64},
    {probe_adcs_chain, "adcs (flag read+write) chain", 64},
    {probe_adc_tp, "adc (flag read only) throughput", 64},
    {probe_triple_tp, "adds/adcs/adc triple, per insn", 96},
    {probe_comba_unit, "comba unit (mul,umulh,3 flag), per unit", 16},
    {probe_extr_tp, "extr throughput", 64},
    {probe_ldr_tp, "ldr throughput", 64},
    {probe_umlal_tp, "umlal .2d throughput", 128},
    {probe_umlal_lat, "umlal .2d latency", 16},
    {probe_unit_noflags, "unit: mul,umulh,3 add (no flags), per unit", 16},
    {probe_unit_indepflags, "unit: mul,umulh + 3 indep flag ops, per unit", 16},
    {probe_mul_adds_pair, "mul -> adds pair, per pair", 16},
    {probe_rowchain, "row chain: mul -> adcs, per pair", 64},
    {probe_rowchain_h, "row chain: umulh -> adcs, per pair", 64},
    {probe_adcs_only, "adcs on 4 accumulators, per insn", 64},
    {probe_muls_plus_adcs, "mul,umulh + 2 adcs (no data dep), per 4", 16},
    {probe_cmp_cinc, "add,cmp,cinc carry, per triple", 32},
    {probe_umaddl_tp, "umaddl 32x32+64 accumulate, per insn", 64},
    {probe_madd_tp, "madd 64-bit accumulate, per insn", 64},
    {probe_u_adds_adc, "unit 9x57-style: mul,umulh,adds,adc", 16},
    {probe_u_2adds_2adc, "unit: mul,umulh,adds,adc,adds,adc", 16},
    {probe_u_adds_adc_2acc, "9x57-style, 2 accumulators, per unit", 32},
    {probe_adds_adc_pairs, "adds,adc pairs alone, per pair", 32},
    {probe_umulh_batch4, "umulh x4 batched, then 4 adcs, per pair", 64},
};
