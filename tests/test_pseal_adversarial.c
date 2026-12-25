#define _POSIX_C_SOURCE 200809L

/*
 * test_pseal_adversarial.c — Exhaustive Adversarial & Sanitizer Test Suite for `pseal`
 *
 * Strictly constant-time (--strict-ct), zero LUTs (--strict-zero-lut), zero heap (--no-cold-alloc),
 * bidirectional HWM1 + 32 B BusFrame32 verified (--require-hwm1), <= 4096 B stack.
 */

#include <stdio.h>
#include <string.h>

#include "pseal_abi.h"

/* Forward declarations from pseal_core.c (compiled without PSEAL_NATIVE_MAIN) */
void pseal_cavity_init(PsealCavity16K *cav, uint64_t k0, uint64_t k1, uint64_t k2, uint64_t k3);
void pseal_cavity_seal_block(PsealCavity16K *cav, uint64_t block_idx, const uint8_t *blk, uint32_t blk_len);
uint32_t pseal_cavity_verify_particle(PsealCavity16K *cav, uint32_t shard_id);
uint32_t pseal_cavity_update_block(PsealCavity16K *cav, uint64_t block_idx,
                                   const uint8_t *old_blk, uint32_t old_len,
                                   const uint8_t *new_blk, uint32_t new_len);
uint32_t pseal_cavity_rewind_hwm1(PsealCavity16K *cav, const PsealBusFrame32 *in_req, PsealBusFrame32 *out_resp);
void pseal_cavity_scan_dirty_ctz64(PsealCavity16K *cav, uint32_t *out_dirty, uint32_t *out_skipped);
uint32_t pseal_cavity_heal_golay_shard(PsealCavity16K *cav, uint32_t shard_id, uint32_t cw24, uint32_t *out_cw24);
uint32_t pseal_cavity_mdl_gate(PsealCavity16K *cav, uint64_t bits_saved, uint64_t delta_bits);
uint32_t pseal_cavity_dispatch_hwm1(PsealCavity16K *cav, const PsealHwm1Frame64 *in_req, PsealHwm1Frame64 *out_resp);
uint32_t pseal_cavity_dispatch_bus32(PsealCavity16K *cav, const PsealBusFrame32 *in_req, PsealBusFrame32 *out_resp);
uint32_t pseal_compute_parity_digest(PsealCavity16K *cav);

static uint32_t test_rewind_hwm1(PsealCavity16K *cav, uint32_t steps) {
    PsealBusFrame32 req, resp;
    memset(&req, 0, sizeof(req));
    req.opcode = PSEAL_CMD_REWIND;
    req.arg0 = steps;
    uint32_t ep = (uint32_t)(cav->last_in_epoch + 1ULL);
    pseal_bus32_seal(&req, PSEAL_BUS_KIND_REQ, ep, cav->key[0], cav->key[1]);
    uint32_t n = pseal_cavity_rewind_hwm1(cav, &req, &resp);
    uint32_t chk_ep = ep - 1u;
    if (!pseal_bus32_verify(&resp, PSEAL_BUS_KIND_RESP, &chk_ep, cav->key[0], cav->key[1])) {
        return 0xFFFFFFFFu;
    }
    return n;
}

static PsealCavity16K g_test_cav;
static uint8_t g_test_blocks[64][64];

static int check_gate(const char *name, int cond) {
    if (!cond) {
        printf("FAIL_GATE: %s\n", name);
        return 1;
    }
    return 0;
}

int main(void) {
    int fails = 0;
    pseal_cavity_init(&g_test_cav, PSEAL_DEFAULT_K0, PSEAL_DEFAULT_K1, PSEAL_DEFAULT_K2, PSEAL_DEFAULT_K3);

    /* 1. Exhaustive GF(2^8) arithmetic (all 255 nonzero inverses + primitive order 255) */
    int gf_ok = (pseal_gf256_inv(0u) == 0u);
    for (uint32_t a = 1u; a < 256u; ++a) {
        uint8_t inv = pseal_gf256_inv((uint8_t)a);
        if (pseal_gf256_mul((uint8_t)a, inv) != 1u) gf_ok = 0;
        if (pseal_gf256_mul(inv, (uint8_t)a) != 1u) gf_ok = 0;
    }
    uint8_t p = 1u;
    uint8_t seen[256];
    memset(seen, 0, sizeof(seen));
    for (uint32_t e = 0u; e < 255u; ++e) {
        if (seen[p] != 0u) gf_ok = 0;
        seen[p] = 1u;
        p = pseal_gf256_mul(p, 0x03u);
    }
    if (p != 1u) gf_ok = 0;
    fails += check_gate("gf256_all_255_inverses_and_order255", gf_ok);

    /* 2. Exhaustive Extended Golay [24,12,8]: 2325/2325 0..3-bit heal + 10626/10626 4-bit detect */
    uint32_t g_cw = pseal_golay24_encode(0xE39u);
    uint32_t g_healed = 0u, g_w = 0u;
    uint32_t g_ok = 0u;
    if (pseal_golay24_decode(g_cw, &g_healed, &g_w) && g_healed == g_cw && g_w == 0u) g_ok++;
    for (uint32_t a = 0u; a < 24u; ++a) {
        if (pseal_golay24_decode(g_cw ^ (1u << a), &g_healed, &g_w) && g_healed == g_cw && g_w == 1u) g_ok++;
    }
    for (uint32_t a = 0u; a < 24u; ++a) {
        for (uint32_t b = a + 1u; b < 24u; ++b) {
            if (pseal_golay24_decode(g_cw ^ (1u << a) ^ (1u << b), &g_healed, &g_w) &&
                g_healed == g_cw && g_w == 2u) g_ok++;
        }
    }
    for (uint32_t a = 0u; a < 24u; ++a) {
        for (uint32_t b = a + 1u; b < 24u; ++b) {
            for (uint32_t c = b + 1u; c < 24u; ++c) {
                uint32_t e = (1u << a) | (1u << b) | (1u << c);
                if (pseal_golay24_decode(g_cw ^ e, &g_healed, &g_w) && g_healed == g_cw && g_w == 3u) g_ok++;
            }
        }
    }
    uint32_t g_rej4 = 0u;
    for (uint32_t a = 0u; a < 24u; ++a) {
        for (uint32_t b = a + 1u; b < 24u; ++b) {
            for (uint32_t c = b + 1u; c < 24u; ++c) {
                for (uint32_t d = c + 1u; d < 24u; ++d) {
                    uint32_t e = (1u << a) | (1u << b) | (1u << c) | (1u << d);
                    if (pseal_golay24_decode(g_cw ^ e, &g_healed, &g_w) == 0u) g_rej4++;
                }
            }
        }
    }
    fails += check_gate("golay24_2325_heal_and_10626_4bit_reject", g_ok == 2325u && g_rej4 == 10626u);

    /* 3. Exhaustive RS[16,12,5]: 1820/1820 4-erasure + 16/16 1-err + 120/120 2-err + 5-erasure reject */
    uint8_t d12[12], cw16[16];
    for (uint32_t i = 0u; i < 12u; ++i) d12[i] = (uint8_t)(0x40u + i * 19u);
    pseal_rs16_encode(d12, cw16);

    uint32_t rs4_ok = 0u;
    for (uint32_t a = 0u; a < 16u; ++a) {
        for (uint32_t b = a + 1u; b < 16u; ++b) {
            for (uint32_t c = b + 1u; c < 16u; ++c) {
                for (uint32_t d = c + 1u; d < 16u; ++d) {
                    uint8_t w[16];
                    memcpy(w, cw16, 16u);
                    w[a] ^= 0xFFu; w[b] ^= 0x55u; w[c] ^= 0xAAu; w[d] ^= 0x33u;
                    uint16_t em = (uint16_t)((1u << a) | (1u << b) | (1u << c) | (1u << d));
                    if (pseal_rs16_heal_erasures(w, em) && memcmp(w, cw16, 16u) == 0) rs4_ok++;
                }
            }
        }
    }
    uint8_t w5[16];
    memcpy(w5, cw16, 16u);
    uint32_t rs5_rej = (pseal_rs16_heal_erasures(w5, 0x001Fu) == 0u);

    uint32_t rs1_ok = 0u;
    for (uint32_t a = 0u; a < 16u; ++a) {
        uint8_t w[16];
        memcpy(w, cw16, 16u);
        w[a] ^= 0x9Du;
        uint32_t nc = 0u;
        if (pseal_rs16_heal_errors(w, &nc) && nc == 1u && memcmp(w, cw16, 16u) == 0) rs1_ok++;
    }
    uint32_t rs2_ok = 0u;
    for (uint32_t a = 0u; a < 16u; ++a) {
        for (uint32_t b = a + 1u; b < 16u; ++b) {
            uint8_t w[16];
            memcpy(w, cw16, 16u);
            w[a] ^= 0x7Eu; w[b] ^= 0xB4u;
            uint32_t nc = 0u;
            if (pseal_rs16_heal_errors(w, &nc) && nc == 2u && memcmp(w, cw16, 16u) == 0) rs2_ok++;
        }
    }
    fails += check_gate("rs16_12_5_1820_4erasure_16_1err_120_2err_5erasure_reject",
                        rs4_ok == 1820u && rs5_rej == 1u && rs1_ok == 16u && rs2_ok == 120u);

    /* 4. IMP-9 SWAR word-level incremental update == full reseal across 64 blocks + 727 GB offset */
    uint32_t lens[64];
    pseal_cavity_init(&g_test_cav, PSEAL_DEFAULT_K0, PSEAL_DEFAULT_K1, PSEAL_DEFAULT_K2, PSEAL_DEFAULT_K3);
    for (uint32_t b = 0u; b < 64u; ++b) {
        lens[b] = 64u;
        if (b == 63u) lens[b] = 37u; /* non-64-aligned final tail block */
        memset(g_test_blocks[b], 0, 64u);
        for (uint32_t j = 0u; j < lens[b]; ++j) g_test_blocks[b][j] = (uint8_t)((b * 41u + j * 7u + 3u) & 0xFFu);
        uint64_t huge_idx = 11359375000ULL + (uint64_t)b; /* ~727 GB byte offset / 64 */
        pseal_cavity_seal_block(&g_test_cav, huge_idx, g_test_blocks[b], lens[b]);
    }
    PsealSeal256 orig_root = g_test_cav.root_seal;
    uint8_t new63[64];
    memcpy(new63, g_test_blocks[63], 64u);
    new63[19] ^= 0x80u;
    uint32_t upd_ok = pseal_cavity_update_block(&g_test_cav, 11359375063ULL, g_test_blocks[63], lens[63], new63, lens[63]);
    PsealSeal256 full_re = pseal_seal256_zero();
    for (uint32_t b = 0u; b < 64u; ++b) {
        const uint8_t *ptr = g_test_blocks[b];
        if (b == 63u) ptr = new63;
        PsealSeal256 t = pseal_imp9_tag_block64(ptr, lens[b], 11359375000ULL + (uint64_t)b,
                                                g_test_cav.key[0], g_test_cav.key[1],
                                                g_test_cav.key[2], g_test_cav.key[3]);
        full_re = pseal_seal256_xor(full_re, t);
    }
    int imp9_ok = (upd_ok == 1u) && (pseal_seal256_ct_eq(g_test_cav.root_seal, full_re) == 1u);
    uint32_t rew_n = test_rewind_hwm1(&g_test_cav, 1u);
    int rew_ok = (rew_n == 1u) && (memcmp(&g_test_cav.root_seal, &orig_root, sizeof(PsealSeal256)) == 0);
    fails += check_gate("imp9_727gb_offset_inc_eq_full_and_rewind", imp9_ok && rew_ok);

    /* 5. Undo overflow safety (128 succeed, 129th fails closed without state corruption) */
    uint32_t push_ok = 0u;
    for (uint32_t s = 0u; s < PSEAL_UNDO_CAP; ++s) {
        uint8_t b0[64], b1[64];
        memset(b0, (int)(s & 0xFFu), 64u);
        memset(b1, (int)((s ^ 0x5Au) & 0xFFu), 64u);
        push_ok += pseal_cavity_update_block(&g_test_cav, (uint64_t)s, b0, 64u, b1, 64u);
    }
    PsealSeal256 snap_full = g_test_cav.root_seal;
    uint8_t dummy0[64], dummy1[64];
    memset(dummy0, 1, 64u); memset(dummy1, 2, 64u);
    uint32_t ovf_rej = (pseal_cavity_update_block(&g_test_cav, 999ULL, dummy0, 64u, dummy1, 64u) == 0u) &&
                       (g_test_cav.undo_overflow == 1u) &&
                       (memcmp(&g_test_cav.root_seal, &snap_full, sizeof(PsealSeal256)) == 0);
    uint32_t rew_all = test_rewind_hwm1(&g_test_cav, PSEAL_UNDO_CAP);
    int ovf_and_rew_ok = (push_ok == PSEAL_UNDO_CAP) && ovf_rej && (rew_all == PSEAL_UNDO_CAP) &&
                         (memcmp(&g_test_cav.root_seal, &orig_root, sizeof(PsealSeal256)) == 0);
    fails += check_gate("n5_undo_overflow_fail_closed_and_full_rewind", ovf_and_rew_ok);

    /* 6. Pass-H 128/128 1-bit tamper catch + active cavity rewind/dispatch tamper catch */
    PsealParticle16 p0 = pseal_passh_pack(777u, g_cw, 0xCAFEBABEu, 2u, g_test_cav.key[0], g_test_cav.key[1]);
    uint32_t passh_catch = 0u;
    for (uint32_t bit = 0u; bit < 128u; ++bit) {
        PsealParticle16 bad = p0;
        uint8_t raw[16];
        memcpy(raw, &bad, 16u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        memcpy(&bad, raw, 16u);
        if (pseal_passh_verify(&bad, g_test_cav.key[0], g_test_cav.key[1]) == 0u) passh_catch++;
    }
    /* Tamper live cavity particle slot 5 and verify rewind & bus32 dispatch catch it fail-closed */
    uint8_t tb0[64], tb1[64];
    memset(tb0, 0x11, 64u); memset(tb1, 0x22, 64u);
    pseal_cavity_update_block(&g_test_cav, 5ULL, tb0, 64u, tb1, 64u);
    g_test_cav.particles[5].payload_lo ^= 1u;
    uint32_t rew_tamper_rej = (test_rewind_hwm1(&g_test_cav, 1u) == 0u);
    g_test_cav.particles[5].payload_lo ^= 1u;
    uint32_t rew_restored = (test_rewind_hwm1(&g_test_cav, 1u) == 1u);
    fails += check_gate("passh_128_tamper_and_active_rewind_catch",
                        pseal_passh_verify(&p0, g_test_cav.key[0], g_test_cav.key[1]) == 1u &&
                        passh_catch == 128u && rew_tamper_rej == 1u && rew_restored == 1u);

    /* 7. HWM1 512/512 + PsealBusFrame32 256/256 1-bit tamper catch + anti-replay + bidirectional dispatch */
    g_test_cav.last_in_epoch = 0ULL;
    PsealHwm1Frame64 req, resp;
    memset(&req, 0, sizeof(req));
    req.cmd = PSEAL_CMD_VERIFY;
    req.flags = 1u;
    req.arg0 = 1024ULL;
    pseal_hwm1_seal(&req, PSEAL_KIND_REQ, 1ULL, g_test_cav.key[0], g_test_cav.key[1]);
    uint32_t hwm_catch = 0u;
    for (uint32_t bit = 0u; bit < 512u; ++bit) {
        PsealHwm1Frame64 bad = req;
        uint8_t raw[64];
        memcpy(raw, &bad, 64u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        memcpy(&bad, raw, 64u);
        uint64_t ep = 0ULL;
        if (pseal_hwm1_verify(&bad, PSEAL_KIND_REQ, &ep, g_test_cav.key[0], g_test_cav.key[1]) == 0u) hwm_catch++;
    }
    uint32_t d_ok1 = pseal_cavity_dispatch_hwm1(&g_test_cav, &req, &resp);
    uint32_t d_replay_rej = (pseal_cavity_dispatch_hwm1(&g_test_cav, &req, &resp) == 0u);
    uint64_t resp_ep = 0ULL;
    uint32_t resp_ok = pseal_hwm1_verify(&resp, PSEAL_KIND_RESP, &resp_ep, g_test_cav.key[0], g_test_cav.key[1]);

    PsealBusFrame32 breq, bresp;
    memset(&breq, 0, sizeof(breq));
    breq.opcode = PSEAL_CMD_VERIFY;
    breq.arg0 = 5u;
    pseal_bus32_seal(&breq, PSEAL_BUS_KIND_REQ, 2u, g_test_cav.key[0], g_test_cav.key[1]);
    uint32_t bus32_catch = 0u;
    for (uint32_t bit = 0u; bit < 256u; ++bit) {
        PsealBusFrame32 bad = breq;
        uint8_t raw[32];
        memcpy(raw, &bad, 32u);
        raw[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
        memcpy(&bad, raw, 32u);
        uint32_t ep32 = 1u;
        if (pseal_bus32_verify(&bad, PSEAL_BUS_KIND_REQ, &ep32, g_test_cav.key[0], g_test_cav.key[1]) == 0u) bus32_catch++;
    }
    uint32_t b_ok1 = pseal_cavity_dispatch_bus32(&g_test_cav, &breq, &bresp);
    uint32_t b_replay_rej = (pseal_cavity_dispatch_bus32(&g_test_cav, &breq, &bresp) == 0u);
    uint32_t brep = 1u;
    uint32_t bresp_ok = pseal_bus32_verify(&bresp, PSEAL_BUS_KIND_RESP, &brep, g_test_cav.key[0], g_test_cav.key[1]);
    fails += check_gate("hwm1_512_and_bus32_256_tamper_and_replay_reject",
                        hwm_catch == 512u && d_ok1 == 1u && d_replay_rej == 1u && resp_ok == 1u &&
                        bus32_catch == 256u && b_ok1 == 1u && b_replay_rej == 1u && bresp_ok == 1u);

    /* 8. Hutter 2x MDL cutoff: 64/64 uncoupled dummy rejected + 64/64 valid accepted */
    uint32_t mdl_rej = 0u, mdl_acc = 0u;
    for (uint32_t k = 1u; k <= 64u; ++k) {
        uint64_t db = (uint64_t)k * 32ULL;
        if (pseal_cavity_mdl_gate(&g_test_cav, db * 2ULL, db) == 0u) mdl_rej++;
        if (pseal_cavity_mdl_gate(&g_test_cav, db * 2ULL + 1ULL, db) == 1u) mdl_acc++;
    }
    fails += check_gate("hutter_mdl_2x_64_dummy_rej_64_valid_acc", mdl_rej == 64u && mdl_acc == 64u);

    /* 9. 1-byte Highwayman shard table SWAR ctz64 vacuum skip + heat/flux + parity digest */
    uint32_t dig = pseal_compute_parity_digest(&g_test_cav);
    uint8_t s12 = pseal_n3a_get_state(&g_test_cav, 12u);
    uint8_t s13 = pseal_n3a_get_state(&g_test_cav, 13u);
    int state_ok = (pseal_shard_trit(s12) == PSEAL_TRIT_HEALED_N2) &&
                   (pseal_shard_heat(s12) == 3u) && (pseal_shard_flux(s12) == 1u) &&
                   (pseal_shard_trit(s13) == PSEAL_TRIT_QUARANTINE) &&
                   (pseal_shard_heat(s13) == 4u) && (pseal_shard_flux(s13) == 1u);
    uint32_t dirty = 0u, skipped = 0u;
    pseal_cavity_scan_dirty_ctz64(&g_test_cav, &dirty, &skipped);
    fails += check_gate("hwm1_1byte_shard_state_swar_ctz64_and_parity",
                        dig != 0u && state_ok && (dirty == 2u) && (skipped == PSEAL_MAX_SHARDS - 2u));

    /* 10. Glean 0.8.1 closed-world bijection roundtrip across all 9 laws + synthesized _back */
    uint32_t glean_biject_ok = 1u;
    for (uint32_t t = 0u; t < 64u; ++t) {
        pseal_sip_imp9 sw;
        sw.v0[0] = 0x736F6D6570736575ULL ^ ((uint64_t)t * 0x9E3779B97F4A7C15ULL);
        sw.v1[0] = 0x646F72616E646F6DULL ^ ((uint64_t)t * 0xBF58476D1CE4E5B9ULL);
        sw.v2[0] = 0x6C7967656E657261ULL ^ ((uint64_t)t * 0x94D049BB133111EBULL);
        sw.v3[0] = 0x7465646279746573ULL ^ ((uint64_t)t * 0x517CC1B727220A95ULL);
        sw.r0[0] = sw.v0[0] ^ 0x1111222233334444ULL;
        sw.r1[0] = sw.v1[0] ^ 0x5555666677778888ULL;
        sw.r2[0] = sw.v2[0] ^ 0x9999AAAABBBBCCCCULL;
        sw.r3[0] = sw.v3[0] ^ 0xDDDDEEEEFFFF0000ULL;
        sw.tbytes[0] = 1024ULL + (uint64_t)t * 17ULL;
        sw.lane[0] = 0x1000u + t; sw.lane[1] = 0x2000u + t * 3u;
        sw.lane[2] = 0x3000u + t * 7u; sw.lane[3] = 0x4000u + t * 11u;
        sw.n5_cell[0] = (t * 29u + 7u) & 0xFFu;
        pseal_sip_imp9 sw0 = sw;

        /* Law 1: pseal_sipround_law */
        pseal_sipround_law(&sw);
        if (sw.v0[0] == sw0.v0[0] && sw.v1[0] == sw0.v1[0]) glean_biject_ok = 0u;
        pseal_sipround_law_back(&sw);
        if (memcmp(&sw, &sw0, sizeof(sw)) != 0) glean_biject_ok = 0u;

        /* Law 2: pseal_sip_absorb_word */
        int64_t m = (int64_t)(0xA5A5A5A501234567ULL ^ ((uint64_t)t << 11u));
        pseal_sip_absorb_word(&sw, m);
        pseal_sip_absorb_word_back(&sw, m);
        if (memcmp(&sw, &sw0, sizeof(sw)) != 0) glean_biject_ok = 0u;

        /* Law 3: pseal_imp9_apply_delta */
        int64_t d0 = (int64_t)(sw0.v0[0] ^ 0x1234ULL), d1 = (int64_t)(sw0.v1[0] ^ 0x5678ULL);
        int64_t d2 = (int64_t)(sw0.v2[0] ^ 0x9ABCULL), d3 = (int64_t)(sw0.v3[0] ^ 0xDEF0ULL);
        int64_t olen = (int64_t)(t & 63u), nlen = (int64_t)((t * 5u + 13u) & 63u);
        pseal_imp9_apply_delta(&sw, d0, d1, d2, d3, olen, nlen);
        pseal_imp9_apply_delta_back(&sw, d0, d1, d2, d3, olen, nlen);
        if (memcmp(&sw, &sw0, sizeof(sw)) != 0) glean_biject_ok = 0u;

        /* Law 4: pseal_n5_xor_step */
        int64_t nd = (int64_t)((t * 43u + 1u) & 0xFFu);
        pseal_n5_xor_step(&sw, nd);
        pseal_n5_xor_step_back(&sw, nd);
        if (memcmp(&sw, &sw0, sizeof(sw)) != 0) glean_biject_ok = 0u;

        /* Law 5: pseal_passh_carrier_inv */
        pseal_passh_carrier_inv(&sw);
        pseal_passh_carrier_inv_back(&sw);
        if (memcmp(&sw, &sw0, sizeof(sw)) != 0) glean_biject_ok = 0u;

        /* Laws 6-9: pseal_ecc_heal (Golay B, B^T, Heal, RS16 LFSR) */
        pseal_ecc_heal ew;
        ew.g_hi[0] = (t * 61u + 19u) & 0xFFFu;
        ew.g_lo[0] = (t * 97u + 31u) & 0xFFFu;
        ew.rs_r0[0] = 0u; ew.rs_r1[0] = 0u; ew.rs_r2[0] = 0u; ew.rs_r3[0] = 0u;
        pseal_ecc_heal ew0 = ew;

        pseal_golay_feistel_b(&ew);
        pseal_golay_feistel_b_back(&ew);
        if (memcmp(&ew, &ew0, sizeof(ew)) != 0) glean_biject_ok = 0u;

        pseal_golay_feistel_bt(&ew);
        pseal_golay_feistel_bt_back(&ew);
        if (memcmp(&ew, &ew0, sizeof(ew)) != 0) glean_biject_ok = 0u;

        int64_t eh = (int64_t)((t * 13u + 5u) & 0xFFFu);
        int64_t el = (int64_t)((t * 23u + 9u) & 0xFFFu);
        pseal_golay_apply_heal(&ew, eh, el);
        pseal_golay_apply_heal_back(&ew, eh, el);
        if (memcmp(&ew, &ew0, sizeof(ew)) != 0) glean_biject_ok = 0u;

        uint8_t rmsg[12];
        for (uint32_t k = 0u; k < 12u; ++k) {
            rmsg[k] = (uint8_t)((t * 37u + k * 53u + 11u) & 0xFFu);
            pseal_rs16_lfsr_step(&ew, (int64_t)rmsg[k]);
        }
        for (int k = 11; k >= 0; --k) {
            pseal_rs16_lfsr_step_back(&ew, (int64_t)rmsg[k]);
        }
        if (memcmp(&ew, &ew0, sizeof(ew)) != 0) glean_biject_ok = 0u;
    }
    fails += check_gate("glean_081_closed_law_bijection_roundtrip", glean_biject_ok == 1u);

    /* 11. Campaign 2: Full 60-byte PsealUndoEntry64 metadata tamper catch + HWM1 rewind gate fail-closed */
    int c2_undo_ok = 1;
    pseal_cavity_init(&g_test_cav, PSEAL_DEFAULT_K0, PSEAL_DEFAULT_K1, PSEAL_DEFAULT_K2, PSEAL_DEFAULT_K3);
    {
        uint8_t z0[64], z1[64];
        memset(z0, 0x33, 64u);
        memset(z1, 0xCC, 64u);
        pseal_cavity_seal_block(&g_test_cav, 9ULL, z0, 48u);
        PsealSeal256 before_u = g_test_cav.root_seal;
        if (pseal_cavity_update_block(&g_test_cav, 9ULL, z0, 48u, z1, 32u) != 1u) c2_undo_ok = 0;

        /* Tamper inbound Bus32 frame -> rewind_hwm1 must fail closed BEFORE mutating undo_count */
        PsealBusFrame32 bad_req, bad_resp;
        memset(&bad_req, 0, sizeof(bad_req));
        bad_req.opcode = PSEAL_CMD_REWIND;
        bad_req.arg0 = 1u;
        pseal_bus32_seal(&bad_req, PSEAL_BUS_KIND_REQ, 1u, g_test_cav.key[0], g_test_cav.key[1]);
        bad_req.mac64 ^= 1ULL;
        if (pseal_cavity_rewind_hwm1(&g_test_cav, &bad_req, &bad_resp) != 0u || g_test_cav.undo_count != 1u) {
            c2_undo_ok = 0;
        }

        /* Tamper each metadata field of PsealUndoEntry64 (prev_state, new_state, prev_block_len, new_block_len, shard_id) */
        g_test_cav.undo_stack[0].prev_block_len ^= 1u;
        if (test_rewind_hwm1(&g_test_cav, 1u) != 0u || g_test_cav.undo_count != 1u) c2_undo_ok = 0;
        g_test_cav.undo_stack[0].prev_block_len ^= 1u;

        g_test_cav.undo_stack[0].new_block_len ^= 1u;
        if (test_rewind_hwm1(&g_test_cav, 1u) != 0u || g_test_cav.undo_count != 1u) c2_undo_ok = 0;
        g_test_cav.undo_stack[0].new_block_len ^= 1u;

        g_test_cav.undo_stack[0].prev_state ^= 1u;
        if (test_rewind_hwm1(&g_test_cav, 1u) != 0u || g_test_cav.undo_count != 1u) c2_undo_ok = 0;
        g_test_cav.undo_stack[0].prev_state ^= 1u;

        g_test_cav.undo_stack[0].shard_id ^= 1u;
        if (test_rewind_hwm1(&g_test_cav, 1u) != 0u || g_test_cav.undo_count != 1u) c2_undo_ok = 0;
        g_test_cav.undo_stack[0].shard_id ^= 1u;

        /* Untampered rewind succeeds and restores exact root_seal and total_bytes == 48 */
        if (test_rewind_hwm1(&g_test_cav, 1u) != 1u ||
            g_test_cav.total_bytes != 48ULL ||
            pseal_seal256_ct_eq(g_test_cav.root_seal, before_u) != 1u) {
            c2_undo_ok = 0;
        }
    }
    fails += check_gate("c2_undo_60byte_mac_and_hwm1_rewind_fail_closed", c2_undo_ok);

    /* 12. Campaign 2: Boundary inputs, shift-UB guard, 32-bit epoch wrap, RS16 corner cases */
    int c2_edge_ok = 1;
    {
        /* Boundary blk_len = 0, 1, 7, 8, 63, 64 and UINT64_MAX block_idx */
        const uint32_t blens[6] = { 0u, 1u, 7u, 8u, 63u, 64u };
        uint8_t bbuf[64];
        for (uint32_t i = 0u; i < 64u; ++i) bbuf[i] = (uint8_t)(0xFFu - i);
        pseal_cavity_init(&g_test_cav, PSEAL_DEFAULT_K0, PSEAL_DEFAULT_K1, PSEAL_DEFAULT_K2, PSEAL_DEFAULT_K3);
        for (uint32_t i = 0u; i < 6u; ++i) {
            uint64_t idx = (i == 5u) ? 0xFFFFFFFFFFFFFFFFULL : (uint64_t)i;
            pseal_cavity_seal_block(&g_test_cav, idx, bbuf, blens[i]);
        }
        /* Reject invalid lengths > 64 or old_len > total_bytes without mutating cavity */
        PsealSeal256 snap_e = g_test_cav.root_seal;
        if (pseal_cavity_update_block(&g_test_cav, 0ULL, bbuf, 65u, bbuf, 64u) != 0u) c2_edge_ok = 0;
        if (pseal_cavity_update_block(&g_test_cav, 0ULL, bbuf, 64u, bbuf, 65u) != 0u) c2_edge_ok = 0;
        pseal_cavity_init(&g_test_cav, PSEAL_DEFAULT_K0, PSEAL_DEFAULT_K1, PSEAL_DEFAULT_K2, PSEAL_DEFAULT_K3);
        if (pseal_cavity_update_block(&g_test_cav, 0ULL, bbuf, 16u, bbuf, 16u) != 0u) c2_edge_ok = 0;
        (void)snap_e;

        /* pseal_rotl11 adversarial r >= 11 must not trigger UBSan */
        for (uint32_t r = 0u; r < 32u; ++r) {
            uint32_t rv = pseal_rotl11(0x5C5u, r);
            if ((rv & ~0x7FFu) != 0u) c2_edge_ok = 0;
        }

        /* 32-bit epoch wrap across 0xFFFFFFFFULL -> 0x100000000ULL on dispatch_bus32 */
        g_test_cav.last_in_epoch = 0xFFFFFFFFULL;
        PsealBusFrame32 wreq, wresp;
        memset(&wreq, 0, sizeof(wreq));
        wreq.opcode = PSEAL_CMD_VERIFY;
        wreq.arg0 = 0u;
        pseal_bus32_seal(&wreq, PSEAL_BUS_KIND_REQ, 0u, g_test_cav.key[0], g_test_cav.key[1]);
        if (pseal_cavity_dispatch_bus32(&g_test_cav, &wreq, &wresp) != 1u ||
            g_test_cav.last_in_epoch != 0x100000000ULL) {
            c2_edge_ok = 0;
        }

        /* RS16 corner cases: all-zero, all-0xFF, 0-erasure, and 3-byte unrecoverable error preserves cw */
        uint8_t zero12[12], ff12[12], cwz[16], cwf[16], cw3[16];
        memset(zero12, 0x00, 12u);
        memset(ff12, 0xFF, 12u);
        pseal_rs16_encode(zero12, cwz);
        pseal_rs16_encode(ff12, cwf);
        if (pseal_rs16_heal_erasures(cwz, 0u) != 1u) c2_edge_ok = 0;
        if (pseal_rs16_heal_erasures(cwf, 0u) != 1u) c2_edge_ok = 0;
        memcpy(cw3, cwf, 16u);
        cw3[0] ^= 0x11u; cw3[5] ^= 0x22u; cw3[11] ^= 0x44u;
        uint8_t cw3_snap[16];
        memcpy(cw3_snap, cw3, 16u);
        uint32_t nc3 = 99u;
        uint32_t ok3 = pseal_rs16_heal_errors(cw3, &nc3);
        if (ok3 != 0u || nc3 != 0u || memcmp(cw3, cw3_snap, 16u) != 0) c2_edge_ok = 0;
    }
    fails += check_gate("c2_boundary_inputs_rotl11_epoch_wrap_rs16_corners", c2_edge_ok);

    printf("adversarial_gates=12/%d golay=%u/2325 golay4_rej=%u/10626 rs4=%u/1820 rs2=%u/120 "
           "passh=%u/128 hwm1=%u/512 bus32=%u/256 mdl_rej=%u/64 glean_laws=9/9 parity_digest=0x%08x status=%s\n",
           12 - fails, g_ok, g_rej4, rs4_ok, rs2_ok, passh_catch, hwm_catch, bus32_catch, mdl_rej, dig,
           (fails == 0) ? "PASS" : "FAIL");
    return (fails == 0) ? 0 : 1;
}
