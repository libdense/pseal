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
uint32_t pseal_cavity_rewind(PsealCavity16K *cav, uint32_t steps);
void pseal_cavity_scan_dirty_ctz64(PsealCavity16K *cav, uint32_t *out_dirty, uint32_t *out_skipped);
uint32_t pseal_cavity_heal_golay_shard(PsealCavity16K *cav, uint32_t shard_id, uint32_t cw24, uint32_t *out_cw24);
uint32_t pseal_cavity_mdl_gate(PsealCavity16K *cav, uint64_t bits_saved, uint64_t delta_bits);
uint32_t pseal_cavity_dispatch_hwm1(PsealCavity16K *cav, const PsealHwm1Frame64 *in_req, PsealHwm1Frame64 *out_resp);
uint32_t pseal_cavity_dispatch_bus32(PsealCavity16K *cav, const PsealBusFrame32 *in_req, PsealBusFrame32 *out_resp);
uint32_t pseal_compute_parity_digest(PsealCavity16K *cav);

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
    uint32_t rew_n = pseal_cavity_rewind(&g_test_cav, 1u);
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
    uint32_t rew_all = pseal_cavity_rewind(&g_test_cav, PSEAL_UNDO_CAP);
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
    uint32_t rew_tamper_rej = (pseal_cavity_rewind(&g_test_cav, 1u) == 0u);
    g_test_cav.particles[5].payload_lo ^= 1u;
    uint32_t rew_restored = (pseal_cavity_rewind(&g_test_cav, 1u) == 1u);
    fails += check_gate("passh_128_tamper_and_active_rewind_catch",
                        pseal_passh_verify(&p0, g_test_cav.key[0], g_test_cav.key[1]) == 1u &&
                        passh_catch == 128u && rew_tamper_rej == 1u && rew_restored == 1u);

    /* 7. HWM1 512/512 + PsealBusFrame32 256/256 1-bit tamper catch + anti-replay + bidirectional dispatch */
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

    printf("adversarial_gates=9/%d golay=%u/2325 golay4_rej=%u/10626 rs4=%u/1820 rs2=%u/120 "
           "passh=%u/128 hwm1=%u/512 bus32=%u/256 mdl_rej=%u/64 parity_digest=0x%08x status=%s\n",
           9 - fails, g_ok, g_rej4, rs4_ok, rs2_ok, passh_catch, hwm_catch, bus32_catch, mdl_rej, dig,
           (fails == 0) ? "PASS" : "FAIL");
    return (fails == 0) ? 0 : 1;
}
