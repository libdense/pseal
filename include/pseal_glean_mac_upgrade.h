#ifndef PSEAL_GLEAN_MAC_UPGRADE_H
#define PSEAL_GLEAN_MAC_UPGRADE_H

/*
 * pseal_glean_mac_upgrade.h — Closed Reversible Glean 0.8.1 High-Speed MAC Upgrade for PSeal
 * Harvested from levinspace (c77fc74, R108 SipHash-2-4, R247 SipHash-4-8, R187 0-lent Alzette-64).
 * 0 LUT, 0 libm, 0 FMA, 0 heap, bidirectional fail-closed HWM1 verification.
 */
#include <stdint.h>
#include <stddef.h>

#ifndef GLEAN_INC_R108_SIPHASH24
#define GLEAN_INC_R108_SIPHASH24
#include "glean_harvest/r108_siphash24_glean.inc"
#endif
#ifndef GLEAN_INC_R247_SIPHASH48
#define GLEAN_INC_R247_SIPHASH48
#include "glean_harvest/r247_siphash48_glean.inc"
#endif
#ifndef GLEAN_INC_R187_ALZETTE64
#define GLEAN_INC_R187_ALZETTE64
#include "glean_harvest/r187_alzette64_glean.inc"
#endif

#define PSEAL_GLEAN_MAGIC 0x50534541u

typedef struct {
    uint32_t magic;
    uint32_t algo; /* 0 = SipHash-2-4, 1 = SipHash-4-8, 2 = Alzette-64 (0 lent) */
    uint64_t digest_lo;
    uint64_t digest_hi;
    uint64_t tag64;
} PsealGleanReceipt32;

#ifdef __cplusplus
static_assert(sizeof(PsealGleanReceipt32) == 32u, "PsealGleanReceipt32 must be 32 B");
#else
_Static_assert(sizeof(PsealGleanReceipt32) == 32u, "PsealGleanReceipt32 must be 32 B");
#endif

static inline GLEAN_HD uint64_t pseal_glean_tag(uint32_t algo, uint64_t k0, uint64_t k1,
                                                uint64_t d0, uint64_t d1) {
    if (algo == 2u) {
        /* Keyed Even-Mansour Alzette-64 CBC-MAC with distinct block constants & final key whitening */
        r187_alzette_world_shared sh0 = { { (uint32_t)(k0 ^ (k1 >> 32u)) } };
        r187_alzette_world_shared sh1 = { { (uint32_t)((k0 ^ (k1 >> 32u)) ^ 0x9e3779b9u) } };
        r187_alzette_world w0 = { { (uint32_t)d0 ^ (uint32_t)k1 }, { (uint32_t)(d0 >> 32u) ^ (uint32_t)(k0 >> 32u) } };
        alzette_4rounds(&w0, &sh0);
        r187_alzette_world w1 = { { (uint32_t)d1 ^ w0.x[0] }, { (uint32_t)(d1 >> 32u) ^ w0.y[0] } };
        alzette_4rounds(&w1, &sh1);
        uint64_t raw = ((uint64_t)w1.y[0] << 32u) | (uint64_t)w1.x[0];
        return raw ^ k0 ^ k1;
    }
    if (algo == 1u) {
        r247_siphash48_world w = {
            { k0 ^ 0x736f6d6570736575ULL }, { k1 ^ 0x646f72616e646f6dULL },
            { k0 ^ 0x6c7967656e657261ULL }, { k1 ^ 0x7465646279746573ULL }
        };
        w.v3[0] ^= d0; for (uint32_t r = 0u; r < 4u; ++r) sip48_round(&w); w.v0[0] ^= d0;
        w.v3[0] ^= d1; for (uint32_t r = 0u; r < 4u; ++r) sip48_round(&w); w.v0[0] ^= d1;
        w.v2[0] ^= 0xffULL; for (uint32_t r = 0u; r < 8u; ++r) sip48_round(&w);
        return w.v0[0] ^ w.v1[0] ^ w.v2[0] ^ w.v3[0];
    }
    r108_siphash_world w = {
        { k0 ^ 0x736f6d6570736575ULL }, { k1 ^ 0x646f72616e646f6dULL },
        { k0 ^ 0x6c7967656e657261ULL }, { k1 ^ 0x7465646279746573ULL }
    };
    w.v3[0] ^= d0; siphash_round(&w); siphash_round(&w); w.v0[0] ^= d0;
    w.v3[0] ^= d1; siphash_round(&w); siphash_round(&w); w.v0[0] ^= d1;
    w.v2[0] ^= 0xffULL; for (uint32_t r = 0u; r < 4u; ++r) siphash_round(&w);
    return w.v0[0] ^ w.v1[0] ^ w.v2[0] ^ w.v3[0];
}

static inline GLEAN_HD int pseal_glean_verify_inbound(const PsealGleanReceipt32 *r,
                                                      uint64_t k0, uint64_t k1) {
    if (!r || r->magic != PSEAL_GLEAN_MAGIC || r->algo > 2u) return 0;
    uint64_t expect = pseal_glean_tag(r->algo, k0 ^ (uint64_t)r->magic, k1 ^ (uint64_t)r->algo,
                                      r->digest_lo, r->digest_hi);
    uint64_t diff = r->tag64 ^ expect;
    uint64_t nz = (diff | (0ULL - diff)) >> 63u;
    return (int)(1ULL ^ nz);
}

static inline GLEAN_HD void pseal_glean_seal(PsealGleanReceipt32 *r, uint64_t k0, uint64_t k1) {
    if (!r) return;
    r->magic = PSEAL_GLEAN_MAGIC;
    r->tag64 = pseal_glean_tag(r->algo, k0 ^ (uint64_t)r->magic, k1 ^ (uint64_t)r->algo,
                               r->digest_lo, r->digest_hi);
}

#endif /* PSEAL_GLEAN_MAC_UPGRADE_H */
