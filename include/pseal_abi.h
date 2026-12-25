#ifndef PSEAL_ABI_H
#define PSEAL_ABI_H

/*
 * pseal_abi.h — Pure-Softspace / Pure-Softerspace Constant-Time Incremental Sealer ABI
 *
 * Dual C11 / WASM32 / CUDA (sm_75 & sm_86) freestanding POD header.
 * Zero lookup tables (--strict-zero-lut), zero ternary comparison branches / variable mod
 * (--strict-ct), zero dynamic allocation, zero libm, zero FMA.
 * All structures are _Static_assert-locked to exact L1d/cache-line sizes.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __CUDACC__
#define PSEAL_HD __host__ __device__ __forceinline__
#define PSEAL_HD_HEAVY __host__ __device__ __forceinline__
#define PSEAL_UNROLL _Pragma("unroll")
#elif defined(__wasm__)
#define PSEAL_HD static inline
#define PSEAL_HD_HEAVY static __attribute__((noinline, unused))
#define PSEAL_UNROLL _Pragma("clang loop unroll(disable)")
#else
#define PSEAL_HD static inline
#define PSEAL_HD_HEAVY static inline
#define PSEAL_UNROLL
#endif

#ifdef __cplusplus
#define PSEAL_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define PSEAL_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#endif

/* Glean 0.8.1 closed-world constant-time reversible law kernels (0-import WASM32) */
#undef GLEAN_CHECK
#if defined(__wasm__)
#undef GLEAN_TRUE
#endif
#include "pseal_sip_imp9.inc"
#include "pseal_ecc_heal.inc"

/* Protocol constants & bidirectional Highwayman HWM1 tags */
#define PSEAL_MAGIC_HWM1          0x314D5748u /* "HWM1" LE */
#define PSEAL_KIND_REQ            0x30535050u /* "PPS0" LE */
#define PSEAL_KIND_RESP           0x31535050u /* "PPS1" LE */
#define PSEAL_KIND_DAAT           0x44535050u /* "PPSD" LE */

#define PSEAL_DEFAULT_K0          0x505345414C5F4B30ULL
#define PSEAL_DEFAULT_K1          0x534F465453504143ULL
#define PSEAL_DEFAULT_K2          0x494D50395F584F52ULL
#define PSEAL_DEFAULT_K3          0x474F4C41595F5253ULL

/* Atomic streaming block size & L1d cavity bounds */
#define PSEAL_BLOCK_BYTES         64u
#define PSEAL_IO_BUF_BYTES        2048u
#define PSEAL_MAX_SHARDS          2048u
#define PSEAL_UNDO_CAP            128u
#define PSEAL_PARTICLE_CAP        256u
#define PSEAL_COEXIST_VRAM_CAP    167772160ULL /* 160 MiB */

/* 1-byte Highwayman shard state: [2b N3a health trit | 3b bit-rot heat | 3b heal/epoch flux] */
#define PSEAL_TRIT_CLEAN_VACUUM   0u
#define PSEAL_TRIT_DIRTY_RESEAL   1u
#define PSEAL_TRIT_HEALED_N2      2u
#define PSEAL_TRIT_QUARANTINE     3u
#define PSEAL_SHARD_TRIT_MASK     0x03u
#define PSEAL_SHARD_HEAT_SHIFT    2u
#define PSEAL_SHARD_HEAT_MASK     0x07u
#define PSEAL_SHARD_FLUX_SHIFT    5u
#define PSEAL_SHARD_FLUX_MASK     0x07u
#define PSEAL_SWAR_TRIT_MASK64    0x0303030303030303ULL

/* Compact 32 B PsealBusFrame32 (ScHwm1BusFrame32 style, 1-byte opcode) kinds */
#define PSEAL_BUS_KIND_REQ        1u
#define PSEAL_BUS_KIND_RESP       2u
#define PSEAL_BUS_KIND_DAAT       3u
#define PSEAL_BUS_STATUS_PENDING  0u
#define PSEAL_BUS_STATUS_OK       1u
#define PSEAL_BUS_STATUS_REJECT   2u

/* Softspace bus routing classes */
#define PSEAL_BUS_GPU_BATCH       0u
#define PSEAL_BUS_CPU_LOCAL       1u
#define PSEAL_BUS_ASYNC_COLD      2u
#define PSEAL_BUS_N3A_VACUUM      3u

/* Pass-H 26-bit integrity mask */
#define PSEAL_PASSH_TAG_BITS      26u
#define PSEAL_PASSH_TAG_MASK      0x03FFFFFFu

/* Extended Binary Golay [24,12,8] zero-LUT algebraic generators */
#define PSEAL_GOLAY_BASE_B11      0x5C5u
#define PSEAL_GOLAY_BASE_BT11     0x23Bu

/* RS[16,12,5] over GF(2^8) mod 0x11B (primitive root 0x03) */
#define PSEAL_RS_N                16u
#define PSEAL_RS_K                12u
#define PSEAL_RS_P                4u
#define PSEAL_RS_G3               0x08u
#define PSEAL_RS_G2               0x24u
#define PSEAL_RS_G1               0x78u
#define PSEAL_RS_G0               0x55u

/* HWM1 command opcodes */
#define PSEAL_CMD_VERIFY          1u
#define PSEAL_CMD_SEAL_BLOCK      2u
#define PSEAL_CMD_UPDATE_BLOCK    3u
#define PSEAL_CMD_HEAL_STRIPE     4u
#define PSEAL_CMD_REWIND          5u
#define PSEAL_CMD_SWARM_RUN       6u

/* ============================================================================
 * _Static_assert-Locked POD Structures
 * ============================================================================ */

typedef struct {
    uint64_t lane[4];
} PsealSeal256;
PSEAL_STATIC_ASSERT(sizeof(PsealSeal256) == 32u, "PsealSeal256 must be 32 B");

typedef struct {
    uint32_t shard_id;
    uint32_t payload_lo;   /* e.g. 24-bit Golay codeword + 8-bit stripe flags */
    uint32_t payload_hi;   /* folded seal witness / epoch low32 */
    uint32_t meta_and_tag; /* [31:26] 6-bit meta/trit | [25:0] 26-bit keyed ARX tag */
} PsealParticle16;
PSEAL_STATIC_ASSERT(sizeof(PsealParticle16) == 16u, "PsealParticle16 must be 16 B");

typedef struct {
    uint32_t magic;        /* PSEAL_MAGIC_HWM1 ("HWM1") */
    uint32_t kind;         /* PSEAL_KIND_REQ / RESP / DAAT */
    uint64_t epoch;        /* monotonic +1 anti-replay */
    uint32_t cmd;
    uint32_t flags;
    uint64_t arg0;
    uint64_t arg1;
    uint64_t arg2;
    uint64_t digest64;
    uint32_t mac32_lo;
    uint32_t mac32_hi;
} PsealHwm1Frame64;
PSEAL_STATIC_ASSERT(sizeof(PsealHwm1Frame64) == 64u, "PsealHwm1Frame64 must be 64 B");

/* Compact 32 B 1-byte-opcode Highwayman Bus Frame (ScHwm1BusFrame32 style) */
typedef struct {
    uint32_t magic;        /* PSEAL_MAGIC_HWM1 ("HWM1") */
    uint8_t  opcode;       /* 1-byte PSEAL_CMD_* opcode */
    uint8_t  kind;         /* PSEAL_BUS_KIND_REQ / RESP / DAAT */
    uint8_t  route;        /* PSEAL_BUS_* routing class */
    uint8_t  status;       /* PSEAL_BUS_STATUS_* */
    uint32_t epoch;        /* monotonic +1 anti-replay */
    uint32_t arg0;         /* shard_id / block_count / step_count */
    uint64_t digest64;     /* folded root witness / payload checksum */
    uint64_t mac64;        /* constant-time SipARX-64 MAC over bytes [0..23] */
} PsealBusFrame32;
PSEAL_STATIC_ASSERT(sizeof(PsealBusFrame32) == 32u, "PsealBusFrame32 must be 32 B");

typedef struct {
    uint64_t block_idx;
    PsealSeal256 xor_delta; /* involutory tag_old ^ tag_new (32 B) */
    uint32_t shard_id;
    uint32_t prev_state;    /* full 1-byte HWM1 shard state before update */
    uint32_t new_state;     /* full 1-byte HWM1 shard state after update */
    uint32_t prev_block_len;
    uint32_t new_block_len;
    uint32_t mac32;
} PsealUndoEntry64;
PSEAL_STATIC_ASSERT(sizeof(PsealUndoEntry64) == 64u, "PsealUndoEntry64 must be 64 B");

/*
 * Lean L1d-Resident Cavity (15,360 B = 240 cache lines <= 16,384 B; 0 B dead/write-only fields).
 * Leaves 1,024 B headroom inside the 16,384 B ELF .bss roofline when statically allocated.
 */
typedef struct {
    PsealSeal256     root_seal;                    /* 32 B */
    uint64_t         key[4];                       /* 32 B */
    uint64_t         block_count;                  /* 8 B */
    uint64_t         total_bytes;                  /* 8 B */
    uint64_t         epoch;                        /* 8 B */
    uint64_t         last_in_epoch;                /* 8 B */
    uint32_t         undo_count;                   /* 4 B */
    uint32_t         undo_overflow;                /* 4 B */
    uint32_t         quarantine_count;             /* 4 B */
    uint32_t         healed_count;                 /* 4 B */
    uint32_t         resealed_count;               /* 4 B */
    uint32_t         vacuum_skipped;               /* 4 B */
    uint32_t         mdl_accepted;                 /* 4 B */
    uint32_t         mdl_rejected;                 /* 4 B */
    uint8_t          shard_state[PSEAL_MAX_SHARDS];/* 2048 B: 1-byte HWM1 state [2b trit|3b heat|3b flux] */
    PsealUndoEntry64 undo_stack[PSEAL_UNDO_CAP];   /* 8192 B (128 involutory entries) */
    PsealParticle16  particles[PSEAL_PARTICLE_CAP];/* 4096 B (256 Pass-H 16 B carriers) */
    PsealHwm1Frame64 last_frame;                   /* 64 B */
    PsealBusFrame32  last_bus_frame;               /* 32 B */
    uint8_t          rs_stripes[50][16];           /* 800 B (50 resident RS[16,12,5] stripes / WASM IO) */
} PsealCavity16K;
PSEAL_STATIC_ASSERT(sizeof(PsealCavity16K) == 15360u, "PsealCavity16K must be exactly 15360 B");
PSEAL_STATIC_ASSERT(sizeof(PsealCavity16K) <= 16384u, "PsealCavity16K must fit within 16 KiB L1d");

/* ============================================================================
 * Strictly Constant-Time Bitwise Primitives (--strict-ct clean, zero LUT)
 * ============================================================================ */

PSEAL_HD uint32_t pseal_ct_is_zero_u32(uint32_t x) {
    return (uint32_t)((~x & (x - 1u)) >> 31u);
}

PSEAL_HD uint32_t pseal_ct_is_nz_u32(uint32_t x) {
    return (uint32_t)((x | (0u - x)) >> 31u);
}

PSEAL_HD uint32_t pseal_ct_mask_zero_u32(uint32_t x) {
    return 0u - pseal_ct_is_zero_u32(x);
}

PSEAL_HD uint32_t pseal_ct_mask_nz_u32(uint32_t x) {
    return 0u - pseal_ct_is_nz_u32(x);
}

PSEAL_HD uint32_t pseal_ct_mask_eq_u32(uint32_t a, uint32_t b) {
    return pseal_ct_mask_zero_u32(a ^ b);
}

PSEAL_HD uint32_t pseal_ct_lt_u32(uint32_t a, uint32_t b) {
    return (uint32_t)((a ^ ((a ^ b) | ((a - b) ^ b))) >> 31u);
}

PSEAL_HD uint32_t pseal_ct_mask_lt_u32(uint32_t a, uint32_t b) {
    return 0u - pseal_ct_lt_u32(a, b);
}

PSEAL_HD uint32_t pseal_ct_le_u32(uint32_t a, uint32_t b) {
    return 1u ^ pseal_ct_lt_u32(b, a);
}

PSEAL_HD uint32_t pseal_ct_mask_le_u32(uint32_t a, uint32_t b) {
    return 0u - pseal_ct_le_u32(a, b);
}

PSEAL_HD uint64_t pseal_ct_lt_u64(uint64_t a, uint64_t b) {
    return (a ^ ((a ^ b) | ((a - b) ^ b))) >> 63u;
}

PSEAL_HD uint32_t pseal_ct_select_u32(uint32_t mask, uint32_t a, uint32_t b) {
    return (a & mask) | (b & ~mask);
}

PSEAL_HD uint64_t pseal_ct_select_u64(uint64_t mask, uint64_t a, uint64_t b) {
    return (a & mask) | (b & ~mask);
}

PSEAL_HD uint32_t pseal_ct_popcnt32(uint32_t x) {
#if defined(__CUDA_ARCH__)
    return (uint32_t)__popc(x);
#elif defined(__wasm__)
    return (uint32_t)__builtin_popcount(x);
#else
    x = x - ((x >> 1u) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2u) & 0x33333333u);
    x = (x + (x >> 4u)) & 0x0F0F0F0Fu;
    return (x * 0x01010101u) >> 24u;
#endif
}

PSEAL_HD uint32_t pseal_ct_popcnt12(uint32_t x) {
#if defined(__CUDA_ARCH__)
    return (uint32_t)__popc(x);
#elif defined(__wasm__)
    return (uint32_t)__builtin_popcount(x);
#else
    x = x - ((x >> 1u) & 0x555u);
    x = (x & 0x333u) + ((x >> 2u) & 0x333u);
    return (x & 0x0Fu) + ((x >> 4u) & 0x0Fu) + (x >> 8u);
#endif
}

PSEAL_HD uint32_t pseal_ct_ctz64(uint64_t x) {
#ifdef __CUDA_ARCH__
    int pos = __ffsll((long long)x);
    uint32_t nz = pseal_ct_mask_nz_u32((uint32_t)pos);
    return pseal_ct_select_u32(nz, (uint32_t)(pos - 1), 64u);
#else
    if (x == 0ULL) return 64u;
    return (uint32_t)__builtin_ctzll(x);
#endif
}

PSEAL_HD uint64_t pseal_rotl64(uint64_t x, uint32_t r) {
    uint32_t s = r & 63u;
    return (x << s) | (x >> ((64u - s) & 63u));
}

PSEAL_HD uint64_t pseal_load_le64(const uint8_t *p) {
#if !defined(__CUDACC__) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint64_t v = 0ULL;
    __builtin_memcpy(&v, p, 8u);
    return v;
#else
    return ((uint64_t)p[0])        | ((uint64_t)p[1] << 8u)  |
           ((uint64_t)p[2] << 16u) | ((uint64_t)p[3] << 24u) |
           ((uint64_t)p[4] << 32u) | ((uint64_t)p[5] << 40u) |
           ((uint64_t)p[6] << 48u) | ((uint64_t)p[7] << 56u);
#endif
}

PSEAL_HD void pseal_store_le64(uint8_t *p, uint64_t v) {
#if !defined(__CUDACC__) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    __builtin_memcpy(p, &v, 8u);
#else
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8u) & 0xFFu);
    p[2] = (uint8_t)((v >> 16u) & 0xFFu);
    p[3] = (uint8_t)((v >> 24u) & 0xFFu);
    p[4] = (uint8_t)((v >> 32u) & 0xFFu);
    p[5] = (uint8_t)((v >> 40u) & 0xFFu);
    p[6] = (uint8_t)((v >> 48u) & 0xFFu);
    p[7] = (uint8_t)((v >> 56u) & 0xFFu);
#endif
}

PSEAL_HD uint32_t pseal_load_le32(const uint8_t *p) {
#if !defined(__CUDACC__) && defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
    uint32_t v = 0u;
    __builtin_memcpy(&v, p, 4u);
    return v;
#else
    return ((uint32_t)p[0])        | ((uint32_t)p[1] << 8u) |
           ((uint32_t)p[2] << 16u) | ((uint32_t)p[3] << 24u);
#endif
}

/* ============================================================================
 * Constant-Time SipARX Core & IMP-9 256-bit XOR-Homomorphic Block Tagger
 * ============================================================================ */

PSEAL_HD_HEAVY void pseal_sipround(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3) {
    pseal_sip_imp9 w;
    w.v0[0] = *v0; w.v1[0] = *v1; w.v2[0] = *v2; w.v3[0] = *v3;
    pseal_sipround_law(&w);
    *v0 = w.v0[0]; *v1 = w.v1[0]; *v2 = w.v2[0]; *v3 = w.v3[0];
}

PSEAL_HD_HEAVY void pseal_sip_absorb(uint64_t *v0, uint64_t *v1, uint64_t *v2, uint64_t *v3, uint64_t m) {
#if defined(__wasm__)
    *v3 ^= m;
    pseal_sipround(v0, v1, v2, v3);
    pseal_sipround(v0, v1, v2, v3);
    *v0 ^= m;
#else
    pseal_sip_imp9 w;
    w.v0[0] = *v0; w.v1[0] = *v1; w.v2[0] = *v2; w.v3[0] = *v3;
    pseal_sip_absorb_word(&w, (int64_t)m);
    *v0 = w.v0[0]; *v1 = w.v1[0]; *v2 = w.v2[0]; *v3 = w.v3[0];
#endif
}

/* Tail-safe constant-time SipARX-64 MAC (used for HWM1 frames and Pass-H tags) */
PSEAL_HD_HEAVY uint64_t pseal_hwm1_mac64(const uint8_t *buf, size_t nbytes, uint64_t k0, uint64_t k1) {
    pseal_sip_imp9 sw;
    sw.v0[0] = 0x736F6D6570736575ULL ^ k0;
    sw.v1[0] = 0x646F72616E646F6DULL ^ k1;
    sw.v2[0] = 0x6C7967656E657261ULL ^ k0;
    sw.v3[0] = 0x7465646279746573ULL ^ k1;
    size_t off = 0u;
    for (; off + 8u <= nbytes; off += 8u) {
        uint64_t m = pseal_load_le64(buf + off);
#if defined(__wasm__)
        sw.v3[0] ^= m;
        pseal_sipround_law(&sw);
        pseal_sipround_law(&sw);
        sw.v0[0] ^= m;
#else
        pseal_sip_absorb_word(&sw, (int64_t)m);
#endif
    }
    if (off < nbytes) {
        uint64_t tail = ((uint64_t)nbytes & 0xFFULL) << 56u;
        for (size_t b = 0u; off + b < nbytes; ++b) {
            tail |= ((uint64_t)buf[off + b]) << (b * 8u);
        }
#if defined(__wasm__)
        sw.v3[0] ^= tail;
        pseal_sipround_law(&sw);
        pseal_sipround_law(&sw);
        sw.v0[0] ^= tail;
#else
        pseal_sip_absorb_word(&sw, (int64_t)tail);
#endif
    }
    sw.v2[0] ^= 0xFFULL ^ (uint64_t)nbytes;
    for (uint32_t r = 0u; r < 4u; ++r) {
        pseal_sipround_law(&sw);
    }
    return (sw.v0[0] ^ sw.v1[0]) ^ (sw.v2[0] ^ sw.v3[0]);
}

/*
 * Constant-time IMP-9 256-bit block tagger over an exact 64-byte block (or partial tail <= 64 B).
 * Single-world register-resident SipARX + word-level constant-time SWAR masking
 * (strictly --strict-ct clean, zero secret-dependent branches, exact parity for all blk_len in 0..64).
 */
PSEAL_HD_HEAVY PsealSeal256 pseal_imp9_tag_block64(const uint8_t *blk, uint32_t blk_len,
                                                   uint64_t block_idx,
                                                   uint64_t k0, uint64_t k1,
                                                   uint64_t k2, uint64_t k3) {
    pseal_sip_imp9 sw;
    sw.v0[0] = 0x736F6D6570736575ULL ^ k0 ^ block_idx;
    sw.v1[0] = 0x646F72616E646F6DULL ^ k1 ^ pseal_rotl64(block_idx, 17u);
    sw.v2[0] = 0x6C7967656E657261ULL ^ k2 ^ ((uint64_t)blk_len << 32u);
    sw.v3[0] = 0x7465646279746573ULL ^ k3 ^ (block_idx * 0x9E3779B97F4A7C15ULL);

    PSEAL_UNROLL
    for (uint32_t w = 0u; w < 8u; ++w) {
        uint32_t base = w << 3u;
        uint64_t full_m64 = (uint64_t)(int64_t)(int32_t)pseal_ct_mask_le_u32(base + 8u, blk_len);
        uint64_t any_m64  = (uint64_t)(int64_t)(int32_t)pseal_ct_mask_lt_u32(base, blk_len);
        uint32_t rem      = (blk_len - base) & 7u;
        uint64_t part_m64 = (1ULL << (rem << 3u)) - 1ULL;
        uint64_t wmask    = full_m64 | (any_m64 & part_m64);
        uint64_t lane     = pseal_load_le64(blk + base) & wmask;
#if defined(__wasm__)
        sw.v3[0] ^= lane;
        pseal_sipround_law(&sw);
        pseal_sipround_law(&sw);
        sw.v0[0] ^= lane;
#else
        pseal_sip_absorb_word(&sw, (int64_t)lane);
#endif
    }

    sw.v2[0] ^= 0xEEULL ^ ((uint64_t)blk_len * 0x517CC1B727220A95ULL);
    PSEAL_UNROLL
    for (uint32_t r = 0u; r < 4u; ++r) {
        pseal_sipround_law(&sw);
    }
    PsealSeal256 out;
    out.lane[0] = sw.v0[0] ^ sw.v2[0];
    out.lane[1] = sw.v1[0] ^ sw.v3[0];
    sw.v1[0] ^= 0xDDULL;
    sw.v3[0] ^= 0xBBULL;
    pseal_sipround_law(&sw);
    pseal_sipround_law(&sw);
    out.lane[2] = sw.v0[0] ^ sw.v1[0];
    out.lane[3] = sw.v2[0] ^ sw.v3[0];
    return out;
}

PSEAL_HD PsealSeal256 pseal_seal256_zero(void) {
    PsealSeal256 z;
    z.lane[0] = 0ULL; z.lane[1] = 0ULL; z.lane[2] = 0ULL; z.lane[3] = 0ULL;
    return z;
}

PSEAL_HD PsealSeal256 pseal_seal256_xor(PsealSeal256 a, PsealSeal256 b) {
    PsealSeal256 r;
    r.lane[0] = a.lane[0] ^ b.lane[0];
    r.lane[1] = a.lane[1] ^ b.lane[1];
    r.lane[2] = a.lane[2] ^ b.lane[2];
    r.lane[3] = a.lane[3] ^ b.lane[3];
    return r;
}

PSEAL_HD uint32_t pseal_seal256_ct_eq(PsealSeal256 a, PsealSeal256 b) {
    uint64_t d = (a.lane[0] ^ b.lane[0]) | (a.lane[1] ^ b.lane[1]) |
                 (a.lane[2] ^ b.lane[2]) | (a.lane[3] ^ b.lane[3]);
    uint32_t fold = (uint32_t)(d | (d >> 32u));
    return pseal_ct_is_zero_u32(fold);
}

/* ============================================================================
 * Bidirectional Fail-Closed 64 B HWM1 Frame, 32 B Bus Frame & 16 B Pass-H Carrier
 * ============================================================================ */

PSEAL_HD_HEAVY void pseal_hwm1_seal(PsealHwm1Frame64 *f, uint32_t kind, uint64_t epoch,
                                    uint64_t k0, uint64_t k1) {
    f->magic = PSEAL_MAGIC_HWM1;
    f->kind = kind;
    f->epoch = epoch;
    uint8_t raw[56];
    pseal_store_le64(raw + 0u,  ((uint64_t)f->magic) | ((uint64_t)f->kind << 32u));
    pseal_store_le64(raw + 8u,  f->epoch);
    pseal_store_le64(raw + 16u, ((uint64_t)f->cmd) | ((uint64_t)f->flags << 32u));
    pseal_store_le64(raw + 24u, f->arg0);
    pseal_store_le64(raw + 32u, f->arg1);
    pseal_store_le64(raw + 40u, f->arg2);
    pseal_store_le64(raw + 48u, f->digest64);
    uint64_t tag = pseal_hwm1_mac64(raw, 56u, k0, k1);
    f->mac32_lo = (uint32_t)(tag & 0xFFFFFFFFu);
    f->mac32_hi = (uint32_t)(tag >> 32u);
}

PSEAL_HD_HEAVY uint32_t ps_hwm1_verify(const PsealHwm1Frame64 *f, uint32_t exp_kind,
                                       uint64_t *last_epoch, uint64_t k0, uint64_t k1) {
    if (!f || !last_epoch) return 0u;
    uint8_t raw[56];
    pseal_store_le64(raw + 0u,  ((uint64_t)f->magic) | ((uint64_t)f->kind << 32u));
    pseal_store_le64(raw + 8u,  f->epoch);
    pseal_store_le64(raw + 16u, ((uint64_t)f->cmd) | ((uint64_t)f->flags << 32u));
    pseal_store_le64(raw + 24u, f->arg0);
    pseal_store_le64(raw + 32u, f->arg1);
    pseal_store_le64(raw + 40u, f->arg2);
    pseal_store_le64(raw + 48u, f->digest64);
    uint64_t tag = pseal_hwm1_mac64(raw, 56u, k0, k1);
    uint32_t diff_hdr = (f->magic ^ PSEAL_MAGIC_HWM1) | (f->kind ^ exp_kind);
    uint64_t diff_ep  = f->epoch ^ (*last_epoch + 1ULL);
    uint32_t diff_mac = ((uint32_t)(tag & 0xFFFFFFFFu) ^ f->mac32_lo) |
                        ((uint32_t)(tag >> 32u) ^ f->mac32_hi);
    uint32_t diff_all = diff_hdr | diff_mac | (uint32_t)(diff_ep | (diff_ep >> 32u));
    uint32_t ok = pseal_ct_is_zero_u32(diff_all);
    uint64_t ok_mask = 0ULL - (uint64_t)ok;
    *last_epoch = pseal_ct_select_u64(ok_mask, f->epoch, *last_epoch);
    return ok;
}

PSEAL_HD uint32_t pseal_hwm1_verify(const PsealHwm1Frame64 *f, uint32_t exp_kind,
                                    uint64_t *last_epoch, uint64_t k0, uint64_t k1) {
    return ps_hwm1_verify(f, exp_kind, last_epoch, k0, k1);
}

PSEAL_HD_HEAVY void pseal_bus32_seal(PsealBusFrame32 *f, uint8_t kind, uint32_t epoch,
                                     uint64_t k0, uint64_t k1) {
    f->magic = PSEAL_MAGIC_HWM1;
    f->kind = kind;
    f->epoch = epoch;
    uint8_t raw[24];
    uint32_t meta = ((uint32_t)f->opcode) | ((uint32_t)f->kind << 8u) |
                    ((uint32_t)f->route << 16u) | ((uint32_t)f->status << 24u);
    pseal_store_le64(raw + 0u,  ((uint64_t)f->magic) | ((uint64_t)meta << 32u));
    pseal_store_le64(raw + 8u,  ((uint64_t)f->epoch) | ((uint64_t)f->arg0 << 32u));
    pseal_store_le64(raw + 16u, f->digest64);
    f->mac64 = pseal_hwm1_mac64(raw, 24u, k0 ^ 0x4255533332ULL, k1);
}

PSEAL_HD_HEAVY uint32_t pseal_bus32_verify(const PsealBusFrame32 *f, uint8_t exp_kind,
                                           uint32_t *last_epoch, uint64_t k0, uint64_t k1) {
    if (!f || !last_epoch) return 0u;
    uint8_t raw[24];
    uint32_t meta = ((uint32_t)f->opcode) | ((uint32_t)f->kind << 8u) |
                    ((uint32_t)f->route << 16u) | ((uint32_t)f->status << 24u);
    pseal_store_le64(raw + 0u,  ((uint64_t)f->magic) | ((uint64_t)meta << 32u));
    pseal_store_le64(raw + 8u,  ((uint64_t)f->epoch) | ((uint64_t)f->arg0 << 32u));
    pseal_store_le64(raw + 16u, f->digest64);
    uint64_t tag = pseal_hwm1_mac64(raw, 24u, k0 ^ 0x4255533332ULL, k1);
    uint32_t diff_hdr = (f->magic ^ PSEAL_MAGIC_HWM1) | ((uint32_t)f->kind ^ (uint32_t)exp_kind);
    uint32_t diff_ep  = f->epoch ^ (*last_epoch + 1u);
    uint64_t diff_mac = tag ^ f->mac64;
    uint32_t diff_all = diff_hdr | diff_ep | (uint32_t)(diff_mac | (diff_mac >> 32u));
    uint32_t ok = pseal_ct_is_zero_u32(diff_all);
    uint32_t ok_m = 0u - ok;
    *last_epoch = pseal_ct_select_u32(ok_m, f->epoch, *last_epoch);
    return ok;
}

PSEAL_HD_HEAVY void pseal_hwm1_bus32_seal(PsealBusFrame32 *f, uint8_t kind, uint32_t epoch,
                                          uint64_t k0, uint64_t k1) {
    pseal_bus32_seal(f, kind, epoch, k0, k1);
}

PSEAL_HD_HEAVY uint32_t pseal_hwm1_bus32_verify(const PsealBusFrame32 *f, uint8_t exp_kind,
                                                uint32_t *last_epoch, uint64_t k0, uint64_t k1) {
    return pseal_bus32_verify(f, exp_kind, last_epoch, k0, k1);
}

PSEAL_HD_HEAVY uint32_t pseal_passh_compute_tag26(uint32_t shard_id, uint32_t payload_lo,
                                                  uint32_t payload_hi, uint32_t meta6,
                                                  uint64_t k0, uint64_t k1) {
    uint8_t msg[16];
    pseal_store_le64(msg + 0u, ((uint64_t)shard_id) | ((uint64_t)payload_lo << 32u));
    pseal_store_le64(msg + 8u, ((uint64_t)payload_hi) | ((uint64_t)(meta6 & 0x3Fu) << 32u));
    uint64_t h = pseal_hwm1_mac64(msg, 16u, k0 ^ 0x50415353483236ULL, k1);
    return (uint32_t)((h ^ (h >> 26u)) & PSEAL_PASSH_TAG_MASK);
}

PSEAL_HD PsealParticle16 pseal_passh_pack(uint32_t shard_id, uint32_t payload_lo,
                                          uint32_t payload_hi, uint32_t meta6,
                                          uint64_t k0, uint64_t k1) {
    PsealParticle16 p;
    p.shard_id = shard_id;
    p.payload_lo = payload_lo;
    p.payload_hi = payload_hi;
    uint32_t tag26 = pseal_passh_compute_tag26(shard_id, payload_lo, payload_hi, meta6, k0, k1);
    p.meta_and_tag = ((meta6 & 0x3Fu) << PSEAL_PASSH_TAG_BITS) | tag26;
    return p;
}

PSEAL_HD uint32_t pseal_passh_verify(const PsealParticle16 *p, uint64_t k0, uint64_t k1) {
    uint32_t meta6 = (p->meta_and_tag >> PSEAL_PASSH_TAG_BITS) & 0x3Fu;
    uint32_t got26 = p->meta_and_tag & PSEAL_PASSH_TAG_MASK;
    uint32_t exp26 = pseal_passh_compute_tag26(p->shard_id, p->payload_lo, p->payload_hi, meta6, k0, k1);
    return pseal_ct_is_zero_u32(got26 ^ exp26);
}

/* ============================================================================
 * Zero-LUT Constant-Time GF(2^8) (x^8 + x^4 + x^3 + x + 1) & RS[16,12,5]
 * ============================================================================ */

PSEAL_HD uint8_t pseal_gf256_xtime(uint8_t a) {
    uint32_t aa = (uint32_t)a;
    uint32_t hi_m = 0u - ((aa >> 7u) & 1u);
    return (uint8_t)(((aa << 1u) ^ (0x1Bu & hi_m)) & 0xFFu);
}

PSEAL_HD_HEAVY uint8_t pseal_gf256_mul(uint8_t a, uint8_t b) {
    uint32_t acc = 0u;
    uint32_t aa = (uint32_t)a;
    uint32_t bb = (uint32_t)b;
    PSEAL_UNROLL
    for (uint32_t bit = 0u; bit < 8u; ++bit) {
        uint32_t add_m = 0u - (bb & 1u);
        acc ^= (aa & add_m);
        uint32_t hi_m = 0u - ((aa >> 7u) & 1u);
        aa = ((aa << 1u) ^ (0x1Bu & hi_m)) & 0xFFu;
        bb >>= 1u;
    }
    return (uint8_t)acc;
}

PSEAL_HD_HEAVY uint8_t pseal_gf256_inv(uint8_t a) {
    uint8_t a2   = pseal_gf256_mul(a, a);
    uint8_t a3   = pseal_gf256_mul(a2, a);
    uint8_t a6   = pseal_gf256_mul(a3, a3);
    uint8_t a12  = pseal_gf256_mul(a6, a6);
    uint8_t a14  = pseal_gf256_mul(a12, a2);
    uint8_t a15  = pseal_gf256_mul(a14, a);
    uint8_t a30  = pseal_gf256_mul(a15, a15);
    uint8_t a60  = pseal_gf256_mul(a30, a30);
    uint8_t a120 = pseal_gf256_mul(a60, a60);
    uint8_t a240 = pseal_gf256_mul(a120, a120);
    return pseal_gf256_mul(a240, a14);
}

/* Constant-time 4-bit exponentiation in GF(2^8) for exponents in [0, 15] */
PSEAL_HD_HEAVY uint8_t pseal_gf256_pow4(uint8_t base, uint32_t exp4) {
    uint8_t res = 1u;
    uint8_t cur = base;
    for (uint32_t bit = 0u; bit < 4u; ++bit) {
        uint32_t take_m = 0u - ((exp4 >> bit) & 1u);
        uint8_t prod = pseal_gf256_mul(res, cur);
        res = (uint8_t)pseal_ct_select_u32(take_m, (uint32_t)prod, (uint32_t)res);
        cur = pseal_gf256_mul(cur, cur);
    }
    return res;
}

/* Constant-time exponentiation in GF(2^8) for exponents in [0, 255] */
PSEAL_HD_HEAVY uint8_t pseal_gf256_pow(uint8_t base, uint32_t exp) {
    uint8_t res = 1u;
    uint8_t cur = base;
    for (uint32_t bit = 0u; bit < 8u; ++bit) {
        uint32_t take_m = 0u - ((exp >> bit) & 1u);
        uint8_t prod = pseal_gf256_mul(res, cur);
        res = (uint8_t)pseal_ct_select_u32(take_m, (uint32_t)prod, (uint32_t)res);
        cur = pseal_gf256_mul(cur, cur);
    }
    return res;
}

PSEAL_HD_HEAVY void pseal_rs16_encode(const uint8_t data12[12], uint8_t out16[16]) {
    pseal_ecc_heal w;
    w.g_hi[0] = 0u; w.g_lo[0] = 0u;
    w.rs_r0[0] = 0u; w.rs_r1[0] = 0u; w.rs_r2[0] = 0u; w.rs_r3[0] = 0u;
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 12u; ++i) {
        uint8_t b = data12[i];
        out16[i] = b;
        pseal_rs16_lfsr_step(&w, (int64_t)b);
    }
    out16[12] = (uint8_t)(w.rs_r3[0] & 0xFFu);
    out16[13] = (uint8_t)(w.rs_r2[0] & 0xFFu);
    out16[14] = (uint8_t)(w.rs_r1[0] & 0xFFu);
    out16[15] = (uint8_t)(w.rs_r0[0] & 0xFFu);
}

/* Single-pass zero-LUT constant-time xtime-Horner RS[16,12,5] syndromes (roots 1, 3, 5, 0x0F) */
PSEAL_HD_HEAVY void pseal_rs16_syndromes(const uint8_t cw[16], uint8_t syn[4]) {
    uint8_t s0 = 0u, s1 = 0u, s2 = 0u, s3 = 0u;
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint8_t b = cw[i];
        s0 ^= b;
        s1 = (uint8_t)((pseal_gf256_xtime(s1) ^ s1) ^ b);
        s2 = (uint8_t)((pseal_gf256_xtime(pseal_gf256_xtime(s2)) ^ s2) ^ b);
        uint8_t t2 = pseal_gf256_xtime(s3);
        uint8_t t4 = pseal_gf256_xtime(t2);
        uint8_t t8 = pseal_gf256_xtime(t4);
        s3 = (uint8_t)((s3 ^ t2 ^ t4 ^ t8) ^ b);
    }
    syn[0] = s0;
    syn[1] = s1;
    syn[2] = s2;
    syn[3] = s3;
}

/* Constant-time RS[16,12,5] 1..4 erasure healer via fixed 4x4 Vandermonde Gauss-Jordan */
PSEAL_HD_HEAVY uint32_t pseal_rs16_heal_erasures(uint8_t cw[16], uint16_t erasure_mask) {
    uint32_t e = pseal_ct_popcnt32((uint32_t)erasure_mask);
    uint32_t ok_e = pseal_ct_le_u32(e, 4u);

    uint32_t pos[4] = { 0u, 0u, 0u, 0u };
    uint32_t cur_slot = 0u;
    uint8_t work[16];
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint32_t is_er = ((uint32_t)erasure_mask >> i) & 1u;
        uint32_t er_m = 0u - is_er;
        work[i] = (uint8_t)(cw[i] & (uint8_t)(~er_m));
        PSEAL_UNROLL
        for (uint32_t s = 0u; s < 4u; ++s) {
            uint32_t write_m = er_m & pseal_ct_mask_eq_u32(cur_slot, s);
            pos[s] = pseal_ct_select_u32(write_m, i, pos[s]);
        }
        cur_slot += is_er;
    }

    uint8_t syn[4];
    pseal_rs16_syndromes(work, syn);

    /* Build 4x5 augmented Vandermonde system via 4x pow4 + squaring (8x fewer GF muls) */
    uint8_t M[4][5];
    uint32_t r0_act = pseal_ct_mask_lt_u32(0u, e);
    uint32_t r1_act = pseal_ct_mask_lt_u32(1u, e);
    uint32_t r2_act = pseal_ct_mask_lt_u32(2u, e);
    uint32_t r3_act = pseal_ct_mask_lt_u32(3u, e);
    PSEAL_UNROLL
    for (uint32_t c = 0u; c < 4u; ++c) {
        uint32_t c_act = pseal_ct_mask_lt_u32(c, e);
        uint8_t x1 = pseal_gf256_pow4(0x03u, 15u - pos[c]);
        uint8_t x2 = pseal_gf256_mul(x1, x1);
        uint8_t x3 = pseal_gf256_mul(x2, x1);
        M[0][c] = (uint8_t)pseal_ct_select_u32(r0_act & c_act, 1u,           pseal_ct_mask_eq_u32(0u, c) & 1u);
        M[1][c] = (uint8_t)pseal_ct_select_u32(r1_act & c_act, (uint32_t)x1, pseal_ct_mask_eq_u32(1u, c) & 1u);
        M[2][c] = (uint8_t)pseal_ct_select_u32(r2_act & c_act, (uint32_t)x2, pseal_ct_mask_eq_u32(2u, c) & 1u);
        M[3][c] = (uint8_t)pseal_ct_select_u32(r3_act & c_act, (uint32_t)x3, pseal_ct_mask_eq_u32(3u, c) & 1u);
    }
    M[0][4] = (uint8_t)(syn[0] & (uint8_t)r0_act);
    M[1][4] = (uint8_t)(syn[1] & (uint8_t)r1_act);
    M[2][4] = (uint8_t)(syn[2] & (uint8_t)r2_act);
    M[3][4] = (uint8_t)(syn[3] & (uint8_t)r3_act);

    /* Fixed 4x4 Gauss-Jordan elimination (no pivoting needed for Vandermonde!) */
    uint32_t piv_ok = 1u;
    PSEAL_UNROLL
    for (uint32_t col = 0u; col < 4u; ++col) {
        uint8_t piv = M[col][col];
        piv_ok &= pseal_ct_is_nz_u32((uint32_t)piv);
        uint8_t ipiv = pseal_gf256_inv(piv);
        PSEAL_UNROLL
        for (uint32_t j = col; j < 5u; ++j) {
            M[col][j] = pseal_gf256_mul(M[col][j], ipiv);
        }
        PSEAL_UNROLL
        for (uint32_t row = 0u; row < 4u; ++row) {
            uint32_t diff_row_m = ~pseal_ct_mask_eq_u32(row, col);
            uint8_t f = (uint8_t)(M[row][col] & (uint8_t)diff_row_m);
            PSEAL_UNROLL
            for (uint32_t j = col; j < 5u; ++j) {
                M[row][j] ^= pseal_gf256_mul(f, M[col][j]);
            }
        }
    }

    /* Apply recovered erasure magnitudes in constant time */
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint8_t corr = 0u;
        PSEAL_UNROLL
        for (uint32_t k = 0u; k < 4u; ++k) {
            uint32_t k_act = pseal_ct_mask_lt_u32(k, e);
            uint32_t match = k_act & pseal_ct_mask_eq_u32(pos[k], i);
            corr ^= (uint8_t)(M[k][4] & (uint8_t)match);
        }
        work[i] ^= corr;
    }

    uint8_t post_syn[4];
    pseal_rs16_syndromes(work, post_syn);
    uint32_t syn_zero = pseal_ct_is_zero_u32((uint32_t)post_syn[0] | (uint32_t)post_syn[1] |
                                             (uint32_t)post_syn[2] | (uint32_t)post_syn[3]);
    uint32_t success = ok_e & piv_ok & syn_zero;
    uint32_t succ_m = 0u - success;
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 16u; ++i) {
        cw[i] = (uint8_t)pseal_ct_select_u32(succ_m, (uint32_t)work[i], (uint32_t)cw[i]);
    }
    return success;
}

/* Constant-time RS[16,12,5] 1- or 2-byte silent corruption healer (unknown locations) */
PSEAL_HD_HEAVY uint32_t pseal_rs16_heal_errors(uint8_t cw[16], uint32_t *out_corrected) {
    uint8_t syn[4];
    pseal_rs16_syndromes(cw, syn);
    uint8_t s0 = syn[0], s1 = syn[1], s2 = syn[2], s3 = syn[3];
    uint32_t any_syn = pseal_ct_is_nz_u32((uint32_t)s0 | (uint32_t)s1 | (uint32_t)s2 | (uint32_t)s3);
    uint32_t clean_m = 0u - (1u ^ any_syn);

    /* Branch 1 & 2 algebraic setup (closed-form PGZ) */
    uint8_t det = (uint8_t)(pseal_gf256_mul(s0, s2) ^ pseal_gf256_mul(s1, s1));
    uint32_t det_zero_m = pseal_ct_mask_zero_u32((uint32_t)det);
    uint8_t x_one = pseal_gf256_mul(s1, pseal_gf256_inv(s0));
    uint32_t one_ok = pseal_ct_is_nz_u32((uint32_t)s0) &
                      pseal_ct_is_zero_u32((uint32_t)(pseal_gf256_mul(s1, x_one) ^ s2)) &
                      pseal_ct_is_zero_u32((uint32_t)(pseal_gf256_mul(s2, x_one) ^ s3));

    uint8_t idet = pseal_gf256_inv(det);
    uint8_t sig2 = pseal_gf256_mul((uint8_t)(pseal_gf256_mul(s2, s2) ^ pseal_gf256_mul(s1, s3)), idet);
    uint8_t sig1 = pseal_gf256_mul((uint8_t)(pseal_gf256_mul(s0, s3) ^ pseal_gf256_mul(s1, s2)), idet);

    /* Fused single-pass xtime-stepping Chien search for both 1-error & 2-error roots (0 pow calls!) */
    uint32_t pos_one = 0u, found_one = 0u;
    uint32_t p1 = 0u, p2 = 0u, root_cnt = 0u;
    uint8_t X1 = 1u, X2 = 2u;
    uint8_t xi = 1u; /* 3^0 at i = 15, stepping *3 -> 3^(15-i) */
    for (uint32_t step = 0u; step < 16u; ++step) {
        uint32_t i = 15u - step;
        uint32_t m1 = pseal_ct_mask_eq_u32((uint32_t)xi, (uint32_t)x_one);
        pos_one = pseal_ct_select_u32(m1, i, pos_one);
        found_one |= (m1 & 1u);

        uint8_t val = (uint8_t)(pseal_gf256_mul(xi, (uint8_t)(xi ^ sig1)) ^ sig2);
        uint32_t is_r = pseal_ct_is_zero_u32((uint32_t)val);
        uint32_t m_r1 = (0u - is_r) & pseal_ct_mask_eq_u32(root_cnt, 0u);
        uint32_t m_r2 = (0u - is_r) & pseal_ct_mask_eq_u32(root_cnt, 1u);
        p1 = pseal_ct_select_u32(m_r1, i, p1);
        X1 = (uint8_t)pseal_ct_select_u32(m_r1, (uint32_t)xi, (uint32_t)X1);
        p2 = pseal_ct_select_u32(m_r2, i, p2);
        X2 = (uint8_t)pseal_ct_select_u32(m_r2, (uint32_t)xi, (uint32_t)X2);
        root_cnt += is_r;

        xi = (uint8_t)(pseal_gf256_xtime(xi) ^ xi);
    }
    uint32_t use_one_m = (0u - any_syn) & det_zero_m & (0u - (one_ok & found_one));
    uint8_t y2 = pseal_gf256_mul((uint8_t)(s1 ^ pseal_gf256_mul(s0, X1)), pseal_gf256_inv((uint8_t)(X2 ^ X1)));
    uint8_t y1 = (uint8_t)(s0 ^ y2);
    uint32_t use_two_m = (0u - any_syn) & (~det_zero_m) & pseal_ct_mask_eq_u32(root_cnt, 2u);

    /* Apply selected candidate onto scratch copy and verify zero syndromes fail-closed */
    uint8_t work[16];
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 16u; ++i) {
        uint8_t d1 = (uint8_t)(s0 & (uint8_t)(use_one_m & pseal_ct_mask_eq_u32(i, pos_one)));
        uint8_t d2a = (uint8_t)(y1 & (uint8_t)(use_two_m & pseal_ct_mask_eq_u32(i, p1)));
        uint8_t d2b = (uint8_t)(y2 & (uint8_t)(use_two_m & pseal_ct_mask_eq_u32(i, p2)));
        work[i] = (uint8_t)(cw[i] ^ d1 ^ d2a ^ d2b);
    }
    uint8_t post[4];
    pseal_rs16_syndromes(work, post);
    uint32_t post_zero = pseal_ct_is_zero_u32((uint32_t)post[0] | (uint32_t)post[1] |
                                              (uint32_t)post[2] | (uint32_t)post[3]);
    uint32_t ok_m = clean_m | ((use_one_m | use_two_m) & (0u - post_zero));
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 16u; ++i) {
        cw[i] = (uint8_t)pseal_ct_select_u32(ok_m, (uint32_t)work[i], (uint32_t)cw[i]);
    }
    uint32_t nerr = pseal_ct_select_u32(use_one_m, 1u, pseal_ct_select_u32(use_two_m, 2u, 0u));
    if (out_corrected) {
        *out_corrected = nerr & ok_m;
    }
    return ok_m & 1u;
}

/* ============================================================================
 * Zero-LUT Constant-Time Extended Binary Golay [24, 12, 8] Codec
 * ============================================================================ */

PSEAL_HD uint32_t pseal_rotl11(uint32_t x, uint32_t r) {
    /* r in 0..10; branchless clamp for r >= 11 prevents shift UB on adversarial inputs */
    uint32_t in_rng = pseal_ct_mask_lt_u32(r, 11u);
    uint32_t sh = r & in_rng;
    uint32_t inv_sh = 11u - sh;
    uint32_t z_m = pseal_ct_mask_zero_u32(sh);
    uint32_t rot = ((x << sh) | (x >> inv_sh)) & 0x7FFu;
    return pseal_ct_select_u32(z_m, x & 0x7FFu, rot);
}

PSEAL_HD uint32_t pseal_golay_row_b(uint32_t r) {
    uint32_t last_m = pseal_ct_mask_eq_u32(r, 11u);
    uint32_t cyc = pseal_rotl11(PSEAL_GOLAY_BASE_B11, r & 15u) | 0x800u;
    return pseal_ct_select_u32(last_m, 0x7FFu, cyc);
}

PSEAL_HD uint32_t pseal_golay_row_bt(uint32_t r) {
    uint32_t last_m = pseal_ct_mask_eq_u32(r, 11u);
    uint32_t cyc = pseal_rotl11(PSEAL_GOLAY_BASE_BT11, r & 15u) | 0x800u;
    return pseal_ct_select_u32(last_m, 0x7FFu, cyc);
}

PSEAL_HD_HEAVY uint32_t pseal_golay_mul_b(uint32_t v12) {
    pseal_ecc_heal w;
    w.g_hi[0] = v12 & 0xFFFu;
    w.g_lo[0] = 0u;
    pseal_golay_feistel_b(&w);
    return w.g_lo[0] & 0xFFFu;
}

PSEAL_HD_HEAVY uint32_t pseal_golay_mul_bt(uint32_t v12) {
    pseal_ecc_heal w;
    w.g_hi[0] = 0u;
    w.g_lo[0] = v12 & 0xFFFu;
    pseal_golay_feistel_bt(&w);
    return w.g_hi[0] & 0xFFFu;
}

PSEAL_HD uint32_t pseal_golay24_encode(uint32_t data12) {
    uint32_t d = data12 & 0xFFFu;
    uint32_t p = pseal_golay_mul_b(d);
    return (d << 12u) | p;
}

/*
 * Strictly constant-time Kasami/IMLD decoder for Extended Binary Golay [24, 12, 8].
 * Heals 100% of 0..3-bit errors (2325/2325) and rejects 100% of 4-bit errors (10626/10626).
 * Uses running 1-bit cyclic shift for B/B^T rows (zero variable shifts, zero LUTs).
 * Returns 1 if valid/healed, 0 if unrecoverable (quarantine).
 */
PSEAL_HD_HEAVY uint32_t pseal_golay24_decode(uint32_t cw24, uint32_t *out_cw24, uint32_t *out_err_weight) {
    uint32_t hi = (cw24 >> 12u) & 0xFFFu;
    uint32_t lo = cw24 & 0xFFFu;
    uint32_t s = lo ^ pseal_golay_mul_b(hi);
    uint32_t s2 = pseal_golay_mul_bt(s);

    uint32_t found = 0u;
    uint32_t err_hi = 0u;
    uint32_t err_lo = 0u;

    /* Case 1: wt(s) <= 3 -> e = (0, s) */
    uint32_t w_s = pseal_ct_popcnt12(s);
    uint32_t m1 = 0u - ((w_s - 4u) >> 31u);
    err_hi = pseal_ct_select_u32(m1, 0u, err_hi);
    err_lo = pseal_ct_select_u32(m1, s, err_lo);
    found |= (m1 & 1u);

    /* Case 2: wt(s ^ B[i]) <= 2 -> e = (1 << i, s ^ B[i]), running 1-bit cyclic shift for i=0..10 */
    uint32_t cyc_b = PSEAL_GOLAY_BASE_B11;
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 11u; ++i) {
        uint32_t t = s ^ (cyc_b | 0x800u);
        uint32_t wt = pseal_ct_popcnt12(t);
        uint32_t m2 = (0u - ((wt - 3u) >> 31u)) & (found - 1u);
        err_hi = pseal_ct_select_u32(m2, (1u << i), err_hi);
        err_lo = pseal_ct_select_u32(m2, t, err_lo);
        found |= (m2 & 1u);
        cyc_b = ((cyc_b << 1u) | (cyc_b >> 10u)) & 0x7FFu;
    }
    {
        uint32_t t = s ^ 0x7FFu;
        uint32_t wt = pseal_ct_popcnt12(t);
        uint32_t m2 = (0u - ((wt - 3u) >> 31u)) & (found - 1u);
        err_hi = pseal_ct_select_u32(m2, (1u << 11u), err_hi);
        err_lo = pseal_ct_select_u32(m2, t, err_lo);
        found |= (m2 & 1u);
    }

    /* Case 3: wt(s2) <= 3 -> e = (s2, 0) */
    uint32_t w_s2 = pseal_ct_popcnt12(s2);
    uint32_t m3 = (0u - ((w_s2 - 4u) >> 31u)) & (found - 1u);
    err_hi = pseal_ct_select_u32(m3, s2, err_hi);
    err_lo = pseal_ct_select_u32(m3, 0u, err_lo);
    found |= (m3 & 1u);

    /* Case 4: wt(s2 ^ BT[i]) <= 2 -> e = (s2 ^ BT[i], 1 << i), running 1-bit cyclic shift for i=0..10 */
    uint32_t cyc_bt = PSEAL_GOLAY_BASE_BT11;
    PSEAL_UNROLL
    for (uint32_t i = 0u; i < 11u; ++i) {
        uint32_t t = s2 ^ (cyc_bt | 0x800u);
        uint32_t wt = pseal_ct_popcnt12(t);
        uint32_t m4 = (0u - ((wt - 3u) >> 31u)) & (found - 1u);
        err_hi = pseal_ct_select_u32(m4, t, err_hi);
        err_lo = pseal_ct_select_u32(m4, (1u << i), err_lo);
        found |= (m4 & 1u);
        cyc_bt = ((cyc_bt << 1u) | (cyc_bt >> 10u)) & 0x7FFu;
    }
    {
        uint32_t t = s2 ^ 0x7FFu;
        uint32_t wt = pseal_ct_popcnt12(t);
        uint32_t m4 = (0u - ((wt - 3u) >> 31u)) & (found - 1u);
        err_hi = pseal_ct_select_u32(m4, t, err_hi);
        err_lo = pseal_ct_select_u32(m4, (1u << 11u), err_lo);
        found |= (m4 & 1u);
    }

    uint32_t f_m = 0u - found;
    pseal_ecc_heal hw;
    hw.g_hi[0] = hi;
    hw.g_lo[0] = lo;
    pseal_golay_apply_heal(&hw, (int64_t)(err_hi & f_m), (int64_t)(err_lo & f_m));
    uint32_t healed_cw = ((hw.g_hi[0] & 0xFFFu) << 12u) | (hw.g_lo[0] & 0xFFFu);
    uint32_t wt_err = pseal_ct_popcnt12(err_hi & f_m) + pseal_ct_popcnt12(err_lo & f_m);

    if (out_cw24) *out_cw24 = pseal_ct_select_u32(f_m, healed_cw, cw24 & 0xFFFFFFu);
    if (out_err_weight) *out_err_weight = pseal_ct_select_u32(f_m, wt_err, 4u);
    return found;
}

/* ============================================================================
 * 1-Byte Highwayman Shard State [2b N3a trit | 3b bit-rot heat | 3b flux], Bus & MDL
 * ============================================================================ */

PSEAL_HD uint32_t pseal_shard_sat7(uint32_t v) {
    return pseal_ct_select_u32(pseal_ct_mask_lt_u32(v, 7u), v, 7u);
}

PSEAL_HD uint8_t pseal_shard_pack(uint32_t trit, uint32_t heat, uint32_t flux) {
    return (uint8_t)((trit & PSEAL_SHARD_TRIT_MASK) |
                     ((heat & PSEAL_SHARD_HEAT_MASK) << PSEAL_SHARD_HEAT_SHIFT) |
                     ((flux & PSEAL_SHARD_FLUX_MASK) << PSEAL_SHARD_FLUX_SHIFT));
}

PSEAL_HD uint32_t pseal_shard_trit(uint8_t s) {
    return (uint32_t)(s & PSEAL_SHARD_TRIT_MASK);
}

PSEAL_HD uint32_t pseal_shard_heat(uint8_t s) {
    return (uint32_t)((s >> PSEAL_SHARD_HEAT_SHIFT) & PSEAL_SHARD_HEAT_MASK);
}

PSEAL_HD uint32_t pseal_shard_flux(uint8_t s) {
    return (uint32_t)((s >> PSEAL_SHARD_FLUX_SHIFT) & PSEAL_SHARD_FLUX_MASK);
}

PSEAL_HD uint8_t pseal_n3a_get_state(const PsealCavity16K *cav, uint32_t shard_id) {
    return cav->shard_state[shard_id & (PSEAL_MAX_SHARDS - 1u)];
}

PSEAL_HD void pseal_n3a_set_state(PsealCavity16K *cav, uint32_t shard_id, uint8_t state) {
    cav->shard_state[shard_id & (PSEAL_MAX_SHARDS - 1u)] = state;
}

PSEAL_HD uint32_t pseal_n3a_get_trit(const PsealCavity16K *cav, uint32_t shard_id) {
    return pseal_shard_trit(cav->shard_state[shard_id & (PSEAL_MAX_SHARDS - 1u)]);
}

PSEAL_HD void pseal_n3a_update_state(PsealCavity16K *cav, uint32_t shard_id,
                                     uint32_t trit, uint32_t add_heat, uint32_t add_flux) {
    uint32_t idx = shard_id & (PSEAL_MAX_SHARDS - 1u);
    uint8_t prev = cav->shard_state[idx];
    uint32_t h = pseal_shard_sat7(pseal_shard_heat(prev) + add_heat);
    uint32_t f = pseal_shard_sat7(pseal_shard_flux(prev) + add_flux);
    cav->shard_state[idx] = pseal_shard_pack(trit, h, f);
}

PSEAL_HD void pseal_n3a_set_trit(PsealCavity16K *cav, uint32_t shard_id, uint32_t trit) {
    uint32_t idx = shard_id & (PSEAL_MAX_SHARDS - 1u);
    uint8_t prev = cav->shard_state[idx];
    cav->shard_state[idx] = pseal_shard_pack(trit, pseal_shard_heat(prev), pseal_shard_flux(prev));
}

PSEAL_HD uint32_t pseal_decide_bus(uint64_t working_set_bytes, uint32_t batch_size, uint32_t n3a_trit) {
    uint32_t is_vac = pseal_ct_mask_zero_u32(n3a_trit);
    uint32_t is_big = pseal_ct_mask_le_u32(65536u, batch_size);
    uint32_t ws_ok  = (uint32_t)(0ULL - pseal_ct_lt_u64(working_set_bytes, 524289ULL));
    uint32_t bs_ok  = pseal_ct_mask_le_u32(batch_size, 4096u);
    uint32_t cpu_m  = ws_ok & bs_ok & (~is_big);
    uint32_t route  = pseal_ct_select_u32(cpu_m, PSEAL_BUS_CPU_LOCAL, PSEAL_BUS_GPU_BATCH);
    return pseal_ct_select_u32(is_vac, PSEAL_BUS_N3A_VACUUM, route);
}

/* Hutter 2x MDL cutoff: strictly accepts iff bits_saved > 2 * delta_bits */
PSEAL_HD uint32_t pseal_hutter_mdl_accept(uint64_t bits_saved, uint64_t delta_bits) {
    uint64_t no_ovf = pseal_ct_lt_u64(delta_bits, 0x8000000000000000ULL);
    uint64_t twice  = delta_bits << 1u;
    uint64_t gt     = pseal_ct_lt_u64(twice, bits_saved);
    return (uint32_t)(no_ovf & gt);
}

/* Zero-LUT WAFOM direction vector generator (for APEX-100 carry-XOR QMC) */
PSEAL_HD uint64_t pseal_splitmix64(uint64_t x) {
    x += 0x9E3779B97F4A7C15ULL;
    x = (x ^ (x >> 30u)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27u)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31u);
}

PSEAL_HD uint64_t pseal_wafom_dir64(uint32_t bit_idx, uint64_t dim_salt) {
    return pseal_splitmix64(dim_salt ^ ((uint64_t)(bit_idx + 1u) * 0x9E3779B97F4A7C15ULL));
}

#endif /* PSEAL_ABI_H */
