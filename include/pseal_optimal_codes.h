#ifndef PSEAL_OPTIMAL_CODES_H
#define PSEAL_OPTIMAL_CODES_H

/*
 * pseal_optimal_codes.h — Zero-LUT Scalar-Packed Optimal Binary ECC & Covering Codebooks
 * Harvested from levinspace 160-wave campaign (R116, R213, R214):
 *   - A(8, 3) = 20:     Optimal nonlinear binary ECC (+25% over linear 16; 3 scalar uint64_t words, 0 LUT!)
 *   - A(8, 4, 4) = 14:  Optimal constant-weight binary code (2 scalar uint64_t words, 0 LUT!)
 *   - K(5, 1) = 7:      Optimal radius-1 covering code (1 scalar uint64_t word, 0 LUT!)
 *   - K(6, 1) = 12:     Optimal radius-1 covering code (2 scalar uint64_t words, 0 LUT!)
 * 0 static const arrays (SoftspaceOracle v6/v8 --strict-zero-lut 10000 bp), 0 heap, 0 FMA.
 */
#include <stdint.h>

#ifdef __CUDACC__
#define PSEAL_CODE_HD __host__ __device__
#else
#define PSEAL_CODE_HD
#endif

static inline PSEAL_CODE_HD uint32_t pseal_code_popc32(uint32_t x) {
#ifdef __CUDA_ARCH__
    return (uint32_t)__popc(x);
#else
    return (uint32_t)__builtin_popcount(x);
#endif
}

/* A(8, 3) = 20 nonlinear binary codewords (idx in 0..19; bounds-safe, 0 shift UB) */
static inline PSEAL_CODE_HD uint8_t pseal_a8_3_word(uint32_t idx) {
    if (idx >= 20u) return 0u;
    const uint64_t w0 = 0x10175e2f7b9dcf43ULL; /* [0..7]:  43 cf 9d 7b 2f 5e 17 10 */
    const uint64_t w1 = 0x2275a5093cf686d1ULL; /* [8..15]: d1 86 f6 3c 09 a5 75 22 */
    const uint64_t w2 = 0x0000000044b39ae9ULL; /* [16..19]: e9 9a b3 44 */
    if (idx < 8u)  return (uint8_t)((w0 >> (idx * 8u)) & 0xffu);
    if (idx < 16u) return (uint8_t)((w1 >> ((idx - 8u) * 8u)) & 0xffu);
    return (uint8_t)((w2 >> ((idx - 16u) * 8u)) & 0xffu);
}

/* A(8, 4, 4) = 14 constant-weight-4 binary codewords (idx in 0..13; bounds-safe) */
static inline PSEAL_CODE_HD uint8_t pseal_a8_4_4_word(uint32_t idx) {
    if (idx >= 14u) return 0u;
    const uint64_t w0 = 0x8d7269554e3c271bULL; /* [0..7]:  1b 27 3c 4e 55 69 72 8d */
    const uint64_t w1 = 0x0000e4d8c3b1aa96ULL; /* [8..13]: 96 aa b1 c3 d8 e4 */
    if (idx < 8u) return (uint8_t)((w0 >> (idx * 8u)) & 0xffu);
    return (uint8_t)((w1 >> ((idx - 8u) * 8u)) & 0xffu);
}

/* K(5, 1) = 7 radius-1 covering codewords in Z_2^5 (idx in 0..6; bounds-safe) */
static inline PSEAL_CODE_HD uint8_t pseal_k5_1_word(uint32_t idx) {
    if (idx >= 7u) return 0u;
    const uint64_t w0 = 0x001c1b15100b0906ULL; /* [0..6]: 06 09 0b 10 15 1b 1c */
    return (uint8_t)((w0 >> (idx * 8u)) & 0x1fu);
}

/* K(6, 1) = 12 radius-1 covering codewords in Z_2^6 (idx in 0..11; bounds-safe) */
static inline PSEAL_CODE_HD uint8_t pseal_k6_1_word(uint32_t idx) {
    if (idx >= 12u) return 0u;
    const uint64_t w0 = 0x25221d1a130b0600ULL; /* [0..7]:  00 06 0b 13 1a 1d 22 25 */
    const uint64_t w1 = 0x000000003f39342cULL; /* [8..11]: 2c 34 39 3f */
    if (idx < 8u) return (uint8_t)((w0 >> (idx * 8u)) & 0x3fu);
    return (uint8_t)((w1 >> ((idx - 8u) * 8u)) & 0x3fu);
}

/* Nearest-codeword single-bit error correction decoder for A(8,3)=20 (returns codeword index 0..19 or -1) */
static inline PSEAL_CODE_HD int pseal_a8_3_decode(uint8_t rx) {
    for (uint32_t i = 0u; i < 20u; ++i) {
        if (pseal_code_popc32((uint32_t)(rx ^ pseal_a8_3_word(i))) <= 1u) return (int)i;
    }
    return -1;
}

#endif /* PSEAL_OPTIMAL_CODES_H */
