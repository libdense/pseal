#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>

#include "pseal_optimal_codes.h"

int main(void) {
    /* 1. Verify A(8,3)=20 min_dist >= 3 + 100% 1-bit error correction on all 20*(1+8)=180 balls */
    uint32_t md_a83 = 99u;
    for (uint32_t i = 0u; i < 20u; ++i)
        for (uint32_t j = i + 1u; j < 20u; ++j) {
            uint32_t d = pseal_code_popc32((uint32_t)(pseal_a8_3_word(i) ^ pseal_a8_3_word(j)));
            if (d < md_a83) md_a83 = d;
        }
    int ecc_ok = 1;
    for (uint32_t i = 0u; i < 20u; ++i) {
        uint8_t cw = pseal_a8_3_word(i);
        if (pseal_a8_3_decode(cw) != (int)i) ecc_ok = 0;
        for (uint32_t b = 0u; b < 8u; ++b)
            if (pseal_a8_3_decode((uint8_t)(cw ^ (1u << b))) != (int)i) ecc_ok = 0;
    }

    /* 2. Verify A(8,4,4)=14 constant weight 4 & min_dist >= 4 */
    uint32_t md_a844 = 99u;
    int wt_ok = 1;
    for (uint32_t i = 0u; i < 14u; ++i) {
        if (pseal_code_popc32((uint32_t)pseal_a8_4_4_word(i)) != 4u) wt_ok = 0;
        for (uint32_t j = i + 1u; j < 14u; ++j) {
            uint32_t d = pseal_code_popc32((uint32_t)(pseal_a8_4_4_word(i) ^ pseal_a8_4_4_word(j)));
            if (d < md_a844) md_a844 = d;
        }
    }

    /* 3. Verify K(5,1)=7 covers all 32 vectors & K(6,1)=12 covers all 64 vectors within radius 1 */
    int cov5 = 1;
    for (uint32_t x = 0u; x < 32u; ++x) {
        int hit = 0;
        for (uint32_t i = 0u; i < 7u; ++i)
            if (pseal_code_popc32(x ^ (uint32_t)pseal_k5_1_word(i)) <= 1u) { hit = 1; break; }
        cov5 &= hit;
    }
    int cov6 = 1;
    for (uint32_t x = 0u; x < 64u; ++x) {
        int hit = 0;
        for (uint32_t i = 0u; i < 12u; ++i)
            if (pseal_code_popc32(x ^ (uint32_t)pseal_k6_1_word(i)) <= 1u) { hit = 1; break; }
        cov6 &= hit;
    }

    printf("PSEAL_OPTIMAL_CODES: A(8,3)=20(d=%u,ecc=%d) A(8,4,4)=14(wt4=%d,d=%u) K(5,1)=7(cov=%d) K(6,1)=12(cov=%d)\n",
           md_a83, ecc_ok, wt_ok, md_a844, cov5, cov6);
    return (md_a83 >= 3u && ecc_ok && wt_ok && md_a844 >= 4u && cov5 && cov6) ? 0 : 1;
}
