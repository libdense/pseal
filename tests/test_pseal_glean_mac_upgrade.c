#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "pseal_glean_mac_upgrade.h"

int main(void) {
    const uint64_t k0 = 0x0706050403020100ULL, k1 = 0x0f0e0d0c0b0a0908ULL;
    const uint64_t m0 = 0x0706050403020100ULL, m1 = (15ULL << 56u) | 0x000e0d0c0b0a0908ULL;
    int v_sip24 = (pseal_glean_tag(0u, k0, k1, m0, m1) == 0xa129ca6149be45e5ULL) ? 1 : 0;

    int tamper_caught = 0;
    for (uint32_t algo = 0u; algo < 3u; ++algo) {
        PsealGleanReceipt32 rc = { PSEAL_GLEAN_MAGIC, algo, 0xdeadbeefcafebabeULL, 0x0123456789abcdefULL, 0ULL };
        pseal_glean_seal(&rc, k0, k1);
        if (!pseal_glean_verify_inbound(&rc, k0, k1)) return 2;
        uint8_t raw[32];
        memcpy(raw, &rc, 32u);
        for (uint32_t bit = 0u; bit < 256u; ++bit) {
            uint8_t bad[32];
            memcpy(bad, raw, 32u);
            bad[bit >> 3u] ^= (uint8_t)(1u << (bit & 7u));
            PsealGleanReceipt32 brc;
            memcpy(&brc, bad, 32u);
            if (!pseal_glean_verify_inbound(&brc, k0, k1)) tamper_caught++;
        }
    }
    printf("PSEAL_GLEAN_MAC_UPGRADE: sip24_vec=%d | 3-algo_tamper=%d/768\n", v_sip24, tamper_caught);
    return (v_sip24 && tamper_caught == 768) ? 0 : 1;
}
