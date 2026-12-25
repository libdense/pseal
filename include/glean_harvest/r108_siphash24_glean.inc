#ifndef GLEAN_SAID_BASE
#define GLEAN_SAID_BASE
#ifndef GLEAN_SAID
#define GLEAN_SAID
#endif
#include <stddef.h>
#include <stdint.h>
#if defined(__GNUC__) || defined(__clang__) || defined(__CUDACC__)
#define GLEAN_RESTRICT __restrict__
#else
#define GLEAN_RESTRICT
#endif
#ifdef __CUDACC__
#define GLEAN_HD __host__ __device__
#if defined(__CUDA_ARCH__) && (__CUDA_ARCH__ >= 800)
#define GLEAN_CUDA_LAUNCH_BOUNDS __launch_bounds__(256, 6)
#else
#define GLEAN_CUDA_LAUNCH_BOUNDS __launch_bounds__(256, 4)
#endif
#define GLEAN_STAGE_BARRIER() __syncthreads()
#else
#define GLEAN_HD
#define GLEAN_CUDA_LAUNCH_BOUNDS
#define GLEAN_STAGE_BARRIER() ((void)0)
#endif
#ifdef __cplusplus
#ifndef __auto_type
#define __auto_type auto
#endif
#endif
/* with GLEAN_TRUE every number the theorem asks for is looked at, and at the end it says how many were not so */
#ifdef GLEAN_TRUE
#include <stdio.h>
#include <string.h>
#ifdef __CUDACC__
__managed__ static unsigned long long glean_asked, glean_wrong;
#ifdef __CUDA_ARCH__
#define glean_true(c) ((void)(atomicAdd(&glean_asked, 1ULL), atomicAdd(&glean_wrong, (unsigned long long)(!(c)))))
#else
#define glean_true(c) ((void)(glean_asked++, glean_wrong += !(c)))
#endif
#else
static int64_t glean_asked, glean_wrong;
#define glean_true(c) ((void)(glean_asked++, glean_wrong += !(c)))
#endif
static __attribute__((destructor)) void glean_says(void) { fprintf(stderr, "%lld numbers were asked for and %lld of them were wrong\n", (long long)glean_asked, (long long)glean_wrong); }
static inline __attribute__((unused)) uint64_t glean_sum(const void *p, size_t n) {
    const unsigned char *b = (const unsigned char *)p;
    uint64_t h0 = UINT64_C(1469598103934665603), h1 = UINT64_C(1469598103934665603) ^ UINT64_C(0x9e3779b97f4a7c15);
    uint64_t h2 = UINT64_C(1469598103934665603) ^ UINT64_C(0xbf58476d1ce4e5b9), h3 = UINT64_C(1469598103934665603) ^ UINT64_C(0x94d049bb133111eb);
    size_t i = 0;
    for (; i + 32 <= n; i += 32) {
        uint64_t w0, w1, w2, w3;
        memcpy(&w0, b + i, 8); memcpy(&w1, b + i + 8, 8); memcpy(&w2, b + i + 16, 8); memcpy(&w3, b + i + 24, 8);
        h0 = (h0 ^ w0) * UINT64_C(1099511628211); h1 = (h1 ^ w1) * UINT64_C(1099511628211);
        h2 = (h2 ^ w2) * UINT64_C(1099511628211); h3 = (h3 ^ w3) * UINT64_C(1099511628211);
    }
    uint64_t h = (h0 ^ (h1 * UINT64_C(0x9e3779b97f4a7c15))) ^ (h2 * UINT64_C(0xbf58476d1ce4e5b9)) ^ (h3 * UINT64_C(0x94d049bb133111eb));
    for (; i < n; i++) h = (h ^ b[i]) * UINT64_C(1099511628211);
    return h;
}
#else
#define glean_true(c) ((void)0)
#endif
/* v + e in the m numbers from lo on, for a v that is one of them */
static inline __attribute__((unused)) GLEAN_HD int32_t glean_round(int32_t v, int64_t e, int32_t lo, int32_t m) {
    int64_t s = (int64_t)v + (e % (int64_t)m);
    s -= (int64_t)m & -(int64_t)(s >= (int64_t)lo + (int64_t)m);
    s += (int64_t)m & -(int64_t)(s < (int64_t)lo);
    return (int32_t)s;
}
#define GLEAN_SWAP(T, a, b) do { const T s_ = (a); (a) = (b); (b) = s_; } while (0)
#endif
#ifndef GLEAN_SAID_WHOLE64
#define GLEAN_SAID_WHOLE64
/* pure-integer 64-bit exact intrinsics (0-float, 0-FMA, 0-libm, hardware __umul64hi on CUDA, __uint128_t on 64-bit CPU, exact 32-bit split on wasm32) */
static inline __attribute__((unused)) GLEAN_HD int64_t glean_addl(int64_t a, int64_t b) { return (int64_t)((uint64_t)a + (uint64_t)b); }
static inline __attribute__((unused)) GLEAN_HD int64_t glean_subl(int64_t a, int64_t b) { return (int64_t)((uint64_t)a - (uint64_t)b); }
static inline __attribute__((unused)) GLEAN_HD int64_t glean_mull(int64_t a, int64_t b) { return (int64_t)((uint64_t)a * (uint64_t)b); }
static inline __attribute__((unused)) GLEAN_HD int64_t glean_shll(int64_t a, int64_t s) { return (int64_t)((uint64_t)a << (s & 63)); }
static inline __attribute__((unused)) GLEAN_HD int64_t glean_shrl(int64_t a, int64_t s) { return (int64_t)((uint64_t)a >> (s & 63)); }
static inline __attribute__((unused)) GLEAN_HD int64_t glean_mulhi64(int64_t a, int64_t b) {
    const uint64_t ua = (uint64_t)a, ub = (uint64_t)b;
#if defined(__CUDA_ARCH__)
    return (int64_t)__umul64hi(ua, ub);
#elif defined(__SIZEOF_INT128__) && !defined(__wasm32__)
    return (int64_t)(((unsigned __int128)ua * (unsigned __int128)ub) >> 64);
#else
    const uint64_t a0 = (uint32_t)ua, a1 = ua >> 32, b0 = (uint32_t)ub, b1 = ub >> 32;
    const uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
    const uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
    return (int64_t)(p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32));
#endif
}
static inline __attribute__((unused)) GLEAN_HD int64_t glean_mod_add(int64_t a, int64_t b, int64_t m) {
    const uint64_t ua = (uint64_t)a, ub = (uint64_t)b, um = (uint64_t)m;
    const uint64_t wrap = (uint64_t)(ua >= (um - ub));
    return (int64_t)(ua + ub - (um & (UINT64_C(0) - wrap)));
}
static inline __attribute__((unused)) GLEAN_HD int64_t glean_mod_sub(int64_t a, int64_t b, int64_t m) {
    const uint64_t ua = (uint64_t)a, ub = (uint64_t)b, um = (uint64_t)m;
    const uint64_t borrow = (uint64_t)(ua < ub);
    return (int64_t)(ua - ub + (um & (UINT64_C(0) - borrow)));
}
#endif
static inline __attribute__((unused)) GLEAN_HD int64_t sh_rol64(int64_t x, int64_t r) { return glean_shll(x, r) ^ glean_shrl(x, (64 - r)); }
static inline __attribute__((unused)) GLEAN_HD int64_t sh_ror64(int64_t x, int64_t r) { return glean_shrl(x, r) ^ glean_shll(x, (64 - r)); }
typedef struct r108_siphash_world {
    uint64_t v0[1];
    uint64_t v1[1];
    uint64_t v2[1];
    uint64_t v3[1];
} r108_siphash_world;
_Static_assert(sizeof(r108_siphash_world) == sizeof(uint64_t) * (1) + sizeof(uint64_t) * (1) + sizeof(uint64_t) * (1) + sizeof(uint64_t) * (1), "every byte is a register's");
static inline __attribute__((unused)) GLEAN_HD void siphash_round(r108_siphash_world *w) {
    {
        uint64_t t_0 = 0;
        w->v0[0] = (uint64_t)((uint64_t)w->v0[0] + (uint64_t)(w->v1[0]));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v1[0], 13)));
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(sh_ror64(t_0, 13)));
        GLEAN_SWAP(uint64_t, w->v1[0], t_0);
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(w->v0[0]));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v0[0], 32)));
        w->v0[0] = (uint64_t)((uint64_t)w->v0[0] ^ (uint64_t)(sh_ror64(t_0, 32)));
        GLEAN_SWAP(uint64_t, w->v0[0], t_0);
        w->v2[0] = (uint64_t)((uint64_t)w->v2[0] + (uint64_t)(w->v3[0]));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v3[0], 16)));
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(sh_ror64(t_0, 16)));
        GLEAN_SWAP(uint64_t, w->v3[0], t_0);
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(w->v2[0]));
        w->v0[0] = (uint64_t)((uint64_t)w->v0[0] + (uint64_t)(w->v3[0]));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v3[0], 21)));
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(sh_ror64(t_0, 21)));
        GLEAN_SWAP(uint64_t, w->v3[0], t_0);
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(w->v0[0]));
        w->v2[0] = (uint64_t)((uint64_t)w->v2[0] + (uint64_t)(w->v1[0]));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v1[0], 17)));
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(sh_ror64(t_0, 17)));
        GLEAN_SWAP(uint64_t, w->v1[0], t_0);
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(w->v2[0]));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v2[0], 32)));
        w->v2[0] = (uint64_t)((uint64_t)w->v2[0] ^ (uint64_t)(sh_ror64(t_0, 32)));
        GLEAN_SWAP(uint64_t, w->v2[0], t_0);
        glean_true(t_0 == 0);
    }
}
static inline __attribute__((unused)) GLEAN_HD void siphash_round_back(r108_siphash_world *w) {
    {
        uint64_t t_0 = 0;
        GLEAN_SWAP(uint64_t, w->v2[0], t_0);
        w->v2[0] = (uint64_t)((uint64_t)w->v2[0] ^ (uint64_t)(sh_ror64(t_0, 32)));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v2[0], 32)));
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(w->v2[0]));
        GLEAN_SWAP(uint64_t, w->v1[0], t_0);
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(sh_ror64(t_0, 17)));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v1[0], 17)));
        w->v2[0] = (uint64_t)((uint64_t)w->v2[0] - (uint64_t)(w->v1[0]));
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(w->v0[0]));
        GLEAN_SWAP(uint64_t, w->v3[0], t_0);
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(sh_ror64(t_0, 21)));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v3[0], 21)));
        w->v0[0] = (uint64_t)((uint64_t)w->v0[0] - (uint64_t)(w->v3[0]));
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(w->v2[0]));
        GLEAN_SWAP(uint64_t, w->v3[0], t_0);
        w->v3[0] = (uint64_t)((uint64_t)w->v3[0] ^ (uint64_t)(sh_ror64(t_0, 16)));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v3[0], 16)));
        w->v2[0] = (uint64_t)((uint64_t)w->v2[0] - (uint64_t)(w->v3[0]));
        GLEAN_SWAP(uint64_t, w->v0[0], t_0);
        w->v0[0] = (uint64_t)((uint64_t)w->v0[0] ^ (uint64_t)(sh_ror64(t_0, 32)));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v0[0], 32)));
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(w->v0[0]));
        GLEAN_SWAP(uint64_t, w->v1[0], t_0);
        w->v1[0] = (uint64_t)((uint64_t)w->v1[0] ^ (uint64_t)(sh_ror64(t_0, 13)));
        t_0 = (uint64_t)((uint64_t)t_0 ^ (uint64_t)(sh_rol64(w->v1[0], 13)));
        w->v0[0] = (uint64_t)((uint64_t)w->v0[0] - (uint64_t)(w->v1[0]));
        glean_true(t_0 == 0);
    }
}
