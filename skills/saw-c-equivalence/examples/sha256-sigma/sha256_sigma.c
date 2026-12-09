/* SHA-256 logical functions, FIPS 180-4 section 4.1.2, and the round temporaries T1, T2 (section 6.2.2). */
#include <stdint.h>
#include "sha256_sigma.h"

static inline uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

/* noinline: the helpers are proved on their own and used as overrides in the T1/T2 proofs */
__attribute__((noinline)) uint32_t sha256_ch(uint32_t x, uint32_t y, uint32_t z)  { return (x & y) ^ (~x & z); }
__attribute__((noinline)) uint32_t sha256_maj(uint32_t x, uint32_t y, uint32_t z) { return (x & y) ^ (x & z) ^ (y & z); }
__attribute__((noinline)) uint32_t sha256_bsig0(uint32_t x) { return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22); }
__attribute__((noinline)) uint32_t sha256_bsig1(uint32_t x) { return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25); }
__attribute__((noinline)) uint32_t sha256_ssig0(uint32_t x) { return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3); }
__attribute__((noinline)) uint32_t sha256_ssig1(uint32_t x) { return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10); }

uint32_t sha256_t1(uint32_t e, uint32_t f, uint32_t g, uint32_t h, uint32_t k, uint32_t w) {
    return h + sha256_bsig1(e) + sha256_ch(e, f, g) + k + w;
}

uint32_t sha256_t2(uint32_t a, uint32_t b, uint32_t c) {
    return sha256_bsig0(a) + sha256_maj(a, b, c);
}
