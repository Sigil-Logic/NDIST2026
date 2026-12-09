#include <stdint.h>
uint32_t sha256_ch(uint32_t x, uint32_t y, uint32_t z);
uint32_t sha256_maj(uint32_t x, uint32_t y, uint32_t z);
uint32_t sha256_bsig0(uint32_t x);
uint32_t sha256_bsig1(uint32_t x);
uint32_t sha256_ssig0(uint32_t x);
uint32_t sha256_ssig1(uint32_t x);
uint32_t sha256_t1(uint32_t e, uint32_t f, uint32_t g, uint32_t h, uint32_t k, uint32_t w);
uint32_t sha256_t2(uint32_t a, uint32_t b, uint32_t c);
