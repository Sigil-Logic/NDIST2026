extern "C" {
#include "pqtftp/pqt_common.h"
uint32_t spike_first(pqt_bytes b);
uint32_t spike_sum(const uint8_t *p, size_t n);
void *spike_cast(void *mem);
}
namespace { struct State { uint32_t a; uint8_t key[4]; }; }

uint32_t spike_first(pqt_bytes b) { return b.len == 0 ? 0u : b.ptr[0]; }

uint32_t spike_sum(const uint8_t *p, size_t n) {
  uint32_t s = 0;
  for (size_t i = 0; i < n; i++) { s += p[i]; }
  return s;
}

void *spike_cast(void *mem) {
  State *s = static_cast<State *>(mem);
  s->a = 1;
  State t = *s;      // struct-with-array copy
  *s = t;
  return s;
}
