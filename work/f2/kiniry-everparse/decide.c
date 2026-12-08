/*
 * decide.c: run the EverParse validators generated from a .3d module over
 * datagrams, and say for each whether it is a packet.
 *
 * Input, one datagram per line on standard input:
 *     <label> <hex octets, or -> <max_payload> <max_options> <pq_enabled>
 * Output, one line per datagram:
 *     <label> ACCEPT
 *     <label> REJECT <type>.<field>: <reason>
 *
 * This is the glue a codec built on the validators needs, and it is not
 * verified: it calls the Complete wrappers, so that trailing octets are
 * refused, and for an RRQ or WRQ it calls OptionList on the octets after the
 * mode, because 3d cannot size that list itself (see Tftp.3d).
 *
 * MODULE selects the generated module, for the mutant: compile with
 * -DMODULE=TftpMutant to use TftpMutantWrapper.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef MODULE
#define MODULE Tftp
#endif
#define CAT_(a, b) a##b
#define CAT(a, b) CAT_(a, b)
#define STR_(a) #a
#define STR(a) STR_(a)
#include STR(CAT(MODULE, Wrapper.h))

static char where[256];

/* The Complete wrappers call this with the deepest failure recorded. */
void CAT(MODULE, EverParseError)(const char *type, const char *field, const char *reason)
{
  snprintf(where, sizeof where, "%s.%s: %s", type, field, reason);
}

static int hexval(int c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

int main(void)
{
  static char line[1 << 17];
  static uint8_t buf[1 << 16];
  while (fgets(line, sizeof line, stdin)) {
    char label[128], hex[sizeof line];
    unsigned max_payload, max_options, pq;
    if (sscanf(line, "%127s %131071s %u %u %u", label, hex, &max_payload, &max_options, &pq) != 5) {
      fprintf(stderr, "decide: malformed input line\n");
      return 2;
    }
    size_t n = 0;
    if (strcmp(hex, "-") != 0) {
      size_t h = strlen(hex);
      if (h % 2 != 0 || h / 2 > sizeof buf) { fprintf(stderr, "decide: bad hex for %s\n", label); return 2; }
      for (size_t i = 0; i < h; i += 2) {
        int a = hexval(hex[i]), b = hexval(hex[i + 1]);
        if (a < 0 || b < 0) { fprintf(stderr, "decide: bad hex for %s\n", label); return 2; }
        buf[n++] = (uint8_t)(a * 16 + b);
      }
    }
    uint16_t count = 0;
    uint32_t options_at = 0;
    where[0] = '\0';
    BOOLEAN ok = CAT(MODULE, CheckCompletePacket)((uint32_t)n, (uint16_t)max_payload, (uint16_t)max_options,
                                                   (uint8_t)pq, &count, &options_at, buf, (uint32_t)n);
    if (ok && options_at != 0) {
      uint32_t rest = (uint32_t)n - options_at;
      ok = CAT(MODULE, CheckCompleteOptionList)(rest, (uint16_t)max_options, &count, buf + options_at, rest);
    }
    if (ok) printf("%s ACCEPT\n", label);
    else printf("%s REJECT %s\n", label, where[0] ? where : "(no field reported)");
  }
  return 0;
}
