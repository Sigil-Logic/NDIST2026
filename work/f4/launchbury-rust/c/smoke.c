/*
 * smoke.c - Links the Rust F4 (libpqt_integrity.a) against the C header pqt_integrity.h and runs
 * one round trip from C: init, wrap a DATA, unwrap it, check PASS and that the payload is a view
 * of the original, then a bad tag (DROP), and wipe.  Shows the Rust part composes through the
 * ABI rules of icd/07-c-api.md.  The provider's MAC is a toy, not a MAC.
 */
#include <pqtftp/pqt_integrity.h>
#include <stdio.h>
#include <string.h>

static pqt_status toy_mac(void *ctx, const uint8_t key[PQT_KEY_LEN], pqt_parts msg, uint8_t tag_out[PQT_TAG_LEN])
{
    (void)ctx;
    memcpy(tag_out, key, PQT_TAG_LEN);
    size_t n = 0;
    for (size_t i = 0; i < msg.count; i++)
        for (size_t j = 0; j < msg.part[i].len; j++, n++)
            tag_out[n % PQT_TAG_LEN] = (uint8_t)(tag_out[n % PQT_TAG_LEN] * 31u + msg.part[i].ptr[j] + 1u);
    return PQT_OK;
}

static pqt_status toy_verify(void *ctx, const uint8_t key[PQT_KEY_LEN], pqt_parts msg, const uint8_t tag[PQT_TAG_LEN], pqt_flag *valid)
{
    uint8_t t[PQT_TAG_LEN], d = 0;
    toy_mac(ctx, key, msg, t);
    for (size_t i = 0; i < PQT_TAG_LEN; i++) d |= (uint8_t)(t[i] ^ tag[i]);
    *valid = d == 0;
    return PQT_OK;
}

static void toy_wipe(void *ctx, void *p, size_t len)
{
    (void)ctx;
    volatile uint8_t *q = p;
    while (len--) *q++ = 0;
}

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

int main(void)
{
    static _Alignas(PQT_STATE_ALIGN) uint8_t mem[512];
    pqt_crypto_ops ops;
    memset(&ops, 0, sizeof ops);
    ops.mac = toy_mac;
    ops.mac_verify = toy_verify;
    ops.wipe = toy_wipe;
    pqt_xfer_keys keys;
    memset(keys.data_key, 0x11, sizeof keys.data_key);
    memset(keys.ack_key, 0x22, sizeof keys.ack_key);

    CHECK(pqt_integ_state_size() <= sizeof mem);
    CHECK(strcmp(pqt_integrity_info()->part, "F4") == 0);

    pqt_integ *g = NULL;
    CHECK(pqt_integ_init(mem, sizeof mem, &ops, &keys, 0, &g) == PQT_E_INVALID_ARGUMENT && g == NULL);
    CHECK(pqt_integ_init(mem, sizeof mem, &ops, &keys, 2, &g) == PQT_OK && g != NULL);

    static const uint8_t data[] = "firmware block one";
    pqt_packet plain, wrapped, out;
    memset(&plain, 0, sizeof plain);
    plain.opcode = PQT_OP_DATA;
    plain.block = 1;
    plain.payload.ptr = data;
    plain.payload.len = sizeof data - 1;

    CHECK(pqt_integ_wrap(g, &plain, &wrapped) == PQT_OK);
    CHECK(wrapped.opcode == PQT_OP_ADATA && wrapped.tag.len == PQT_TAG_LEN);
    CHECK(wrapped.payload.ptr == data && wrapped.payload.len == plain.payload.len);

    pqt_integ_verdict v = 0;
    CHECK(pqt_integ_unwrap(g, &wrapped, &out, &v) == PQT_OK && v == PQT_INTEG_PASS);
    CHECK(out.opcode == PQT_OP_DATA && out.block == 1 && out.payload.ptr == data && out.tag.len == 0);

    uint8_t bad[PQT_TAG_LEN];
    memcpy(bad, wrapped.tag.ptr, PQT_TAG_LEN);
    bad[0] ^= 1;
    wrapped.tag.ptr = bad;
    CHECK(pqt_integ_unwrap(g, &wrapped, &out, &v) == PQT_OK && v == PQT_INTEG_DROP);

    pqt_integ_wipe(g);
    CHECK(pqt_integ_wrap(g, &plain, &wrapped) == PQT_E_STATE);
    printf("ok   C smoke test: sizeof(pqt_packet) = %zu, state %zu octets, round trip PASS, bad tag DROP, wipe refuses\n",
           sizeof(pqt_packet), pqt_integ_state_size());
    return 0;
}
