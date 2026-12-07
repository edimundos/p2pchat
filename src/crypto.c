/* crypto.c - see crypto.h for the scheme. */
#include "crypto.h"
#include "proto.h"
#include "util.h"

#include <stdio.h>
#include <string.h>

void room_derive(const char *room, uint8_t room_key[32],
                 uint8_t signal_key[32], char tag_hex[17])
{
    char buf[256];
    int n = snprintf(buf, sizeof buf, "p2pchat-room-v1:%s", room);
    crypto_blake2b(room_key, 32, (const uint8_t *)buf, (size_t)n);

    /* separate keys for separate jobs, all derived from the room key */
    crypto_blake2b_keyed(signal_key, 32, room_key, 32, (const uint8_t *)"signal", 6);
    uint8_t tag[8];
    crypto_blake2b_keyed(tag, 8, room_key, 32, (const uint8_t *)"topic", 5);
    to_hex(tag, 8, tag_hex);   /* public MQTT topic name; reveals nothing */
}

void kx_keypair(uint8_t sk[32], uint8_t pk[32])
{
    random_bytes(sk, 32);
    crypto_x25519_public_key(pk, sk);
}

void session_derive(session_t *s, const uint8_t room_key[32],
                    const uint8_t sk[32], const uint8_t pk[32],
                    const uint8_t their_pk[32])
{
    uint8_t shared[32], msg[10 + 32 + 64], keys[64], code[3];
    int i_am_low = memcmp(pk, their_pk, 32) < 0;

    crypto_x25519(shared, sk, their_pk);
    memcpy(msg, "p2pchat-v1", 10);
    memcpy(msg + 10, shared, 32);
    memcpy(msg + 42, i_am_low ? pk : their_pk, 32);
    memcpy(msg + 74, i_am_low ? their_pk : pk, 32);
    crypto_blake2b_keyed(keys, 64, room_key, 32, msg, sizeof msg);

    memcpy(s->tx, i_am_low ? keys : keys + 32, 32);
    memcpy(s->rx, i_am_low ? keys + 32 : keys, 32);
    s->txn = s->rxn = 0;

    /* both sides compute the same code; compare it by voice to rule out
     * a man in the middle */
    crypto_blake2b(code, 3, keys, 64);
    to_hex(code, 3, s->code);

    crypto_wipe(shared, sizeof shared);
    crypto_wipe(keys, sizeof keys);
    crypto_wipe(msg, sizeof msg);
}

static void make_nonce(uint8_t nonce[24], uint64_t n)
{
    memset(nonce, 0, 24);
    for (int i = 0; i < 8; i++) nonce[i] = (uint8_t)(n >> (8 * i));
}

size_t record_seal(session_t *s, uint8_t *out, uint8_t type,
                   const uint8_t *data, size_t len)
{
    uint32_t ct_len = (uint32_t)(1 + len);
    uint8_t *hdr = out, *mac = out + REC_HDR, *ct = out + REC_HDR + REC_MAC;
    uint8_t nonce[24];

    hdr[0] = (uint8_t)(ct_len >> 24); hdr[1] = (uint8_t)(ct_len >> 16);
    hdr[2] = (uint8_t)(ct_len >> 8);  hdr[3] = (uint8_t)ct_len;
    ct[0] = type;                           /* encrypted in place below */
    if (len) memcpy(ct + 1, data, len);

    make_nonce(nonce, s->txn++);
    crypto_aead_lock(ct, mac, s->tx, nonce, hdr, REC_HDR, ct, ct_len);
    return REC_HDR + REC_MAC + ct_len;
}

int record_open(session_t *s, const uint8_t hdr[4], const uint8_t mac[16],
                const uint8_t *ct, size_t ct_len, uint8_t *pt)
{
    uint8_t nonce[24];
    make_nonce(nonce, s->rxn);
    if (crypto_aead_unlock(pt, mac, s->rx, nonce, hdr, REC_HDR, ct, ct_len) != 0)
        return -1;
    s->rxn++;
    return 0;
}

size_t signal_seal(const uint8_t key[32], const uint8_t *msg, size_t n, uint8_t *out)
{
    random_bytes(out, 24);
    crypto_aead_lock(out + 40, out + 24, key, out, NULL, 0, msg, n);
    return n + 40;
}

int signal_open(const uint8_t key[32], const uint8_t *in, size_t n, uint8_t *out)
{
    if (n < 40) return -1;
    if (crypto_aead_unlock(out, in + 24, key, in, NULL, 0, in + 40, n - 40) != 0)
        return -1;
    return (int)(n - 40);
}

void filehash_init(filehash_t *h)                       { crypto_blake2b_init(h, 32); }
void filehash_update(filehash_t *h, const uint8_t *d, size_t n) { crypto_blake2b_update(h, d, n); }
void filehash_final(filehash_t *h, uint8_t out[32])     { crypto_blake2b_final(h, out); }
