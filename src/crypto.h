/* crypto.h - key exchange and authenticated encryption (Monocypher).
 *
 *  room key   = BLAKE2b("p2pchat-room-v1:" + room password)
 *  per connection: each side makes a fresh X25519 key pair, sends the public
 *  key in HELLO, and both compute
 *      shared = X25519(my secret, their public)
 *      keys   = BLAKE2b-512(key = room key, "p2pchat-v1" | shared | pkLow | pkHigh)
 *  The first 32 bytes encrypt pkLow->pkHigh traffic, the last 32 the other way.
 *  A peer that does not know the room password derives other keys, so its
 *  first record fails to decrypt and the connection is dropped.
 */
#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>
#include "vendor/monocypher.h"

typedef struct {
    uint8_t  tx[32], rx[32];   /* send key, receive key          */
    uint64_t txn, rxn;         /* message counters = nonces       */
    char     code[8];          /* short "safety code" to compare  */
} session_t;

void room_derive(const char *room, uint8_t room_key[32],
                 uint8_t signal_key[32], char tag_hex[17]);

void kx_keypair(uint8_t sk[32], uint8_t pk[32]);
void session_derive(session_t *s, const uint8_t room_key[32],
                    const uint8_t sk[32], const uint8_t pk[32],
                    const uint8_t their_pk[32]);

/* Encrypt one record into out (needs REC_HDR + REC_MAC + 1 + len bytes).
 * Returns the number of bytes written. */
size_t record_seal(session_t *s, uint8_t *out, uint8_t type,
                   const uint8_t *data, size_t len);
/* Decrypt: hdr = 4-byte length, mac, ct of ct_len bytes -> pt. 0 ok, -1 forged. */
int    record_open(session_t *s, const uint8_t hdr[4], const uint8_t mac[16],
                   const uint8_t *ct, size_t ct_len, uint8_t *pt);

/* Envelope for discovery messages on the public MQTT broker:
 * random nonce (24) | mac (16) | ciphertext. */
size_t signal_seal(const uint8_t key[32], const uint8_t *msg, size_t n, uint8_t *out);
int    signal_open(const uint8_t key[32], const uint8_t *in, size_t n, uint8_t *out);

/* BLAKE2b-256 of a file, used to prove a received file is identical. */
typedef crypto_blake2b_ctx filehash_t;
void filehash_init(filehash_t *h);
void filehash_update(filehash_t *h, const uint8_t *d, size_t n);
void filehash_final(filehash_t *h, uint8_t out[32]);

#endif
