/* proto.h - wire constants shared by all modules.
 *
 * TCP stream between two chat programs:
 *
 *   1. HELLO (plaintext, fixed 45 bytes, sent by both sides at once)
 *        magic "P2PC" (4) | version (1) | instance id (8) |
 *        X25519 ephemeral public key (32)
 *      Nothing readable: the user name is sent later, encrypted (T_NAME).
 *
 *   2. RECORDS (encrypted, repeated until the connection closes)
 *        length (4, big endian, = 1 + payload length)
 *        MAC    (16, Poly1305 tag)
 *        ciphertext of:  type (1) | payload (length - 1)
 *
 *   The 4-byte length is authenticated as "additional data", so it cannot
 *   be changed in transit either. Nonces are not sent: each direction has
 *   its own key and a message counter that both sides count in step.
 */
#ifndef PROTO_H
#define PROTO_H

#define PROTO_MAGIC    "P2PC"
#define PROTO_VERSION  2

#define ID_LEN         8      /* random instance id, identifies one running program */
#define NAME_LEN       32     /* user name incl. terminating zero                    */
#define HELLO_SIZE     (4 + 1 + ID_LEN + 32)

#define REC_HDR        4      /* length field */
#define REC_MAC        16     /* Poly1305 tag */
#define REC_MAX        (1u << 20)

/* record types (first byte of the decrypted payload) */
enum {
    T_TEXT       = 1,   /* chat line, UTF-8 text                         */
    T_FILE_BEGIN = 2,   /* size (8, BE) | BLAKE2b-256 hash (32) | name   */
    T_FILE_DATA  = 3,   /* up to FILE_CHUNK bytes of the file            */
    T_FILE_END   = 4,   /* no payload                                    */
    T_BYE        = 5,   /* polite close                                  */
    T_NAME       = 6    /* first record of each side: the user name      */
};

#define FILE_CHUNK     16384
#define FILE_MAX       (64u * 1024 * 1024)

#define LAN_PORT       45454  /* UDP broadcast discovery port */

#endif
