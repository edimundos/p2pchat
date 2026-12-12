/* peer.h - one TCP connection to another chat program. */
#ifndef PEER_H
#define PEER_H

#include <netinet/in.h>
#include <stdio.h>
#include "crypto.h"
#include "proto.h"

/* PS_HELLO: waiting for the peer's HELLO; PS_KEYS: keys derived, waiting for
 * its encrypted name; PS_READY: chat can flow */
typedef enum { PS_HELLO, PS_KEYS, PS_READY } peer_state_t;

typedef struct peer {
    int                fd;
    peer_state_t       state;
    int                outgoing;        /* 1 = we started this connection */
    char               how[24];         /* "lan", "internet", "incoming"  */
    struct sockaddr_in addr;

    uint8_t            id[ID_LEN];      /* filled from the peer's HELLO   */
    char               name[NAME_LEN];

    uint8_t            sk[32], pk[32];  /* our ephemeral X25519 key pair  */
    session_t          s;

    uint8_t           *in;  size_t in_len,  in_cap;            /* received, not yet parsed */
    uint8_t           *out; size_t out_len, out_off, out_cap;  /* waiting to be sent       */

    /* file being received */
    FILE              *rx_file;
    char               rx_path[300];
    uint64_t           rx_size, rx_got;
    uint8_t            rx_hash[32];
    filehash_t         rx_h;

    int                dead;
} peer_t;

peer_t *peer_create(int fd, const struct sockaddr_in *addr, const char *how, int outgoing);
void    peer_destroy(peer_t *p);
int     peer_on_readable(peer_t *p);   /* -1: connection is finished */
int     peer_flush(peer_t *p);         /* -1: connection is broken   */
int     peer_wants_write(const peer_t *p);
void    peer_send(peer_t *p, uint8_t type, const void *data, size_t len);

#endif
