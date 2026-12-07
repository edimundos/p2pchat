/* app.h - state of the whole program, shared by the modules.
 *
 * The program is single-threaded: main.c runs one poll() loop over stdin,
 * the TCP listening socket, the UDP discovery socket, the MQTT socket,
 * every peer connection and the sockets of running hole-punch attempts.
 */
#ifndef APP_H
#define APP_H

#include <netinet/in.h>
#include <stdint.h>
#include "proto.h"

#define MAX_KNOWN 32
#define MAX_PEERS 16

/* A program we have heard of (discovered), connected or not. */
typedef struct {
    uint8_t            id[ID_LEN];
    char               name[NAME_LEN];
    int                has_lan;     /* heard via UDP broadcast        */
    struct sockaddr_in lan;         /* its TCP address on our LAN     */
    int64_t            lan_seen;
    int64_t            inet_seen;   /* heard via MQTT (0 = never/gone) */
} known_t;

struct peer;

typedef struct {
    char     name[NAME_LEN];
    uint8_t  id[ID_LEN];
    char     id_hex[2 * ID_LEN + 1];
    char     room[64];
    uint8_t  room_key[32], signal_key[32];
    char     topic_tag[17];

    int      listen_fd;
    uint16_t listen_port;
    int      lan_fd;
    int      internet;        /* 1 = use MQTT discovery + hole punching   */
    int      inet_only;       /* testing: no LAN discovery, no LAN paths  */
    int      auto_connect;    /* group mode: connect to everyone found    */
    char     broker[128];
    uint16_t broker_port;

    known_t      known[MAX_KNOWN];
    int          nknown;
    struct peer *peers[MAX_PEERS];
} app_t;

extern app_t app;

/* main.c callbacks used by the other modules */
known_t *app_known_update(const uint8_t id[ID_LEN], const char *name);
void     app_add_peer(int fd, const struct sockaddr_in *addr, const char *how, int outgoing);
int      app_peer_ready(struct peer *p);          /* -1 = drop this connection */
int      app_is_connected(const uint8_t id[ID_LEN]);
void     app_signal_send(const uint8_t to[ID_LEN], const char *text);

#endif
