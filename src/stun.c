/* stun.c - STUN Binding request over TCP, see stun.h. */
#include "stun.h"
#include "util.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* public STUN servers that answer over TCP (checked December 2026) */
typedef struct { const char *host; uint16_t port; } server_t;
static server_t servers[8] = {
    { "stun.nextcloud.com", 3478 }, { "stun.sonetel.com", 3478 },
    { "stun.ipfire.org", 3478 },    { "stun.freeswitch.org", 3478 },
    { "stun.siptrunk.com", 3478 },  { "stun.voipgate.com", 3478 },
};
static int nservers = 6;
#define MAGIC 0x2112A442u

/* --stun HOST:PORT (e.g. a private test network): use HOST:PORT and
 * HOST:PORT+1, so the NAT check still has two different destinations. */
void stun_use_server(const char *host, uint16_t port)
{
    static char h[128];
    snprintf(h, sizeof h, "%s", host);
    servers[0] = (server_t){ h, port };
    servers[1] = (server_t){ h, (uint16_t)(port + 1) };
    nservers = 2;
}

static int recv_n(int fd, uint8_t *b, size_t n)
{
    while (n) {
        ssize_t r = recv(fd, b, n, 0);
        if (r <= 0) return -1;
        b += r;
        n -= (size_t)r;
    }
    return 0;
}

/* One Binding request to one server. */
static int query_one(const server_t *sv, uint16_t lport, struct sockaddr_in *mapped, int *keep_fd)
{
    struct sockaddr_in srv, me = { .sin_family = AF_INET, .sin_port = htons(lport) };
    if (resolve4(sv->host, sv->port, &srv) < 0) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    set_reuse(fd);
    if (bind(fd, (struct sockaddr *)&me, sizeof me) < 0 ||
        connect_timeout(fd, &srv, 1500) < 0) { close(fd); return -1; }

    struct timeval tv = { 2, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    /* request: type 0x0001 Binding, length 0, magic cookie, 12-byte transaction id */
    uint8_t req[20] = { 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42 };
    random_bytes(req + 8, 12);
    uint8_t resp[548];
    if (send(fd, req, 20, MSG_NOSIGNAL) != 20 || recv_n(fd, resp, 20) < 0) { close(fd); return -1; }
    size_t len = (size_t)resp[2] << 8 | resp[3];
    if (resp[0] != 0x01 || resp[1] != 0x01 || len > sizeof resp - 20 ||
        memcmp(resp + 8, req + 8, 12) != 0 || recv_n(fd, resp + 20, len) < 0) { close(fd); return -1; }

    /* walk the attributes: type(2) length(2) value, padded to 4 bytes */
    int found = 0;
    for (size_t i = 20; i + 4 <= 20 + len && !found; ) {
        unsigned t = (unsigned)resp[i] << 8 | resp[i + 1];
        size_t l = (size_t)resp[i + 2] << 8 | resp[i + 3];
        const uint8_t *v = resp + i + 4;
        if (i + 4 + l > 20 + len) break;
        if ((t == 0x0020 || t == 0x0001) && l >= 8 && v[1] == 0x01) {   /* IPv4 */
            uint16_t port = (uint16_t)(v[2] << 8 | v[3]);
            uint32_t ip = (uint32_t)v[4] << 24 | (uint32_t)v[5] << 16 | (uint32_t)v[6] << 8 | v[7];
            if (t == 0x0020) { port ^= MAGIC >> 16; ip ^= MAGIC; }      /* XOR-MAPPED */
            memset(mapped, 0, sizeof *mapped);
            mapped->sin_family = AF_INET;
            mapped->sin_port = htons(port);
            mapped->sin_addr.s_addr = htonl(ip);
            found = 1;
        }
        i += 4 + ((l + 3) & ~(size_t)3);
    }
    if (!found) { close(fd); return -1; }
    if (keep_fd) { set_nonblock(fd, 1); *keep_fd = fd; }
    else close(fd);
    return 0;
}

int stun_query(uint16_t lport, struct sockaddr_in *mapped, int *keep_fd)
{
    for (int i = 0; i < nservers; i++)
        if (query_one(&servers[i], lport, mapped, keep_fd) == 0) return 0;
    return -1;
}

int stun_query2(uint16_t lport, struct sockaddr_in m[2], int keep[2])
{
    int got = 0;
    keep[0] = keep[1] = -1;
    for (int i = 0; i < nservers && got < 2; i++)
        if (query_one(&servers[i], lport, &m[got], &keep[got]) == 0) got++;
    return got;
}

int stun_nat_check(struct sockaddr_in *mapped, int *eim)
{
    /* pick a free local port */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in me = { .sin_family = AF_INET };
    socklen_t l = sizeof me;
    set_reuse(fd);
    bind(fd, (struct sockaddr *)&me, sizeof me);
    getsockname(fd, (struct sockaddr *)&me, &l);
    uint16_t lport = ntohs(me.sin_port);

    struct sockaddr_in m[2];
    int keep[2] = { -1, -1 }, got = 0;
    for (int i = 0; i < nservers && got < 2; i++)
        if (query_one(&servers[i], lport, &m[got], &keep[got]) == 0) got++;
    close(fd);
    for (int i = 0; i < got; i++) close(keep[i]);
    if (got == 0) return -1;
    *mapped = m[0];
    *eim = got < 2 ? -1 : (m[0].sin_port == m[1].sin_port && m[0].sin_addr.s_addr == m[1].sin_addr.s_addr);
    return 0;
}
