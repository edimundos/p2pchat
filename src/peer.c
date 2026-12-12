/* peer.c - HELLO handshake, encrypted records, text and file messages. */
#include "peer.h"
#include "app.h"
#include "util.h"

#include <errno.h>
#include <netinet/tcp.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static void out_reserve(peer_t *p, size_t more)
{
    if (p->out_off && p->out_off == p->out_len) p->out_off = p->out_len = 0;
    if (p->out_len + more <= p->out_cap) return;
    if (p->out_off) {                       /* drop what was already sent */
        memmove(p->out, p->out + p->out_off, p->out_len - p->out_off);
        p->out_len -= p->out_off;
        p->out_off = 0;
        if (p->out_len + more <= p->out_cap) return;
    }
    size_t cap = p->out_cap ? p->out_cap : 4096;
    while (cap < p->out_len + more) cap *= 2;
    p->out = realloc(p->out, cap);
    if (!p->out) { perror("realloc"); exit(1); }
    p->out_cap = cap;
}

peer_t *peer_create(int fd, const struct sockaddr_in *addr, const char *how, int outgoing)
{
    peer_t *p = calloc(1, sizeof *p);
    if (!p) return NULL;
    p->fd = fd;
    p->outgoing = outgoing;
    p->addr = *addr;
    snprintf(p->how, sizeof p->how, "%s", how);
    set_nonblock(fd, 1);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);

    /* HELLO: magic | version | id | public key (the name goes encrypted later) */
    kx_keypair(p->sk, p->pk);
    out_reserve(p, HELLO_SIZE);
    uint8_t *h = p->out + p->out_len;
    memcpy(h, PROTO_MAGIC, 4);
    h[4] = PROTO_VERSION;
    memcpy(h + 5, app.id, ID_LEN);
    memcpy(h + 5 + ID_LEN, p->pk, 32);
    p->out_len += HELLO_SIZE;
    peer_flush(p);
    return p;
}

void peer_destroy(peer_t *p)
{
    if (!p) return;
    if (p->rx_file) {
        fclose(p->rx_file);
        ui_print("*** file transfer from %s interrupted, %s is incomplete", p->name, p->rx_path);
    }
    close(p->fd);
    crypto_wipe(p->sk, 32);
    crypto_wipe(&p->s, sizeof p->s);
    free(p->in);
    free(p->out);
    free(p);
}

int peer_wants_write(const peer_t *p) { return p->out_len > p->out_off; }

int peer_flush(peer_t *p)
{
    while (p->out_len > p->out_off) {
        ssize_t n = send(p->fd, p->out + p->out_off, p->out_len - p->out_off, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
            return -1;
        }
        p->out_off += (size_t)n;
    }
    p->out_off = p->out_len = 0;
    return 0;
}

void peer_send(peer_t *p, uint8_t type, const void *data, size_t len)
{
    if (p->state == PS_HELLO || p->dead) return;     /* no keys yet */
    out_reserve(p, REC_HDR + REC_MAC + 1 + len);
    p->out_len += record_seal(&p->s, p->out + p->out_len, type, data, len);
}

/* ---- receiving files -------------------------------------------------- */

static void file_begin(peer_t *p, const uint8_t *d, size_t n)
{
    if (n < 8 + 32 + 1 || p->rx_file) return;
    uint64_t size = 0;
    for (int i = 0; i < 8; i++) size = size << 8 | d[i];
    memcpy(p->rx_hash, d + 8, 32);

    /* keep only the file name, never a path chosen by the sender */
    char name[200];
    size_t nl = n - 40 < sizeof name - 1 ? n - 40 : sizeof name - 1;
    memcpy(name, d + 40, nl);
    name[nl] = 0;
    for (char *c = name; *c; c++)
        if (*c == '/' || *c == '\\' || (unsigned char)*c < 32) *c = '_';
    if (name[0] == '.' || !name[0]) name[0] = '_';

    mkdir("received", 0755);
    snprintf(p->rx_path, sizeof p->rx_path, "received/%s", name);
    for (int k = 1; access(p->rx_path, F_OK) == 0 && k < 100; k++)
        snprintf(p->rx_path, sizeof p->rx_path, "received/%d_%s", k, name);

    p->rx_file = fopen(p->rx_path, "wb");
    if (!p->rx_file) { ui_print("*** cannot create %s", p->rx_path); return; }
    p->rx_size = size;
    p->rx_got = 0;
    filehash_init(&p->rx_h);
    ui_print("*** %s is sending file \"%s\" (%llu bytes)...", p->name, name,
             (unsigned long long)size);
}

static void file_data(peer_t *p, const uint8_t *d, size_t n)
{
    if (!p->rx_file) return;
    fwrite(d, 1, n, p->rx_file);
    filehash_update(&p->rx_h, d, n);
    p->rx_got += n;
}

static void file_end(peer_t *p)
{
    if (!p->rx_file) return;
    uint8_t got[32];
    char hex[65];
    fclose(p->rx_file);
    p->rx_file = NULL;
    filehash_final(&p->rx_h, got);
    to_hex(got, 32, hex);
    if (p->rx_got == p->rx_size && memcmp(got, p->rx_hash, 32) == 0)
        ui_print("*** saved %s (%llu bytes). BLAKE2b-256 %.16s... matches the sender: file is identical",
                 p->rx_path, (unsigned long long)p->rx_got, hex);
    else
        ui_print("*** %s is CORRUPT (got %llu of %llu bytes, hash mismatch)", p->rx_path,
                 (unsigned long long)p->rx_got, (unsigned long long)p->rx_size);
}

/* ---- parsing what arrived --------------------------------------------- */

static int handle_hello(peer_t *p)
{
    const uint8_t *h = p->in;
    if (memcmp(h, PROTO_MAGIC, 4) != 0 || h[4] != PROTO_VERSION) {
        ui_print("*** %s is not a p2pchat program (bad HELLO), closing", addr_str(&p->addr));
        return -1;
    }
    memcpy(p->id, h + 5, ID_LEN);
    snprintf(p->name, sizeof p->name, "%s", addr_str(&p->addr));   /* until T_NAME */
    session_derive(&p->s, app.room_key, p->sk, p->pk, h + 5 + ID_LEN);
    crypto_wipe(p->sk, 32);
    p->state = PS_KEYS;
    peer_send(p, T_NAME, app.name, strlen(app.name));             /* first encrypted record */
    return 0;
}

static int handle_record(peer_t *p, uint8_t type, const uint8_t *d, size_t n)
{
    if (type == T_NAME) {
        size_t m = n < NAME_LEN - 1 ? n : NAME_LEN - 1;
        memcpy(p->name, d, m);
        p->name[m] = 0;
        for (char *c = p->name; *c; c++)
            if ((unsigned char)*c <= 32) *c = '_';
        if (p->state != PS_KEYS) return 0;
        p->state = PS_READY;
        return app_peer_ready(p);
    }
    if (p->state != PS_READY) return 0;     /* nothing else before the name */

    switch (type) {
    case T_TEXT: {
        char line[4096];
        size_t m = n < sizeof line - 1 ? n : sizeof line - 1;
        memcpy(line, d, m);
        line[m] = 0;
        for (char *c = line; *c; c++)            /* no terminal escape tricks */
            if ((unsigned char)*c < 32 && *c != '\t') *c = '?';
        ui_print("[%s] %s", p->name, line);
        return 0;
    }
    case T_FILE_BEGIN: file_begin(p, d, n); return 0;
    case T_FILE_DATA:  file_data(p, d, n);  return 0;
    case T_FILE_END:   file_end(p);         return 0;
    case T_BYE:        return -1;
    default:           return 0;            /* unknown type: ignore */
    }
}

int peer_on_readable(peer_t *p)
{
    if (p->in_cap - p->in_len < 65536) {
        p->in_cap = p->in_cap ? p->in_cap * 2 : 131072;
        p->in = realloc(p->in, p->in_cap);
        if (!p->in) { perror("realloc"); exit(1); }
    }
    ssize_t n = recv(p->fd, p->in + p->in_len, p->in_cap - p->in_len, 0);
    if (n == 0) return -1;                                  /* peer closed */
    if (n < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
    p->in_len += (size_t)n;

    size_t pos = 0;
    if (p->state == PS_HELLO) {
        if (p->in_len < HELLO_SIZE) return 0;
        if (handle_hello(p) < 0) return -1;
        pos = HELLO_SIZE;
    }

    static uint8_t pt[REC_MAX];
    while (p->in_len - pos >= REC_HDR + REC_MAC) {
        const uint8_t *hdr = p->in + pos;
        uint32_t ct_len = (uint32_t)hdr[0] << 24 | (uint32_t)hdr[1] << 16 |
                          (uint32_t)hdr[2] << 8 | hdr[3];
        if (ct_len == 0 || ct_len > REC_MAX) {
            ui_print("*** %s sent a bad record length, closing", p->name);
            return -1;
        }
        if (p->in_len - pos < REC_HDR + REC_MAC + ct_len) break;   /* wait for more */
        if (record_open(&p->s, hdr, hdr + REC_HDR, hdr + REC_HDR + REC_MAC, ct_len, pt) < 0) {
            ui_print("*** cannot decrypt data from %s: different room password? closing", p->name);
            return -1;
        }
        pos += REC_HDR + REC_MAC + ct_len;
        if (handle_record(p, pt[0], pt + 1, ct_len - 1) < 0) return -1;
    }
    memmove(p->in, p->in + pos, p->in_len - pos);
    p->in_len -= pos;
    return 0;
}
