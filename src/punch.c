/* punch.c - TCP hole punching, see punch.h for the picture.
 *
 * Normal case (both NATs keep one public port per local port, "EIM"):
 *   each side connect()s from its punch port to the other's public address
 *   every 250 ms until the SYNs cross.
 *
 * Symmetric NAT (new random public port for every destination, common on
 * mobile networks): the other side cannot know the port. "Birthday" punch:
 *   - the symmetric side opens MANY_SOCKETS connections at once to the
 *     peer's public address; its NAT gives each one a random public port;
 *   - the EIM side sends SYNs from its punch port to the symmetric side's
 *     IP on guessed ports (near the port STUN saw first, then random),
 *     SPRAY_PER_SEC per second, keeping each attempt open for SPRAY_KEEP_MS.
 *   When a guessed port equals one of the open ports, both NATs have a
 *   matching entry and that pair completes a TCP simultaneous open.
 *   With 128 open ports and ~1000 guesses/s, a hit is expected in ~1 s.
 */
#include "punch.h"
#include "stun.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_PUNCH      4
#define MAX_CAND       8
#define RETRY_MS       250      /* normal case: new SYN to each candidate this often */
#define ATTEMPT_MS     1500     /* normal case: give one connect() this long        */
#define TIMEOUT_MS     30000    /* give up after this                               */
#define MANY_SOCKETS   128      /* birthday punch: ports opened by symmetric side   */
#define SPRAY_PER_SEC  1000     /* birthday punch: guesses per second by EIM side   */
#define SPRAY_KEEP_MS  2500     /*                 each guess stays open this long   */
#define NEAR_PORTS     64       /* first guess ports +-64 around the STUN port       */

enum { W_P_LISTEN = 100, W_P_ATTEMPT, W_P_STUN, W_P_EXTRA };

typedef struct { int fd; int64_t until; struct sockaddr_in to; } extra_t;

typedef struct {
    int      used, initiator, active;
    uint32_t sid;
    uint8_t  peer[ID_LEN];
    char     name[NAME_LEN];
    uint16_t lport;
    int      lfd, sfd[2];                      /* listener, STUN keep-alives  */
    int      sym_me, sym_peer;                 /* symmetric NAT on each side  */
    struct sockaddr_in mine[MAX_CAND]; int nmine;
    struct sockaddr_in rem[MAX_CAND];  int nrem;
    int      afd[MAX_CAND];                    /* normal connect() attempts    */
    int64_t  astart[MAX_CAND];
    int64_t  deadline, started, active_at;
    int      syns;

    /* birthday punch */
    extra_t *x; int nx, xcap;                  /* many / spray sockets        */
    uint16_t *ports; int nports, port_i;       /* guess order (spray side)    */
    struct sockaddr_in peer_pub;               /* peer's public address       */
    int      have_pub, many_opened;
} punch_t;

static punch_t P[MAX_PUNCH];
static int fd_budget = 900;

static int is_private(struct in_addr a)
{
    uint32_t ip = ntohl(a.s_addr);
    return (ip >> 24) == 10 || (ip >> 20) == 0xAC1 || (ip >> 16) == 0xC0A8 ||
           (ip >> 22) == (100u << 2 | 1);       /* 100.64.0.0/10, carrier-grade NAT */
}

/* Up to ~2000 sockets may be open during a birthday punch: raise the limit. */
static void raise_fd_limit(void)
{
    static int done;
    struct rlimit r;
    if (done++ || getrlimit(RLIMIT_NOFILE, &r) < 0) return;
    rlim_t want = 4096;
    if (r.rlim_max != RLIM_INFINITY && r.rlim_max < want) want = r.rlim_max;
    if (r.rlim_cur < want) { r.rlim_cur = want; setrlimit(RLIMIT_NOFILE, &r); }
    getrlimit(RLIMIT_NOFILE, &r);
    fd_budget = (int)(r.rlim_cur > 300 ? r.rlim_cur - 200 : 100);
    if (fd_budget > 3000) fd_budget = 3000;
}

static void punch_free(punch_t *p)
{
    if (p->lfd >= 0) close(p->lfd);
    for (int i = 0; i < 2; i++) if (p->sfd[i] >= 0) close(p->sfd[i]);
    for (int i = 0; i < p->nrem; i++) if (p->afd[i] >= 0) close(p->afd[i]);
    for (int i = 0; i < p->nx; i++) if (p->x[i].fd >= 0) close(p->x[i].fd);
    free(p->x);
    free(p->ports);
    memset(p, 0, sizeof *p);
}

static punch_t *punch_new(void)
{
    for (int i = 0; i < MAX_PUNCH; i++)
        if (!P[i].used) {
            memset(&P[i], 0, sizeof P[i]);
            P[i].used = 1;
            P[i].lfd = P[i].sfd[0] = P[i].sfd[1] = -1;
            for (int c = 0; c < MAX_CAND; c++) P[i].afd[c] = -1;
            P[i].started = now_ms();
            P[i].deadline = P[i].started + TIMEOUT_MS;
            return &P[i];
        }
    return NULL;
}

/* Local side: choose a port, listen on it, learn its public address and
 * whether our NAT is symmetric (two STUN servers give different ports). */
static int prepare(punch_t *p)
{
    struct sockaddr_in me = { .sin_family = AF_INET };
    socklen_t l = sizeof me;
    raise_fd_limit();
    p->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (p->lfd < 0) return -1;
    set_reuse(p->lfd);
    if (bind(p->lfd, (struct sockaddr *)&me, sizeof me) < 0 || listen(p->lfd, 16) < 0) return -1;
    getsockname(p->lfd, (struct sockaddr *)&me, &l);
    p->lport = ntohs(me.sin_port);
    set_nonblock(p->lfd, 1);

    struct sockaddr_in pub[2];
    int got = stun_query2(p->lport, pub, p->sfd);
    if (got >= 1) p->mine[p->nmine++] = pub[0];               /* public candidate */
    else ui_print("*** STUN failed: no public address, only LAN candidates");
    p->sym_me = got == 2 && pub[0].sin_port != pub[1].sin_port;

    if (!app.inet_only) {                                      /* LAN candidates   */
        struct in_addr ip[8];
        int n = local_ipv4s(ip, NULL, 8);
        for (int i = 0; i < n && p->nmine < MAX_CAND; i++) {
            struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(p->lport), .sin_addr = ip[i] };
            p->mine[p->nmine++] = a;
        }
    }
    return p->nmine ? 0 : -1;
}

/* "REQ|ACK sid from to name cand,cand,... E|S" */
static void send_signal(punch_t *p, const char *type)
{
    char msg[700], peerhex[2 * ID_LEN + 1];
    int k = snprintf(msg, sizeof msg, "%s %u %s ", type, p->sid, app.id_hex);
    to_hex(p->peer, ID_LEN, peerhex);
    k += snprintf(msg + k, sizeof msg - (size_t)k, "%s %s ", peerhex, app.name);
    for (int i = 0; i < p->nmine; i++)
        k += snprintf(msg + k, sizeof msg - (size_t)k, "%s%s", i ? "," : "", addr_str(&p->mine[i]));
    snprintf(msg + k, sizeof msg - (size_t)k, " %c", p->sym_me ? 'S' : 'E');
    app_signal_send(p->peer, msg);
}

static void parse_cands(punch_t *p, char *list)
{
    char *save = NULL;
    p->nrem = 0;
    for (char *tok = strtok_r(list, ",", &save); tok && p->nrem < MAX_CAND;
         tok = strtok_r(NULL, ",", &save)) {
        struct sockaddr_in a;
        if (parse_addr(tok, &a) == 0) {
            p->afd[p->nrem] = -1;
            p->rem[p->nrem++] = a;
            if (!p->have_pub && !is_private(a.sin_addr)) { p->peer_pub = a; p->have_pub = 1; }
        }
    }
}

static const char *cand_list(const punch_t *p)
{
    static char buf[400];
    int k = 0;
    buf[0] = 0;
    for (int i = 0; i < p->nrem; i++)
        k += snprintf(buf + k, sizeof buf - (size_t)k, "%s%s", i ? ", " : "", addr_str(&p->rem[i]));
    return buf;
}

static void activate(punch_t *p)
{
    p->active = 1;
    p->active_at = now_ms();
    p->deadline = p->active_at + TIMEOUT_MS;
    ui_print("*** sending SYNs from port %u to %s", p->lport, cand_list(p));
    if (!p->have_pub) return;
    if (p->sym_me && !p->sym_peer)
        ui_print("*** our NAT is symmetric: birthday punch, opening %d ports towards %s",
                 MANY_SOCKETS, addr_str(&p->peer_pub));
    else if (!p->sym_me && p->sym_peer)
        ui_print("*** %s's NAT is symmetric: birthday punch, guessing its ports (%d/s)",
                 p->name, SPRAY_PER_SEC);
    else if (p->sym_me && p->sym_peer)
        ui_print("*** both NATs are symmetric: trying, but this rarely works");
}

void punch_start(const known_t *k)
{
    punch_t *p = punch_new();
    if (!p) { ui_print("*** too many connection attempts running"); return; }
    p->initiator = 1;
    memcpy(p->peer, k->id, ID_LEN);
    snprintf(p->name, sizeof p->name, "%s", k->name);
    random_bytes(&p->sid, sizeof p->sid);
    ui_print("*** asking STUN for our public address...");
    if (prepare(p) < 0) { ui_print("*** cannot prepare hole punching"); punch_free(p); return; }
    ui_print("*** our candidates: local port %u, public %s, NAT %s; sending them to %s via the broker",
             p->lport, p->nmine ? addr_str(&p->mine[0]) : "-",
             p->sym_me ? "symmetric" : "endpoint-independent", p->name);
    send_signal(p, "REQ");
}

void punch_on_signal(const char *text)
{
    char msg[700], type[8], fromhex[40], tohex[40], name[NAME_LEN], cands[512], nat[4] = "E";
    unsigned sid;
    snprintf(msg, sizeof msg, "%s", text);
    if (sscanf(msg, "%7s %u %39s %39s %31s %511s %3s", type, &sid, fromhex, tohex, name, cands, nat) < 6)
        return;
    if (strcmp(tohex, app.id_hex) != 0) return;
    uint8_t from[ID_LEN];
    if (from_hex(fromhex, from, ID_LEN) < 0) return;

    if (strcmp(type, "REQ") == 0) {
        if (app_is_connected(from)) return;
        punch_t *p = punch_new();
        if (!p) return;
        p->sid = sid;
        memcpy(p->peer, from, ID_LEN);
        snprintf(p->name, sizeof p->name, "%s", name);
        app_known_update(from, name);
        ui_print("*** %s wants to connect over the internet, punching through NAT...", name);
        if (prepare(p) < 0) { punch_free(p); return; }
        parse_cands(p, cands);
        p->sym_peer = nat[0] == 'S';
        send_signal(p, "ACK");
        activate(p);
    } else if (strcmp(type, "ACK") == 0) {
        for (int i = 0; i < MAX_PUNCH; i++) {
            punch_t *p = &P[i];
            if (p->used && p->initiator && p->sid == sid && !p->active) {
                parse_cands(p, cands);
                p->sym_peer = nat[0] == 'S';
                ui_print("*** %s answered", p->name);
                activate(p);
            }
        }
    }
}

/* A TCP connection is up: give it to the chat, stop everything else. */
static void success(punch_t *p, int fd, const struct sockaddr_in *a)
{
    int lan = is_private(a->sin_addr) && (ntohl(a->sin_addr.s_addr) >> 22) != (100u << 2 | 1);
    ui_print("*** direct TCP connection to %s at %s after %lld ms and %d SYNs",
             p->name, addr_str(a), (long long)(now_ms() - p->active_at), p->syns);
    for (int i = 0; i < p->nrem; i++) if (p->afd[i] == fd) p->afd[i] = -1;
    for (int i = 0; i < p->nx; i++)   if (p->x[i].fd == fd)  p->x[i].fd = -1;
    app_add_peer(fd, a, lan ? "punched, LAN" : "internet, punched", p->initiator);
    punch_free(p);
}

/* Start a non-blocking connect() from local port lport (0 = any) to a. */
static int start_connect(punch_t *p, uint16_t lport, const struct sockaddr_in *a)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons(lport) };
    set_reuse(fd);
    set_nonblock(fd, 1);
    if (bind(fd, (struct sockaddr *)&me, sizeof me) < 0) { close(fd); return -1; }
    p->syns++;
    if (connect(fd, (const struct sockaddr *)a, sizeof *a) < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    return fd;
}

static void add_extra(punch_t *p, int fd, int64_t until, const struct sockaddr_in *to)
{
    if (p->nx == p->xcap) {
        p->xcap = p->xcap ? 2 * p->xcap : 256;
        p->x = realloc(p->x, (size_t)p->xcap * sizeof *p->x);
    }
    p->x[p->nx++] = (extra_t){ fd, until, *to };
}

/* Guess order for the spray: near the port STUN saw, then all others shuffled. */
static void make_port_list(punch_t *p)
{
    int base = ntohs(p->peer_pub.sin_port);
    p->ports = malloc(65536 * sizeof *p->ports);
    p->nports = 0;
    for (int d = 1; d <= NEAR_PORTS; d++) {
        if (base + d < 65536) p->ports[p->nports++] = (uint16_t)(base + d);
        if (base - d >= 1024) p->ports[p->nports++] = (uint16_t)(base - d);
    }
    int start = p->nports;
    for (int port = 1024; port < 65536; port++)
        if (port < base - NEAR_PORTS || port > base + NEAR_PORTS) p->ports[p->nports++] = (uint16_t)port;
    for (int i = p->nports - 1; i > start; i--) {             /* Fisher-Yates shuffle */
        uint32_t r;
        random_bytes(&r, sizeof r);
        int j = start + (int)(r % (uint32_t)(i - start + 1));
        uint16_t t = p->ports[i]; p->ports[i] = p->ports[j]; p->ports[j] = t;
    }
}

static void birthday_tick(punch_t *p, int64_t now)
{
    int live = 0;
    for (int i = 0; i < p->nx; i++) {                         /* expire old guesses */
        if (p->x[i].fd >= 0 && now > p->x[i].until) { close(p->x[i].fd); p->x[i].fd = -1; }
        if (p->x[i].fd >= 0) p->x[live++] = p->x[i];
    }
    p->nx = live;

    if (p->sym_me && !p->many_opened) {                       /* open many ports once */
        p->many_opened = 1;
        for (int i = 0; i < MANY_SOCKETS && p->nx < fd_budget; i++) {
            int fd = start_connect(p, 0, &p->peer_pub);
            if (fd >= 0) add_extra(p, fd, p->deadline, &p->peer_pub);
        }
    }
    if (p->sym_peer && !p->sym_me) {                          /* spray guesses */
        if (!p->ports) make_port_list(p);
        int64_t due = (now - p->active_at) * SPRAY_PER_SEC / 1000;
        while (p->port_i < p->nports && p->port_i < due && p->nx < fd_budget) {
            struct sockaddr_in to = p->peer_pub;
            to.sin_port = htons(p->ports[p->port_i++]);
            int fd = start_connect(p, p->lport, &to);
            if (fd >= 0) add_extra(p, fd, now + SPRAY_KEEP_MS, &to);
        }
    }
}

void punch_tick(void)
{
    int64_t now = now_ms();
    for (int i = 0; i < MAX_PUNCH; i++) {
        punch_t *p = &P[i];
        if (!p->used) continue;
        if (now > p->deadline || app_is_connected(p->peer)) {
            if (!app_is_connected(p->peer))
                ui_print("*** could not reach %s through NAT (%d SYNs sent). Run /nat on both sides.",
                         p->name, p->syns);
            punch_free(p);
            continue;
        }
        if (!p->active) continue;
        for (int c = 0; c < p->nrem; c++) {                   /* normal attempts */
            if (p->afd[c] >= 0 && now - p->astart[c] > ATTEMPT_MS) { close(p->afd[c]); p->afd[c] = -1; }
            if (p->afd[c] >= 0 || now - p->astart[c] < RETRY_MS) continue;
            p->astart[c] = now;
            p->afd[c] = start_connect(p, p->lport, &p->rem[c]);
        }
        if (p->have_pub && (p->sym_me || p->sym_peer)) birthday_tick(p, now);
    }
}

int punch_fill(struct pollfd *pf, wtag_t *tag, int max)
{
    int n = 0;
    for (int i = 0; i < MAX_PUNCH; i++) {
        punch_t *p = &P[i];
        if (!p->used) continue;
        if (p->lfd >= 0 && n < max) {
            pf[n] = (struct pollfd){ p->lfd, POLLIN, 0 };
            tag[n++] = (wtag_t){ W_P_LISTEN, p, 0 };
        }
        for (int s = 0; s < 2; s++)
            if (p->sfd[s] >= 0 && n < max) {
                pf[n] = (struct pollfd){ p->sfd[s], POLLIN, 0 };
                tag[n++] = (wtag_t){ W_P_STUN, p, s };
            }
        for (int c = 0; c < p->nrem && n < max; c++)
            if (p->afd[c] >= 0) {
                pf[n] = (struct pollfd){ p->afd[c], POLLOUT, 0 };
                tag[n++] = (wtag_t){ W_P_ATTEMPT, p, c };
            }
        for (int x = 0; x < p->nx && n < max; x++)
            if (p->x[x].fd >= 0) {
                pf[n] = (struct pollfd){ p->x[x].fd, POLLOUT, 0 };
                tag[n++] = (wtag_t){ W_P_EXTRA, p, x };
            }
    }
    return n;
}

void punch_event(const wtag_t *tag, short revents)
{
    punch_t *p = tag->ptr;
    if (!p->used) return;                       /* finished earlier this round */

    if (tag->kind == W_P_LISTEN) {              /* their SYN reached our listener */
        struct sockaddr_in a;
        socklen_t l = sizeof a;
        int fd = accept(p->lfd, (struct sockaddr *)&a, &l);
        if (fd >= 0) success(p, fd, &a);
    } else if (tag->kind == W_P_STUN) {         /* server closed: fine, ignore */
        char b[64];
        int s = tag->idx;
        if (recv(p->sfd[s], b, sizeof b, 0) <= 0) { close(p->sfd[s]); p->sfd[s] = -1; }
    } else if (tag->kind == W_P_ATTEMPT || tag->kind == W_P_EXTRA) {   /* a connect() finished */
        int fd = tag->kind == W_P_ATTEMPT ? p->afd[tag->idx]
                                          : (tag->idx < p->nx ? p->x[tag->idx].fd : -1);
        if (fd < 0) return;
        int err = 0;
        socklen_t l = sizeof err;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
        if (err == 0 && !(revents & (POLLERR | POLLHUP))) {
            struct sockaddr_in a;
            socklen_t al = sizeof a;
            getpeername(fd, (struct sockaddr *)&a, &al);
            success(p, fd, &a);
            return;
        }
        close(fd);                              /* failed: retried by punch_tick */
        if (tag->kind == W_P_ATTEMPT) p->afd[tag->idx] = -1;
        else p->x[tag->idx].fd = -1;
    }
}
