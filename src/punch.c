/* punch.c - TCP hole punching, see punch.h for the picture. */
#include "punch.h"
#include "stun.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define MAX_PUNCH   8
#define MAX_CAND    8
#define RETRY_MS    250      /* new SYN to each candidate this often       */
#define ATTEMPT_MS  1500     /* give one connect() this long to complete   */
#define TIMEOUT_MS  25000    /* give up after this                          */

enum { W_P_LISTEN = 100, W_P_ATTEMPT, W_P_STUN };

typedef struct {
    int      used, initiator, active;
    uint32_t sid;
    uint8_t  peer[ID_LEN];
    char     name[NAME_LEN];
    uint16_t lport;
    int      lfd, sfd;                         /* listener, STUN keep-alive  */
    struct sockaddr_in mine[MAX_CAND]; int nmine;
    struct sockaddr_in rem[MAX_CAND];  int nrem;
    int      afd[MAX_CAND];                    /* connect() in progress      */
    int64_t  astart[MAX_CAND];
    int64_t  deadline, started;
    int      syns;
} punch_t;

static punch_t P[MAX_PUNCH];

static void punch_free(punch_t *p)
{
    if (p->lfd >= 0) close(p->lfd);
    if (p->sfd >= 0) close(p->sfd);
    for (int i = 0; i < p->nrem; i++) if (p->afd[i] >= 0) close(p->afd[i]);
    memset(p, 0, sizeof *p);
}

static punch_t *punch_new(void)
{
    for (int i = 0; i < MAX_PUNCH; i++)
        if (!P[i].used) {
            memset(&P[i], 0, sizeof P[i]);
            P[i].used = 1;
            P[i].lfd = P[i].sfd = -1;
            for (int c = 0; c < MAX_CAND; c++) P[i].afd[c] = -1;
            P[i].started = now_ms();
            P[i].deadline = P[i].started + TIMEOUT_MS;
            return &P[i];
        }
    return NULL;
}

/* Local side: choose a port, listen on it, learn its public address. */
static int prepare(punch_t *p)
{
    struct sockaddr_in me = { .sin_family = AF_INET };
    socklen_t l = sizeof me;
    p->lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (p->lfd < 0) return -1;
    set_reuse(p->lfd);
    if (bind(p->lfd, (struct sockaddr *)&me, sizeof me) < 0 || listen(p->lfd, 4) < 0) return -1;
    getsockname(p->lfd, (struct sockaddr *)&me, &l);
    p->lport = ntohs(me.sin_port);
    set_nonblock(p->lfd, 1);

    struct sockaddr_in pub;
    if (stun_query(p->lport, &pub, &p->sfd) == 0)
        p->mine[p->nmine++] = pub;                     /* public candidate */
    else
        ui_print("*** STUN failed: no public address, only LAN candidates");

    if (!app.inet_only) {                              /* LAN candidates   */
        struct in_addr ip[8];
        int n = local_ipv4s(ip, NULL, 8);
        for (int i = 0; i < n && p->nmine < MAX_CAND; i++) {
            struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(p->lport), .sin_addr = ip[i] };
            p->mine[p->nmine++] = a;
        }
    }
    return p->nmine ? 0 : -1;
}

static void send_signal(punch_t *p, const char *type)
{
    char msg[600], peerhex[2 * ID_LEN + 1];
    int k = snprintf(msg, sizeof msg, "%s %u %s ", type, p->sid, app.id_hex);
    to_hex(p->peer, ID_LEN, peerhex);
    k += snprintf(msg + k, sizeof msg - (size_t)k, "%s %s ", peerhex, app.name);
    for (int i = 0; i < p->nmine; i++)
        k += snprintf(msg + k, sizeof msg - (size_t)k, "%s%s", i ? "," : "", addr_str(&p->mine[i]));
    app_signal_send(p->peer, msg);
}

static void parse_cands(punch_t *p, char *list)
{
    p->nrem = 0;
    for (char *tok = strtok(list, ","); tok && p->nrem < MAX_CAND; tok = strtok(NULL, ",")) {
        struct sockaddr_in a;
        if (parse_addr(tok, &a) == 0) {
            p->afd[p->nrem] = -1;
            p->rem[p->nrem++] = a;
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
    ui_print("*** our candidates: local port %u, public %s; sending them to %s via the broker",
             p->lport, p->nmine ? addr_str(&p->mine[0]) : "-", p->name);
    send_signal(p, "REQ");
}

void punch_on_signal(const char *text)
{
    char msg[600], type[8], fromhex[40], tohex[40], name[NAME_LEN], cands[512];
    unsigned sid;
    snprintf(msg, sizeof msg, "%s", text);
    if (sscanf(msg, "%7s %u %39s %39s %31s %511s", type, &sid, fromhex, tohex, name, cands) != 6) return;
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
        send_signal(p, "ACK");
        p->active = 1;
        ui_print("*** sending SYNs from port %u to %s", p->lport, cand_list(p));
    } else if (strcmp(type, "ACK") == 0) {
        for (int i = 0; i < MAX_PUNCH; i++) {
            punch_t *p = &P[i];
            if (p->used && p->initiator && p->sid == sid && !p->active) {
                parse_cands(p, cands);
                p->active = 1;
                ui_print("*** %s answered; sending SYNs from port %u to %s", p->name, p->lport, cand_list(p));
            }
        }
    }
}

/* A TCP connection is up: give it to the chat, stop everything else. */
static void success(punch_t *p, int fd, const struct sockaddr_in *a)
{
    uint32_t ip = ntohl(a->sin_addr.s_addr);
    int is_lan = (ip >> 24) == 10 || (ip >> 20) == 0xAC1 || (ip >> 16) == 0xC0A8;  /* RFC 1918 */
    ui_print("*** direct TCP connection to %s at %s after %lld ms and %d SYNs",
             p->name, addr_str(a), (long long)(now_ms() - p->started), p->syns);
    for (int i = 0; i < p->nrem; i++)
        if (p->afd[i] == fd) p->afd[i] = -1;
    app_add_peer(fd, a, is_lan ? "punched, LAN" : "internet, punched", p->initiator);
    punch_free(p);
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
        for (int c = 0; c < p->nrem; c++) {
            if (p->afd[c] >= 0 && now - p->astart[c] > ATTEMPT_MS) { close(p->afd[c]); p->afd[c] = -1; }
            if (p->afd[c] >= 0 || now - p->astart[c] < RETRY_MS) continue;

            /* new attempt: same local port as the listener and STUN socket */
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in me = { .sin_family = AF_INET, .sin_port = htons(p->lport) };
            set_reuse(fd);
            set_nonblock(fd, 1);
            if (bind(fd, (struct sockaddr *)&me, sizeof me) < 0) { close(fd); continue; }
            p->astart[c] = now;
            p->syns++;
            if (connect(fd, (struct sockaddr *)&p->rem[c], sizeof p->rem[c]) == 0) {
                success(p, fd, &p->rem[c]);
                break;
            }
            if (errno == EINPROGRESS) p->afd[c] = fd;
            else close(fd);                          /* e.g. refused: retry later */
        }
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
        if (p->sfd >= 0 && n < max) {
            pf[n] = (struct pollfd){ p->sfd, POLLIN, 0 };
            tag[n++] = (wtag_t){ W_P_STUN, p, 0 };
        }
        for (int c = 0; c < p->nrem && n < max; c++)
            if (p->afd[c] >= 0) {
                pf[n] = (struct pollfd){ p->afd[c], POLLOUT, 0 };
                tag[n++] = (wtag_t){ W_P_ATTEMPT, p, c };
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
        if (recv(p->sfd, b, sizeof b, 0) <= 0) { close(p->sfd); p->sfd = -1; }
    } else if (tag->kind == W_P_ATTEMPT) {      /* our connect() finished */
        int c = tag->idx, fd = p->afd[c], err = 0;
        socklen_t l = sizeof err;
        if (fd < 0) return;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
        if (err == 0 && !(revents & (POLLERR | POLLHUP))) {
            success(p, fd, &p->rem[c]);
        } else {
            close(fd);
            p->afd[c] = -1;                     /* punch_tick retries it */
        }
    }
}
