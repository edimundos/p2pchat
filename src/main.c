/* main.c - start-up, the poll() event loop and the user commands.
 *
 * How one chat line travels:
 *   stdin -> handle_line() -> peer_send(T_TEXT) for every connected peer
 *   -> record_seal() encrypts into the peer's output buffer
 *   -> peer_flush() writes it to the TCP socket when poll() says POLLOUT
 *   ... network ...
 *   other side: poll() POLLIN -> peer_on_readable() -> record_open()
 *   -> handle_record() -> ui_print("[name] text")
 */
#include "app.h"
#include "crypto.h"
#include "lan.h"
#include "mqtt.h"
#include "peer.h"
#include "punch.h"
#include "stun.h"
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

app_t app;
static mqtt_t mq = { .fd = -1 };
static int64_t mq_next_try, mq_last_ping, mq_last_presence;
static int running = 1;

enum { W_STDIN = 1, W_LISTEN, W_LAN, W_MQTT, W_PEER };

/* ---- topics on the MQTT broker -------------------------------------- */

static void topic(char *out, size_t n, const char *kind, const char *idhex)
{
    snprintf(out, n, "p2pchat/v1/%s/%s/%s", app.topic_tag, kind, idhex);
}

static void publish_presence(int online)
{
    char t[128], msg[128];
    uint8_t env[256];
    topic(t, sizeof t, "presence", app.id_hex);
    if (!online) { mqtt_publish(&mq, t, NULL, 0, 1); return; }   /* clears it */
    int n = snprintf(msg, sizeof msg, "ANN %s %lld %s", app.id_hex, (long long)time(NULL), app.name);
    size_t e = signal_seal(app.signal_key, (uint8_t *)msg, (size_t)n, env);
    mqtt_publish(&mq, t, env, e, 1);
}

void app_signal_send(const uint8_t to[ID_LEN], const char *text)
{
    char t[128], hex[2 * ID_LEN + 1];
    uint8_t env[1024];
    if (mq.fd < 0) { ui_print("*** not connected to the discovery broker"); return; }
    to_hex(to, ID_LEN, hex);
    topic(t, sizeof t, "signal", hex);
    size_t e = signal_seal(app.signal_key, (const uint8_t *)text, strlen(text), env);
    mqtt_publish(&mq, t, env, e, 0);
}

static void on_mqtt(const char *t, const uint8_t *payload, size_t n)
{
    char prefix[64];
    snprintf(prefix, sizeof prefix, "p2pchat/v1/%s/", app.topic_tag);
    if (strncmp(t, prefix, strlen(prefix)) != 0) return;
    const char *rest = t + strlen(prefix);

    if (strncmp(rest, "presence/", 9) == 0) {
        uint8_t id[ID_LEN];
        if (strlen(rest + 9) != 2 * ID_LEN || from_hex(rest + 9, id, ID_LEN) < 0) return;
        if (memcmp(id, app.id, ID_LEN) == 0) return;
        if (n == 0) {                                   /* went offline */
            for (int i = 0; i < app.nknown; i++)
                if (memcmp(app.known[i].id, id, ID_LEN) == 0 && app.known[i].inet_seen) {
                    app.known[i].inet_seen = 0;
                    ui_print("*** %s left (internet)", app.known[i].name);
                }
            return;
        }
        char msg[256], idhex[40], name[NAME_LEN] = "";
        long long ts;
        int m = signal_open(app.signal_key, payload, n, (uint8_t *)msg);
        if (m < 0 || m >= (int)sizeof msg) return;      /* other password or junk */
        msg[m] = 0;
        if (sscanf(msg, "ANN %39s %lld %31[^\n]", idhex, &ts, name) != 3) return;
        if (llabs((long long)time(NULL) - ts) > 600) return;   /* stale leftover */
        known_t *k = app_known_update(id, name);
        if (!k) return;
        if (!k->inet_seen || now_ms() - k->inet_seen > 100000) {
            ui_print("*** found %s on the internet (via discovery broker)", name);
            /* a newcomer did not see our earlier announcement: say hello again
             * (do not rely on the broker keeping retained messages) */
            publish_presence(1);
            mq_last_presence = now_ms();
        }
        k->inet_seen = now_ms();
    } else if (strncmp(rest, "signal/", 7) == 0 && strcmp(rest + 7, app.id_hex) == 0) {
        char msg[1024];
        int m = signal_open(app.signal_key, payload, n, (uint8_t *)msg);
        if (m < 0 || m >= (int)sizeof msg) return;
        msg[m] = 0;
        punch_on_signal(msg);
    }
}

/* Public brokers, tried in this order. Every program walks the same list,
 * so if the first one is down they all meet on the next one. */
static const char *brokers[] = { "broker.emqx.io", "broker.hivemq.com", "test.mosquitto.org" };
static int broker_custom;              /* --broker given: use only that one */

static void mqtt_try_connect(void)
{
    char cid[64], will[128], filter[128];
    mq_next_try = now_ms() + 15000;
    snprintf(cid, sizeof cid, "p2pchat-%s", app.id_hex);
    topic(will, sizeof will, "presence", app.id_hex);
    int tries = broker_custom ? 1 : (int)(sizeof brokers / sizeof brokers[0]);
    for (int i = 0; i < tries; i++) {
        if (!broker_custom) snprintf(app.broker, sizeof app.broker, "%s", brokers[i]);
        if (mqtt_open(&mq, app.broker, app.broker_port, cid, will) == 0) break;
        ui_print("*** cannot reach discovery broker %s:%u%s", app.broker, app.broker_port,
                 i + 1 < tries ? ", trying the next one" : " (retrying later)");
        if (i + 1 == tries) return;
    }
    snprintf(filter, sizeof filter, "p2pchat/v1/%s/#", app.topic_tag);
    mqtt_subscribe(&mq, filter);
    publish_presence(1);
    mq_last_ping = mq_last_presence = now_ms();
    ui_print("*** internet discovery: connected to broker %s:%u", app.broker, app.broker_port);
}

/* ---- known programs and peers ---------------------------------------- */

known_t *app_known_update(const uint8_t id[ID_LEN], const char *name)
{
    known_t *k = NULL;
    for (int i = 0; i < app.nknown; i++)
        if (memcmp(app.known[i].id, id, ID_LEN) == 0) k = &app.known[i];
    if (!k) {
        if (app.nknown == MAX_KNOWN) return NULL;
        k = &app.known[app.nknown++];
        memset(k, 0, sizeof *k);
        memcpy(k->id, id, ID_LEN);
    }
    if (name && *name) snprintf(k->name, sizeof k->name, "%s", name);
    return k;
}

static int known_online(const known_t *k)
{
    int64_t now = now_ms();
    return (k->has_lan && now - k->lan_seen < 10000) || (k->inet_seen && now - k->inet_seen < 100000);
}

int app_is_connected(const uint8_t id[ID_LEN])
{
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = app.peers[i];
        if (p && !p->dead && p->state == PS_READY && memcmp(p->id, id, ID_LEN) == 0) return 1;
    }
    return 0;
}

void app_add_peer(int fd, const struct sockaddr_in *addr, const char *how, int outgoing)
{
    for (int i = 0; i < MAX_PEERS; i++)
        if (!app.peers[i]) {
            app.peers[i] = peer_create(fd, addr, how, outgoing);
            return;
        }
    ui_print("*** too many connections");
    close(fd);
}

/* Called when a HELLO arrived and the keys are ready. */
int app_peer_ready(peer_t *p)
{
    if (memcmp(p->id, app.id, ID_LEN) == 0) return -1;          /* talked to ourselves */
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *q = app.peers[i];
        if (!q || q == p || q->dead || q->state != PS_READY) continue;
        if (memcmp(q->id, p->id, ID_LEN) != 0) continue;
        /* Two connections to the same program (both sides connected at once).
         * Both sides keep the one started by the smaller id. */
        int me_low = memcmp(app.id, p->id, ID_LEN) < 0;
        int keep_p = (p->outgoing == me_low);
        if (keep_p) q->dead = 1; else return -1;
    }
    app_known_update(p->id, p->name);
    ui_print("*** connected to %s (%s, %s). Encrypted: X25519 + XChaCha20-Poly1305, safety code %s",
             p->name, p->how, addr_str(&p->addr), p->s.code);
    return 0;
}

static int ready_count(void)
{
    int n = 0;
    for (int i = 0; i < MAX_PEERS; i++)
        if (app.peers[i] && !app.peers[i]->dead && app.peers[i]->state == PS_READY) n++;
    return n;
}

static void connect_known(known_t *k)
{
    if (app_is_connected(k->id)) { ui_print("*** already connected to %s", k->name); return; }
    if (k->has_lan && !app.inet_only && now_ms() - k->lan_seen < 10000) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        ui_print("*** connecting to %s at %s (LAN)...", k->name, addr_str(&k->lan));
        if (connect_timeout(fd, &k->lan, 3000) == 0) { app_add_peer(fd, &k->lan, "lan", 1); return; }
        ui_print("*** LAN connect failed: %s", strerror(errno));
        close(fd);
    }
    if (k->inet_seen) punch_start(k);
    else ui_print("*** %s is not reachable", k->name);
}

/* ---- commands ---------------------------------------------------------- */

static void cmd_peers(void)
{
    if (!app.nknown) { ui_print("nobody found yet (room \"%s\")", app.room); return; }
    for (int i = 0; i < app.nknown; i++) {
        known_t *k = &app.known[i];
        ui_print("  %d) %-16s %s%s%s", i + 1, k->name,
                 app_is_connected(k->id) ? "[connected] " : (known_online(k) ? "" : "[offline] "),
                 k->has_lan ? "lan " : "", k->inet_seen ? "internet" : "");
    }
}

static void cmd_connect(const char *arg)
{
    if (!*arg) { ui_print("usage: /connect <number|name|all|ip:port>"); return; }
    if (strcmp(arg, "all") == 0) {
        for (int i = 0; i < app.nknown; i++)
            if (known_online(&app.known[i]) && !app_is_connected(app.known[i].id))
                connect_known(&app.known[i]);
        return;
    }
    struct sockaddr_in a;
    if (strchr(arg, ':') && parse_addr(arg, &a) == 0) {      /* manual address */
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (connect_timeout(fd, &a, 3000) == 0) app_add_peer(fd, &a, "manual", 1);
        else { ui_print("*** connect to %s failed: %s", arg, strerror(errno)); close(fd); }
        return;
    }
    int idx = atoi(arg);
    for (int i = 0; i < app.nknown; i++)
        if (idx == i + 1 || strcmp(app.known[i].name, arg) == 0) { connect_known(&app.known[i]); return; }
    ui_print("*** no such peer, see /peers");
}

static void cmd_send(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) { ui_print("*** cannot open %s: %s", path, strerror(errno)); return; }
    struct stat st;
    fstat(fileno(f), &st);
    if (!S_ISREG(st.st_mode) || st.st_size > (off_t)FILE_MAX) {
        ui_print("*** not a regular file or bigger than %u MB", FILE_MAX >> 20);
        fclose(f);
        return;
    }
    size_t size = (size_t)st.st_size;
    uint8_t *data = malloc(size ? size : 1);
    if (fread(data, 1, size, f) != size) { ui_print("*** read error"); fclose(f); free(data); return; }
    fclose(f);

    filehash_t h;
    uint8_t hash[32];
    char hex[65];
    filehash_init(&h);
    filehash_update(&h, data, size);
    filehash_final(&h, hash);
    to_hex(hash, 32, hex);

    const char *base = strrchr(path, '/') ? strrchr(path, '/') + 1 : path;
    uint8_t begin[8 + 32 + 200];
    size_t bl = strlen(base) < 200 ? strlen(base) : 200;
    for (int i = 0; i < 8; i++) begin[i] = (uint8_t)((uint64_t)size >> (56 - 8 * i));
    memcpy(begin + 8, hash, 32);
    memcpy(begin + 40, base, bl);

    int sent = 0;
    for (int i = 0; i < MAX_PEERS; i++) {
        peer_t *p = app.peers[i];
        if (!p || p->dead || p->state != PS_READY) continue;
        peer_send(p, T_FILE_BEGIN, begin, 40 + bl);
        for (size_t off = 0; off < size; off += FILE_CHUNK)
            peer_send(p, T_FILE_DATA, data + off, size - off < FILE_CHUNK ? size - off : FILE_CHUNK);
        peer_send(p, T_FILE_END, NULL, 0);
        sent++;
    }
    free(data);
    ui_print("*** sending %s (%zu bytes, BLAKE2b-256 %.16s...) to %d peer(s)", base, size, hex, sent);
}

static void cmd_nat(void)
{
    struct sockaddr_in pub;
    int eim;
    ui_print("*** asking two STUN servers from the same local port...");
    if (stun_nat_check(&pub, &eim) < 0) { ui_print("*** no STUN server reachable"); return; }
    ui_print("*** public address %s, NAT mapping: %s", addr_str(&pub),
             eim < 0 ? "unknown (only one server answered)" :
             eim ? "endpoint-independent -> TCP hole punching should work"
                 : "SYMMETRIC (port changes per destination) -> hole punching is hard");
}

static void help(void)
{
    ui_print("commands:\n"
             "  /peers              list programs found (LAN and internet)\n"
             "  /connect N|name     connect to one of them (LAN direct, or internet hole punch)\n"
             "  /connect all        connect to everyone = group chat\n"
             "  /connect ip:port    connect to an address directly\n"
             "  /who                show open connections\n"
             "  /send FILE          send a file to everyone connected\n"
             "  /nat                test our NAT type with STUN\n"
             "  /quit               exit\n"
             "  anything else is sent as a chat message to everyone connected");
}

static void handle_line(char *line)
{
    line[strcspn(line, "\r\n")] = 0;
    if (!*line) { ui_prompt(); return; }
    if (line[0] != '/') {
        int n = 0;
        for (int i = 0; i < MAX_PEERS; i++)
            if (app.peers[i] && app.peers[i]->state == PS_READY && !app.peers[i]->dead) {
                peer_send(app.peers[i], T_TEXT, line, strlen(line));
                n++;
            }
        if (!n) ui_print("*** not connected to anyone: /peers then /connect N");
        else ui_prompt();
        return;
    }
    char *arg = strchr(line, ' ');
    if (arg) *arg++ = 0; else arg = line + strlen(line);
    while (*arg == ' ') arg++;

    if      (!strcmp(line, "/peers"))   cmd_peers();
    else if (!strcmp(line, "/connect")) cmd_connect(arg);
    else if (!strcmp(line, "/send"))    cmd_send(arg);
    else if (!strcmp(line, "/nat"))     cmd_nat();
    else if (!strcmp(line, "/quit"))    running = 0;
    else if (!strcmp(line, "/who")) {
        if (!ready_count()) ui_print("no connections");
        for (int i = 0; i < MAX_PEERS; i++) {
            peer_t *p = app.peers[i];
            if (p && p->state == PS_READY && !p->dead)
                ui_print("  %-16s %-18s %s code %s", p->name, p->how, addr_str(&p->addr), p->s.code);
        }
    } else help();
}

/* ---- start-up ---------------------------------------------------------- */

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage: %s [-n name] [-r room] [-p port] [options]\n"
        "  -n NAME          your name (default: $USER)\n"
        "  -r ROOM          room name, also the encryption password (default: rbs-chat)\n"
        "  -p PORT          TCP port for LAN connections (default: any free)\n"
        "  --auto           connect to everyone automatically (group chat)\n"
        "  --lan-only       no internet discovery / hole punching\n"
        "  --inet-only      no LAN discovery, force the internet path (for testing)\n"
        "  --broker H[:P]   MQTT discovery broker (default: broker.emqx.io, then\n"
        "                   broker.hivemq.com, then test.mosquitto.org, port 1883)\n"
        "  --stun H[:P]     STUN server (uses P and P+1; default: public servers)\n"
        "  --nat            print NAT type and exit (put --stun before it)\n", argv0);
    exit(2);
}

static void setup(int argc, char **argv)
{
    static struct option opts[] = {
        { "auto", no_argument, 0, 'a' }, { "lan-only", no_argument, 0, 'L' },
        { "inet-only", no_argument, 0, 'I' }, { "broker", required_argument, 0, 'b' },
        { "nat", no_argument, 0, 'N' }, { "stun", required_argument, 0, 's' },
        { "help", no_argument, 0, 'h' }, { 0, 0, 0, 0 } };
    const char *user = getenv("USER");
    snprintf(app.name, sizeof app.name, "%s", user && *user ? user : "user");
    snprintf(app.room, sizeof app.room, "rbs-chat");
    snprintf(app.broker, sizeof app.broker, "broker.emqx.io");
    app.broker_port = 1883;
    app.internet = 1;
    int port = 0, c;

    while ((c = getopt_long(argc, argv, "n:r:p:h", opts, NULL)) != -1) {
        switch (c) {
        case 'n': snprintf(app.name, sizeof app.name, "%s", optarg); break;
        case 'r': snprintf(app.room, sizeof app.room, "%s", optarg); break;
        case 'p': port = atoi(optarg); break;
        case 'a': app.auto_connect = 1; break;
        case 'L': app.internet = 0; break;
        case 'I': app.inet_only = 1; break;
        case 'b': {
            broker_custom = 1;
            snprintf(app.broker, sizeof app.broker, "%s", optarg);
            char *col = strchr(app.broker, ':');
            if (col) { *col = 0; app.broker_port = (uint16_t)atoi(col + 1); }
            break;
        }
        case 's': {
            char host[128];
            snprintf(host, sizeof host, "%s", optarg);
            char *col = strchr(host, ':');
            uint16_t sp = 3478;
            if (col) { *col = 0; sp = (uint16_t)atoi(col + 1); }
            stun_use_server(host, sp);
            break;
        }
        case 'N': {
            struct sockaddr_in pub; int eim;
            if (stun_nat_check(&pub, &eim) < 0) { printf("no STUN server reachable\n"); exit(1); }
            printf("public address %s\nNAT mapping: %s\n", addr_str(&pub),
                   eim < 0 ? "unknown" : eim ? "endpoint-independent (hole punching OK)" : "symmetric");
            exit(0);
        }
        default: usage(argv[0]);
        }
    }
    for (char *s = app.name; *s; s++) if (*s == ' ') *s = '_';   /* names are one word */

    random_bytes(app.id, ID_LEN);
    to_hex(app.id, ID_LEN, app.id_hex);
    room_derive(app.room, app.room_key, app.signal_key, app.topic_tag);

    /* TCP listening socket for LAN connections */
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port) };
    socklen_t l = sizeof a;
    app.listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(app.listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(app.listen_fd, (struct sockaddr *)&a, sizeof a) < 0 || listen(app.listen_fd, 8) < 0) {
        perror("listen");
        exit(1);
    }
    getsockname(app.listen_fd, (struct sockaddr *)&a, &l);
    app.listen_port = ntohs(a.sin_port);
    set_nonblock(app.listen_fd, 1);

    app.lan_fd = app.inet_only ? -1 : lan_open();

    printf("p2pchat - peer-to-peer encrypted chat\n");
    printf("  name %s, id %s, room \"%s\"\n", app.name, app.id_hex, app.room);
    printf("  TCP port %u, LAN discovery %s\n", app.listen_port,
           app.lan_fd >= 0 ? "on (UDP broadcast port 45454)" : "off");
    printf("  internet discovery %s\n", app.internet ? "on (MQTT broker + STUN + TCP hole punching)" : "off");
    printf("  type /help for commands\n");
    fflush(stdout);
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    setvbuf(stdout, NULL, _IOLBF, 0);
    setup(argc, argv);
    ui_prompt();
    if (app.internet) mqtt_try_connect();
    if (app.lan_fd >= 0) lan_announce(app.lan_fd);
    int64_t last_announce = now_ms(), last_auto = 0;

    while (running) {
        static struct pollfd pf[4096];   /* birthday punch can use ~3000 sockets */
        static wtag_t tag[4096];
        int n = 0;
        pf[n] = (struct pollfd){ 0, POLLIN, 0 };             tag[n++] = (wtag_t){ W_STDIN, 0, 0 };
        pf[n] = (struct pollfd){ app.listen_fd, POLLIN, 0 }; tag[n++] = (wtag_t){ W_LISTEN, 0, 0 };
        if (app.lan_fd >= 0) { pf[n] = (struct pollfd){ app.lan_fd, POLLIN, 0 }; tag[n++] = (wtag_t){ W_LAN, 0, 0 }; }
        if (mq.fd >= 0)      { pf[n] = (struct pollfd){ mq.fd, POLLIN, 0 };      tag[n++] = (wtag_t){ W_MQTT, 0, 0 }; }
        for (int i = 0; i < MAX_PEERS; i++) {
            peer_t *p = app.peers[i];
            if (!p) continue;
            pf[n] = (struct pollfd){ p->fd, (short)(POLLIN | (peer_wants_write(p) ? POLLOUT : 0)), 0 };
            tag[n++] = (wtag_t){ W_PEER, p, i };
        }
        n += punch_fill(pf + n, tag + n, 4096 - n);

        if (poll(pf, (nfds_t)n, 100) < 0 && errno != EINTR) { perror("poll"); break; }

        for (int i = 0; i < n; i++) {
            short re = pf[i].revents;
            if (!re) continue;
            switch (tag[i].kind) {
            case W_STDIN: {
                /* read() instead of fgets(): poll() cannot see data that
                 * stdio already buffered, so we keep our own line buffer */
                static char in[4096];
                static size_t len;
                ssize_t r = read(0, in + len, sizeof in - 1 - len);
                if (r <= 0) { running = 0; break; }
                len += (size_t)r;
                char *nl;
                while ((nl = memchr(in, '\n', len)) != NULL) {
                    *nl = 0;
                    handle_line(in);
                    len -= (size_t)(nl + 1 - in);
                    memmove(in, nl + 1, len);
                }
                if (len == sizeof in - 1) { in[len] = 0; handle_line(in); len = 0; }
                break;
            }
            case W_LISTEN: {
                struct sockaddr_in from;
                socklen_t fl = sizeof from;
                int fd = accept(app.listen_fd, (struct sockaddr *)&from, &fl);
                if (fd >= 0) app_add_peer(fd, &from, "incoming", 0);
                break;
            }
            case W_LAN:  lan_on_readable(app.lan_fd); break;
            case W_MQTT:
                if (mqtt_read(&mq, on_mqtt) < 0) {
                    ui_print("*** lost the discovery broker, reconnecting soon");
                    mqtt_close(&mq);
                }
                break;
            case W_PEER: {
                peer_t *p = tag[i].ptr;
                if (p->dead) break;
                if ((re & (POLLIN | POLLHUP | POLLERR)) && peer_on_readable(p) < 0) p->dead = 1;
                if (!p->dead && (re & POLLOUT) && peer_flush(p) < 0) p->dead = 1;
                break;
            }
            default: punch_event(&tag[i], re); break;
            }
        }

        /* send what was queued this round, remove closed connections */
        for (int i = 0; i < MAX_PEERS; i++) {
            peer_t *p = app.peers[i];
            if (!p) continue;
            if (!p->dead && peer_flush(p) < 0) p->dead = 1;
            if (p->dead) {
                if (p->state == PS_READY && !app_is_connected(p->id)) {
                    int dup = 0;   /* closed as a duplicate? then stay quiet */
                    for (int j = 0; j < MAX_PEERS; j++)
                        if (j != i && app.peers[j] && !app.peers[j]->dead &&
                            memcmp(app.peers[j]->id, p->id, ID_LEN) == 0) dup = 1;
                    if (!dup) ui_print("*** %s disconnected", p->name);
                }
                peer_destroy(p);
                app.peers[i] = NULL;
            }
        }

        /* timers */
        int64_t now = now_ms();
        punch_tick();
        if (app.lan_fd >= 0 && now - last_announce >= 2000) { lan_announce(app.lan_fd); last_announce = now; }
        if (app.internet) {
            if (mq.fd < 0 && now >= mq_next_try) mqtt_try_connect();
            if (mq.fd >= 0 && now - mq_last_ping > 20000) { mqtt_ping(&mq); mq_last_ping = now; }
            if (mq.fd >= 0 && now - mq_last_presence > 30000) { publish_presence(1); mq_last_presence = now; }
        }
        if (app.auto_connect && now - last_auto > 3000) {
            /* group mode: the program with the smaller id starts each connection */
            last_auto = now;
            for (int i = 0; i < app.nknown; i++) {
                known_t *k = &app.known[i];
                if (known_online(k) && !app_is_connected(k->id) && memcmp(app.id, k->id, ID_LEN) < 0)
                    connect_known(k);
            }
        }
    }

    for (int i = 0; i < MAX_PEERS; i++)
        if (app.peers[i]) { peer_send(app.peers[i], T_BYE, NULL, 0); peer_flush(app.peers[i]); peer_destroy(app.peers[i]); }
    if (mq.fd >= 0) { publish_presence(0); mqtt_close(&mq); }
    printf("\nbye\n");
    return 0;
}
