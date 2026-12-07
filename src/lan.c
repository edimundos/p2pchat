/* lan.c - UDP broadcast discovery, see lan.h. */
#include "lan.h"
#include "app.h"
#include "util.h"

#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int lan_open(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) return -1;
    int one = 1;
    /* SO_REUSEADDR (not SO_REUSEPORT): several programs on one machine can
     * bind port 45454 and each of them gets a copy of every broadcast. */
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(LAN_PORT),
                             .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) { close(fd); return -1; }
    set_nonblock(fd, 1);
    return fd;
}

static void send_to(int fd, struct in_addr ip, const char *msg, size_t n)
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(LAN_PORT), .sin_addr = ip };
    sendto(fd, msg, n, 0, (struct sockaddr *)&a, sizeof a);
}

void lan_announce(int fd)
{
    char msg[160];
    int n = snprintf(msg, sizeof msg, "P2PCHAT1 %s %s %u %s",
                     app.topic_tag, app.id_hex, app.listen_port, app.name);
    struct in_addr ip[16], bc[16];
    int k = local_ipv4s(ip, bc, 16);

    struct in_addr all = { .s_addr = htonl(INADDR_BROADCAST) };
    send_to(fd, all, msg, (size_t)n);                 /* 255.255.255.255  */
    for (int i = 0; i < k; i++)                       /* e.g. 192.168.1.255 */
        if (bc[i].s_addr) send_to(fd, bc[i], msg, (size_t)n);
}

void lan_on_readable(int fd)
{
    char buf[512], tag[32], idhex[32], name[NAME_LEN];
    unsigned port;
    struct sockaddr_in from;
    socklen_t fl;

    for (;;) {
        fl = sizeof from;
        ssize_t n = recvfrom(fd, buf, sizeof buf - 1, 0, (struct sockaddr *)&from, &fl);
        if (n <= 0) return;
        buf[n] = 0;
        name[0] = 0;
        if (sscanf(buf, "P2PCHAT1 %31s %31s %u %31[^\n]", tag, idhex, &port, name) != 4) continue;
        if (strcmp(tag, app.topic_tag) != 0) continue;     /* other room */
        if (strcmp(idhex, app.id_hex) == 0) continue;      /* our own broadcast */
        uint8_t id[ID_LEN];
        if (strlen(idhex) != 2 * ID_LEN || from_hex(idhex, id, ID_LEN) < 0) continue;

        known_t *k = app_known_update(id, name);
        if (!k) continue;
        if (!k->has_lan)
            ui_print("*** found %s on the LAN at %s:%u", name, inet_ntoa(from.sin_addr), port);
        k->has_lan = 1;
        k->lan = from;
        k->lan.sin_port = htons((uint16_t)port);
        k->lan_seen = now_ms();
    }
}
