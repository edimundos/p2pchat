/* util.c - small helpers used by every module. */
#include "util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

void random_bytes(void *buf, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) { perror("/dev/urandom"); exit(1); }
    size_t got = 0;
    while (got < n) {
        ssize_t r = read(fd, (uint8_t *)buf + got, n - got);
        if (r <= 0) { perror("read /dev/urandom"); exit(1); }
        got += (size_t)r;
    }
    close(fd);
}

void ui_prompt(void)
{
    printf("> ");
    fflush(stdout);
}

void ui_print(const char *fmt, ...)
{
    va_list ap;
    printf("\r\033[K");            /* go to line start and clear the prompt */
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    ui_prompt();
}

void to_hex(const uint8_t *in, size_t n, char *out)
{
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i]     = d[in[i] >> 4];
        out[2 * i + 1] = d[in[i] & 15];
    }
    out[2 * n] = 0;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int from_hex(const char *in, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        int hi = hexval(in[2 * i]), lo = hi < 0 ? -1 : hexval(in[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)(hi << 4 | lo);
    }
    return 0;
}

int set_nonblock(int fd, int on)
{
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, on ? (fl | O_NONBLOCK) : (fl & ~O_NONBLOCK));
}

int set_reuse(int fd)
{
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0) return -1;
#ifdef SO_REUSEPORT
    /* Needed so the hole-punching listener, the STUN connection and the
     * outgoing connect() attempts can all use the same local port. */
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one) < 0) return -1;
#endif
    return 0;
}

const char *addr_str(const struct sockaddr_in *a)
{
    static char buf[4][32];
    static int i;
    char *b = buf[i++ & 3];
    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &a->sin_addr, ip, sizeof ip);
    snprintf(b, 32, "%s:%u", ip, ntohs(a->sin_port));
    return b;
}

int parse_addr(const char *s, struct sockaddr_in *a)
{
    char ip[64];
    const char *colon = strrchr(s, ':');
    if (!colon || colon - s >= (long)sizeof ip) return -1;
    memcpy(ip, s, (size_t)(colon - s));
    ip[colon - s] = 0;
    long port = strtol(colon + 1, NULL, 10);
    if (port <= 0 || port > 65535) return -1;
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET;
    a->sin_port = htons((uint16_t)port);
    return inet_pton(AF_INET, ip, &a->sin_addr) == 1 ? 0 : -1;
}

int resolve4(const char *host, uint16_t port, struct sockaddr_in *out)
{
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) != 0 || !res) return -1;
    memcpy(out, res->ai_addr, sizeof *out);
    out->sin_port = htons(port);
    freeaddrinfo(res);
    return 0;
}

/* Blocking connect with a time limit. Leaves the socket in blocking mode. */
int connect_timeout(int fd, const struct sockaddr_in *a, int ms)
{
    set_nonblock(fd, 1);
    int r = connect(fd, (const struct sockaddr *)a, sizeof *a);
    if (r < 0 && errno != EINPROGRESS) { set_nonblock(fd, 0); return -1; }
    if (r < 0) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        if (poll(&p, 1, ms) != 1) { set_nonblock(fd, 0); errno = ETIMEDOUT; return -1; }
        int err = 0; socklen_t l = sizeof err;
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &l);
        if (err) { set_nonblock(fd, 0); errno = err; return -1; }
    }
    set_nonblock(fd, 0);
    return 0;
}

int local_ipv4s(struct in_addr *addr, struct in_addr *bcast, int max)
{
    struct ifaddrs *ifs, *it;
    int n = 0;
    if (getifaddrs(&ifs) < 0) return 0;
    for (it = ifs; it && n < max; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        if (!(it->ifa_flags & IFF_UP) || (it->ifa_flags & IFF_LOOPBACK)) continue;
        addr[n] = ((struct sockaddr_in *)it->ifa_addr)->sin_addr;
        if (bcast) {
            bcast[n].s_addr = 0;
            if ((it->ifa_flags & IFF_BROADCAST) && it->ifa_broadaddr)
                bcast[n] = ((struct sockaddr_in *)it->ifa_broadaddr)->sin_addr;
        }
        n++;
    }
    freeifaddrs(ifs);
    return n;
}
