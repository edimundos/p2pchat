/* util.h - small helpers: time, terminal output, hex, sockets, addresses. */
#ifndef UTIL_H
#define UTIL_H

#include <stdint.h>
#include <stddef.h>
#include <netinet/in.h>

int64_t     now_ms(void);
void        random_bytes(void *buf, size_t n);

/* Print a line above the "> " prompt (so incoming text does not mix with it). */
void        ui_print(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void        ui_prompt(void);

void        to_hex(const uint8_t *in, size_t n, char *out);      /* out: 2n+1 */
int         from_hex(const char *in, uint8_t *out, size_t n);    /* 0 ok, -1 bad */

int         set_nonblock(int fd, int on);
int         set_reuse(int fd);          /* SO_REUSEADDR + SO_REUSEPORT */
const char *addr_str(const struct sockaddr_in *a);   /* "1.2.3.4:5678" */
int         parse_addr(const char *s, struct sockaddr_in *a);
int         resolve4(const char *host, uint16_t port, struct sockaddr_in *out);
int         connect_timeout(int fd, const struct sockaddr_in *a, int ms);

/* Local IPv4 addresses of up, non-loopback interfaces.
 * bcast (may be NULL) receives the matching broadcast address or 0. */
int         local_ipv4s(struct in_addr *addr, struct in_addr *bcast, int max);

#endif
