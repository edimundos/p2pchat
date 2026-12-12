/* mqtt.c - see mqtt.h. Packet layouts follow the MQTT 3.1.1 standard. */
#include "mqtt.h"
#include "util.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define KEEPALIVE_S 60

static size_t put_len(uint8_t *b, size_t len)          /* "remaining length" */
{
    size_t i = 0;
    do {
        uint8_t d = len % 128;
        len /= 128;
        b[i++] = (uint8_t)(len ? d | 0x80 : d);
    } while (len);
    return i;
}

static size_t put_str(uint8_t *b, const void *s, size_t n)   /* 2-byte length + bytes */
{
    b[0] = (uint8_t)(n >> 8);
    b[1] = (uint8_t)n;
    memcpy(b + 2, s, n);
    return n + 2;
}

static int send_all(int fd, const uint8_t *b, size_t n)
{
    while (n) {
        ssize_t r = send(fd, b, n, MSG_NOSIGNAL);
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        b += r;
        n -= (size_t)r;
    }
    return 0;
}

/* header byte + remaining length + body */
static int send_packet(mqtt_t *m, uint8_t type, const uint8_t *body, size_t n)
{
    uint8_t pkt[16384];
    if (n + 5 > sizeof pkt) return -1;
    size_t k = 0;
    pkt[k++] = type;
    k += put_len(pkt + k, n);
    memcpy(pkt + k, body, n);
    return send_all(m->fd, pkt, k + n);
}

/* Give up on a connection that never got going: just close it. (Sending a
 * DISCONNECT here would block on a socket that is still connecting.) */
static int fail(mqtt_t *m)
{
    if (m->fd >= 0) close(m->fd);
    m->fd = -1;
    return -1;
}

int mqtt_open(mqtt_t *m, const char *host, uint16_t port, const char *client_id,
              const char *will_topic)
{
    struct sockaddr_in a;
    memset(m, 0, sizeof *m);
    m->fd = -1;
    m->next_id = 1;
    if (resolve4(host, port, &a) < 0) return -1;
    m->fd = socket(AF_INET, SOCK_STREAM, 0);
    if (m->fd < 0) return -1;
    if (connect_timeout(m->fd, &a, 5000) < 0) return fail(m);
    /* never let a stalled broker freeze the chat: sends give up after 5 s */
    struct timeval stv = { 5, 0 };
    setsockopt(m->fd, SOL_SOCKET, SO_SNDTIMEO, &stv, sizeof stv);

    uint8_t b[512];
    size_t k = 0;
    k += put_str(b + k, "MQTT", 4);
    b[k++] = 4;                         /* protocol level 3.1.1                */
    b[k++] = 0x02 | 0x04 | 0x20;        /* clean session, will flag, will retain */
    b[k++] = KEEPALIVE_S >> 8;
    b[k++] = KEEPALIVE_S & 0xff;
    k += put_str(b + k, client_id, strlen(client_id));
    k += put_str(b + k, will_topic, strlen(will_topic));
    k += put_str(b + k, "", 0);         /* will message: empty = "I'm gone"    */
    if (send_packet(m, 0x10, b, k) < 0) return fail(m);

    /* wait for CONNACK: 20 02 <flags> <return code> */
    struct timeval tv = { 5, 0 };
    setsockopt(m->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    uint8_t ack[4];
    size_t got = 0;
    while (got < 4) {
        ssize_t r = recv(m->fd, ack + got, 4 - got, 0);
        if (r <= 0) return fail(m);
        got += (size_t)r;
    }
    tv.tv_sec = 0;
    setsockopt(m->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (ack[0] != 0x20 || ack[3] != 0) return fail(m);
    return 0;
}

int mqtt_subscribe(mqtt_t *m, const char *filter)
{
    uint8_t b[512];
    size_t k = 0;
    b[k++] = (uint8_t)(m->next_id >> 8);
    b[k++] = (uint8_t)m->next_id++;
    k += put_str(b + k, filter, strlen(filter));
    b[k++] = 0;                         /* QoS 0 */
    return send_packet(m, 0x82, b, k);
}

int mqtt_publish(mqtt_t *m, const char *topic, const uint8_t *p, size_t n, int retain)
{
    uint8_t b[8192];
    size_t tl = strlen(topic);
    if (tl + n + 2 > sizeof b) return -1;
    size_t k = put_str(b, topic, tl);
    memcpy(b + k, p, n);
    return send_packet(m, (uint8_t)(0x30 | (retain ? 1 : 0)), b, k + n);
}

int mqtt_ping(mqtt_t *m)
{
    uint8_t p[2] = { 0xC0, 0x00 };
    return send_all(m->fd, p, 2);
}

int mqtt_read(mqtt_t *m, mqtt_cb cb)
{
    ssize_t r = recv(m->fd, m->buf + m->len, sizeof m->buf - m->len, 0);
    if (r == 0) return -1;
    if (r < 0) return (errno == EAGAIN || errno == EINTR) ? 0 : -1;
    m->len += (size_t)r;

    for (;;) {
        /* fixed header: type byte + 1..4 bytes of remaining length */
        size_t rem = 0, mult = 1, i = 1;
        if (m->len < 2) break;
        for (;;) {
            if (i >= m->len) return 0;               /* length not complete */
            rem += (m->buf[i] & 127) * mult;
            mult *= 128;
            if (!(m->buf[i++] & 128)) break;
            if (i > 4) return -1;
        }
        if (i + rem > sizeof m->buf) return -1;      /* too big for us */
        if (m->len < i + rem) break;                 /* body not complete */

        uint8_t type = m->buf[0];
        const uint8_t *body = m->buf + i;
        if ((type >> 4) == 3 && rem >= 2) {          /* PUBLISH */
            size_t tl = (size_t)body[0] << 8 | body[1];
            size_t off = 2 + tl + (((type >> 1) & 3) ? 2 : 0);
            if (off <= rem && tl < 256) {
                char topic[256];
                memcpy(topic, body + 2, tl);
                topic[tl] = 0;
                cb(topic, body + off, rem - off);
            }
        }
        /* CONNACK, SUBACK, PINGRESP: nothing to do */
        memmove(m->buf, m->buf + i + rem, m->len - i - rem);
        m->len -= i + rem;
    }
    return 0;
}

void mqtt_close(mqtt_t *m)
{
    if (m->fd >= 0) {
        uint8_t d[2] = { 0xE0, 0x00 };              /* DISCONNECT */
        send(m->fd, d, 2, MSG_NOSIGNAL);
        close(m->fd);
    }
    m->fd = -1;
}
