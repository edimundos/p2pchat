/* mqtt.h - the smallest MQTT 3.1.1 client that discovery needs.
 *
 * Used only for discovery over the internet ("who is online" and
 * "here are my addresses, let's punch"). Chat messages never go here.
 * Packets used: CONNECT/CONNACK, SUBSCRIBE, PUBLISH (QoS 0), PINGREQ,
 * DISCONNECT. The socket stays blocking; we only recv() after poll().
 */
#ifndef MQTT_H
#define MQTT_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    int     fd;
    uint8_t buf[16384];
    size_t  len;
    uint16_t next_id;
} mqtt_t;

typedef void (*mqtt_cb)(const char *topic, const uint8_t *payload, size_t n);

/* Connect and log in. will_topic gets an empty retained message from the
 * broker if we vanish without saying goodbye. Returns 0 or -1. */
int  mqtt_open(mqtt_t *m, const char *host, uint16_t port, const char *client_id,
               const char *will_topic);
int  mqtt_subscribe(mqtt_t *m, const char *filter);
int  mqtt_publish(mqtt_t *m, const char *topic, const uint8_t *p, size_t n, int retain);
int  mqtt_ping(mqtt_t *m);
int  mqtt_read(mqtt_t *m, mqtt_cb cb);       /* -1: connection lost */
void mqtt_close(mqtt_t *m);

#endif
