/* punch.h - TCP hole punching: a direct TCP connection between two
 * programs that are both behind NAT, with no router configuration.
 *
 *  A (initiator)                    MQTT broker                 B
 *  pick local port Pa, listen on it
 *  STUN from Pa -> public Ma (kept open, so the NAT keeps Ma)
 *  REQ sid, cands {Ma, LAN ips:Pa} ----------> ---------------> same steps: Pb, Mb
 *                                  <--------- <--------------- ACK sid, cands {Mb, ...}
 *  connect() from Pa to Mb  ...  every 250 ms  ...  connect() from Pb to Ma
 *
 * Each outgoing SYN opens a "hole" in the sender's own NAT for the other
 * side's address. When the SYNs cross, both NATs let them in and TCP
 * "simultaneous open" (or our listener on Pa/Pb) completes ONE direct
 * connection. The broker only carried the addresses.
 */
#ifndef PUNCH_H
#define PUNCH_H

#include <poll.h>
#include "app.h"

typedef struct { int kind; void *ptr; int idx; } wtag_t;   /* poll bookkeeping */

void punch_start(const known_t *k);              /* we initiate */
void punch_on_signal(const char *msg);           /* REQ / ACK from the broker */
int  punch_fill(struct pollfd *pf, wtag_t *tag, int max);
void punch_event(const wtag_t *tag, short revents);
void punch_tick(void);

#endif
