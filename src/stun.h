/* stun.h - learn our public IP:port as seen from the internet (STUN over TCP).
 *
 * Behind NAT our socket 192.168.x.x:P appears on the internet as
 * PUBLIC_IP:Q. A STUN server simply tells us PUBLIC_IP:Q (RFC 5389,
 * XOR-MAPPED-ADDRESS). We ask over TCP from the same local port that we
 * later use for hole punching, so the answer is the port the other peer
 * must aim at.
 */
#ifndef STUN_H
#define STUN_H

#include <netinet/in.h>
#include <stdint.h>

/* Ask STUN servers (first that answers) from local port lport.
 * If keep_fd is not NULL the TCP connection is left open in *keep_fd:
 * while it is open, the NAT keeps the mapping alive. 0 ok, -1 fail. */
int stun_query(uint16_t lport, struct sockaddr_in *mapped, int *keep_fd);

/* Ask two different servers from one local port and compare the answers.
 * *eim = 1: same public port for both ("endpoint-independent mapping",
 * hole punching works); 0: different ports (symmetric NAT). */
int stun_nat_check(struct sockaddr_in *mapped, int *eim);

/* Ask two different servers from local port lport, keep both connections
 * open (so the NAT keeps the mappings). Returns how many answered (0-2). */
int stun_query2(uint16_t lport, struct sockaddr_in m[2], int keep[2]);

/* Replace the public server list (used by the --stun option). */
void stun_use_server(const char *host, uint16_t port);

#endif
