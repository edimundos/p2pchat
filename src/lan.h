/* lan.h - discovery on the local network by UDP broadcast.
 *
 * Every 2 seconds each program broadcasts one datagram to UDP port 45454:
 *     "P2PCHAT1 <room tag> <id hex> <tcp port> <name>"
 * and listens on the same port for the datagrams of the others.
 * The sender's IP comes from recvfrom(), the TCP port from the text.
 */
#ifndef LAN_H
#define LAN_H

int  lan_open(void);
void lan_announce(int fd);
void lan_on_readable(int fd);

#endif
