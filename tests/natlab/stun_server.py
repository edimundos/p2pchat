#!/usr/bin/env python3
"""Minimal STUN server over TCP (RFC 5389 Binding only) for the NAT lab.

Listens on ports 3478 and 3479 and answers each Binding request with
XOR-MAPPED-ADDRESS = the address the request came from (i.e. what the
client's NAT turned it into). Connections stay open until the client
closes them, like a real server.
"""
import socket
import struct
import threading

MAGIC = 0x2112A442


def handle(conn, addr):
    try:
        while True:
            hdr = conn.recv(20, socket.MSG_WAITALL)
            if len(hdr) < 20:
                return
            mtype, length, magic = struct.unpack("!HHI", hdr[:8])
            txid = hdr[8:20]
            if length:
                conn.recv(length, socket.MSG_WAITALL)
            if mtype != 0x0001 or magic != MAGIC:
                return
            ip = struct.unpack("!I", socket.inet_aton(addr[0]))[0] ^ MAGIC
            port = addr[1] ^ (MAGIC >> 16)
            attr = struct.pack("!HHBBHI", 0x0020, 8, 0, 1, port, ip)
            conn.sendall(struct.pack("!HHI", 0x0101, len(attr), MAGIC) + txid + attr)
            print(f"STUN {addr[0]}:{addr[1]}", flush=True)
    except OSError:
        pass
    finally:
        conn.close()


def serve(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(64)
    while True:
        c, a = s.accept()
        threading.Thread(target=handle, args=(c, a), daemon=True).start()


if __name__ == "__main__":
    threading.Thread(target=serve, args=(3479,), daemon=True).start()
    serve(3478)
