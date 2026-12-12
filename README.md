# p2pchat — peer-to-peer encrypted chat in C

Two (or more) copies of the program find each other and talk **directly over TCP**.
Works on one machine, on one LAN, and across the internet between two
different networks (e.g. an Android phone on mobile data and a PC on Wi-Fi)
**without any router configuration**, using STUN + TCP hole punching.

```
git clone <this repo> && cd p2pchat
make
./p2pchat -n alice          # terminal 1
./p2pchat -n bob            # terminal 2
```

Inside the chat: `/peers` → `/connect 1` → type messages. `/help` lists all commands.

## Features

| Course feature | How |
|---|---|
| Minimum: discovery + TCP chat | UDP broadcast on port 45454 (LAN), MQTT (internet) |
| 1. Encryption | X25519 key exchange per connection, XChaCha20-Poly1305 records (Monocypher) |
| 2. Group chat | `/connect all` or `--auto`: full mesh, one TCP connection per pair |
| 3. Not only text | `/send FILE`; receiver checks a BLAKE2b-256 hash → identical file |
| 7. Two machines, two networks | public MQTT broker for discovery only + STUN + TCP simultaneous open; birthday punch for symmetric NATs |

## Running on an Android phone (Termux)

1. Install **Termux** from F-Droid (https://f-droid.org/packages/com.termux/) —
   the Play Store build is outdated.
2. In Termux:
   ```
   pkg update
   pkg install git clang make
   git clone <this repo>
   cd p2pchat
   make
   ./p2pchat -n phone
   ```
3. Turn Wi-Fi **off** on the phone so it uses mobile data.
4. On the PC (different network): `./p2pchat -n pc`, wait for
   `found phone on the internet`, then `/connect phone`.

Check the NAT type of each side with `./p2pchat --nat`.
"endpoint-independent" on both sides = hole punching works.

## Architecture

Single process, single thread, one `poll()` loop (`main.c`) over:

| socket | module | purpose |
|---|---|---|
| stdin | main.c | user commands and chat lines |
| TCP listen (any port) | main.c | incoming LAN connections |
| UDP 45454 | lan.c | broadcast discovery on the LAN |
| TCP to MQTT broker | mqtt.c | discovery over the internet (addresses only) |
| TCP per peer | peer.c | the chat connections (encrypted) |
| hole-punch sockets | punch.c, stun.c | listener + STUN + repeated `connect()` on one port |

```
src/
  main.c     start-up, event loop, commands, peer table, discovery messages
  peer.c/h   one connection: HELLO handshake, record framing, text, files
  crypto.c/h key derivation, record encryption, discovery envelope
  lan.c/h    UDP broadcast discovery
  mqtt.c/h   minimal MQTT 3.1.1 client (CONNECT, SUBSCRIBE, PUBLISH, PING)
  stun.c/h   STUN Binding request over TCP -> our public IP:port, NAT test
  punch.c/h  TCP hole punching state machine
  proto.h    wire constants
  util.c/h   time, terminal output, sockets
  vendor/    Monocypher 4.0.2 (public domain / BSD-2)
```

### Message frame

```
HELLO (plaintext, once, both directions, 45 bytes, nothing readable)
  "P2PC" | version 2 | id (8) | X25519 public key (32)

RECORD (encrypted, repeated)
  length (4, big endian) | MAC (16) | ciphertext( type (1) | payload )
  types: 1 text, 2 file begin, 3 file data, 4 file end, 5 bye,
         6 name (always the first record: user names never travel in clear)
  nonce = per-direction message counter (never sent)
  the length field is authenticated as associated data
```

### How one message travels

`fgets(stdin)` → `handle_line()` → `peer_send(T_TEXT)` for each connected peer →
`record_seal()` encrypts into the peer's output buffer → `peer_flush()` `send()`s
when the socket is writable → … TCP … → other side `poll()` → `peer_on_readable()`
collects bytes until a full record → `record_open()` checks the MAC and decrypts →
`handle_record()` → `ui_print("[alice] hi")`.

### Internet path (feature 7)

1. Both programs connect to a public MQTT broker (`broker.emqx.io`) and publish
   an encrypted "I'm online" message on a topic derived from the room password.
   This is the **discovery server** — it never sees chat messages.
2. `/connect phone`: the PC picks a local port P, listens on it and asks a STUN
   server (over TCP, from port P) what its public address is → `89.x.x.x:Q`.
   It keeps that STUN connection open so the NAT keeps the mapping.
3. The PC sends `REQ` with its candidates (public `IP:Q` + LAN `IP:P`) to the
   phone through the broker; the phone does the same and answers `ACK`.
4. Both now call `connect()` from their port P to the other's public address
   every 250 ms. Each outgoing SYN opens the sender's NAT for the other side;
   when the SYNs cross, TCP simultaneous open (or the listener on P) completes
   **one direct TCP connection**. Then the normal HELLO + encrypted chat runs on it.

### Symmetric NAT (some mobile carriers): birthday punch

A symmetric NAT gives a **new random public port for every destination**, so
the port STUN reported is useless to the peer. Each side measures its NAT with
two STUN servers and sends `E` (endpoint-independent) or `S` (symmetric) with
its candidates. If one side is symmetric:

- the symmetric side opens **128 connections at once** towards the peer's public
  address → its NAT creates 128 random public ports;
- the other side sends SYNs to the symmetric side's IP on **guessed ports**
  (±64 around the STUN port first, then all ports shuffled), 1000 per second,
  each kept open 2.5 s;
- when a guess hits one of the 128 open ports, both NATs have matching entries
  and that pair finishes a TCP simultaneous open. Expected time ≈ 0.5–1 s
  (birthday paradox: 128 × 1000 guesses/s over 64 512 ports).

### Virtual phone + two-network lab (Docker)

`tests/natlab/natlab.sh` builds a fake internet in Docker with a real
**Termux (Android bionic libc) "phone"** behind a mobile-carrier NAT and a Linux
"PC" behind a home-router NAT (both routers drop unsolicited incoming
traffic, like real ones), plus a local STUN server and MQTT broker:

```
bash tests/natlab/natlab.sh up            # carrier NAT = endpoint-independent
bash tests/natlab/natlab.sh up symmetric  # carrier NAT = symmetric (random ports)
bash tests/natlab/natlab.sh test          # scripted chat + file + packet capture
bash tests/natlab/natlab.sh down
```

Results (December 2026): normal NAT → connected in a few ms with 2 SYNs;
symmetric carrier NAT → connected in 0.7–1.2 s via the birthday punch;
file byte-identical; the packet capture at the home router contains no
chat text and no user names.

### Proving encryption

```
sudo tcpdump -i any -A 'tcp and not port 1883' | grep -i "secret word"   # finds nothing
```
