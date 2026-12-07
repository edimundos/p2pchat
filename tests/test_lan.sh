#!/bin/bash
# Two programs on one machine: LAN discovery, chat, file transfer.
# Usage: tests/test_lan.sh   (from the project directory, after make)
set -u
cd "$(dirname "$0")/.."
BIN="$(pwd)/p2pchat"
T=$(mktemp -d)
head -c 300000 /dev/urandom > "$T/blob.bin"

( sleep 5; echo "hi bob, this is alice"; sleep 4; echo "/quit" ) \
    | (cd "$T" && mkdir -p a && cd a && exec "$BIN" -n alice --lan-only) > "$T/alice.log" 2>&1 &
sleep 0.5
( sleep 3; echo "/peers"; echo "/connect alice"; sleep 1.5; echo "hello alice, bob here";
  echo "/send $T/blob.bin"; sleep 4; echo "/quit" ) \
    | (cd "$T" && mkdir -p b && cd b && exec "$BIN" -n bob --lan-only) > "$T/bob.log" 2>&1 &
wait

clean() { sed 's/\x1b\[K//g; s/\r//g; s/^> //' "$1"; }
echo "===== alice ====="; clean "$T/alice.log"
echo "===== bob =====";   clean "$T/bob.log"
echo "===== file check ====="
cmp "$T/blob.bin" "$T/a/received/blob.bin" && echo "received file is byte-identical"
rm -rf "$T"
