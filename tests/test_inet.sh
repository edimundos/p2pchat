#!/bin/bash
# Internet path on one machine: MQTT discovery, STUN, hole punching.
# --inet-only disables LAN discovery and LAN candidates, so the only way to
# connect is through the public address (needs NAT "hairpinning" when both
# programs sit behind the same NAT; between two networks it is not needed).
set -u
cd "$(dirname "$0")/.."
BIN="$(pwd)/p2pchat"
T=$(mktemp -d)
ROOM="test-$RANDOM$RANDOM"

( sleep 14; echo "hi from alice"; sleep 6; echo "/quit" ) \
    | "$BIN" -n alice -r "$ROOM" --inet-only ${BROKER:+--broker $BROKER} > "$T/alice.log" 2>&1 &
sleep 1
( sleep 6; echo "/peers"; echo "/connect alice"; sleep 10; echo "hello from bob"; sleep 4; echo "/quit" ) \
    | "$BIN" -n bob -r "$ROOM" --inet-only ${BROKER:+--broker $BROKER} > "$T/bob.log" 2>&1 &
wait

clean() { sed 's/\x1b\[K//g; s/\r//g; s/^> //' "$1"; }
echo "===== alice ====="; clean "$T/alice.log"
echo "===== bob =====";   clean "$T/bob.log"
rm -rf "$T"
