#!/bin/bash
# Group chat: three programs, every pair has its own TCP connection (full mesh),
# a line typed by one user appears at both others.
#   tests/test_group.sh auto     - everybody started with --auto
#   tests/test_group.sh manual   - everybody types "/connect all" at the same time
set -u
cd "$(dirname "$0")/.."
BIN="$(pwd)/p2pchat"
MODE=${1:-auto}
ROOM="group$RANDOM"
T=$(mktemp -d)
FLAGS="-r $ROOM --lan-only"
[ "$MODE" = auto ] && FLAGS="$FLAGS --auto"

run() {   # name, delay before its message
    local name=$1 d=$2
    ( sleep 4; [ "$MODE" = manual ] && echo "/connect all"; sleep 4; echo "/who"
      sleep "$d"; echo "message from $name"; sleep 6; echo "/quit" ) \
        | (mkdir -p "$T/$name" && cd "$T/$name" && exec "$BIN" -n "$name" $FLAGS) > "$T/$name.log" 2>&1 &
}
run alice 0; run bob 1; run carol 2
wait

clean() { sed 's/\x1b\[K//g; s/\r//g; s/^> //' "$1"; }
ok=1
for me in alice bob carol; do
    echo "===== $me ====="
    clean "$T/$me.log" | grep -aE "connected to|^  [a-z]+ |\[.*\] message"
    for other in alice bob carol; do
        [ "$me" = "$other" ] && continue
        grep -aq "\[$other\] message from $other" "$T/$me.log" || { echo "  MISSING: $me did not get $other's message"; ok=0; }
    done
    n=$(clean "$T/$me.log" | grep -acE "^  (alice|bob|carol) ")
    echo "  open connections listed by /who: $n"
    [ "$n" -eq 2 ] || ok=0
done
[ $ok = 1 ] && echo "GROUP CHAT OK: full mesh, every message reached both other users" || echo "GROUP CHAT FAILED"
rm -rf "$T"
