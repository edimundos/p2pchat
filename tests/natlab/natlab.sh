#!/bin/bash
# NAT lab in Docker: a "phone" behind a mobile-carrier NAT and a "PC" behind
# a home-router NAT, connected only through a fake internet that has a STUN
# server and an MQTT broker. Proves TCP hole punching between two networks.
#
#            fake internet 203.0.113.0/24
#     +-------------+-----------------+-------------------+
#     | lab-server .2 (STUN 3478/3479, MQTT 1883)          |
#     |             |                 |                   |
#  lab-homegw .10 (NAT)        lab-carriergw .20 (NAT)
#     |  192.168.77.254              |  100.64.77.254
#  lab-pc 192.168.77.2          lab-phone 100.64.77.2  (Termux = Android libc)
#
# usage: natlab.sh up [eim|symmetric]   build everything
#        natlab.sh test                 run a scripted chat phone <-> pc
#        natlab.sh down                 remove containers and networks
set -eu
export MSYS_NO_PATHCONV=1
HERE="$(cd "$(dirname "$0")" && pwd)"
SRC="$(cd "$HERE/../.." && pwd)"
command -v cygpath >/dev/null && { HERE_W="$(cygpath -w "$HERE")"; SRC_W="$(cygpath -w "$SRC")"; } || { HERE_W="$HERE"; SRC_W="$SRC"; }
TERMUX_IMG=termux/termux-docker:x86_64
PHONE_IMG=p2p-termux:dev          # TERMUX_IMG + clang/make, made once
TERMUX_HOME=/data/data/com.termux/files/home
TBASH=/data/data/com.termux/files/usr/bin/bash

router() {   # name, wan ip, lan network, lan ip, masquerade options
    local name=$1 wan=$2 lan_net=$3 lan_ip=$4 masq=$5
    docker run -d --name "$name" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
        --network p2p-inet --ip "$wan" alpine:3.20 sleep infinity >/dev/null
    docker network connect --ip "$lan_ip" "$lan_net" "$name"
    docker exec "$name" apk add -q iptables tcpdump
    docker exec "$name" sh -c "
        W=\$(ip -o -4 addr | awk '/ $wan\\//{print \$2}')
        L=\$(ip -o -4 addr | awk '/ $lan_ip\\//{print \$2}')
        # NAT: rewrite inside addresses to our WAN address
        iptables -t nat -A POSTROUTING -o \$W -j MASQUERADE $masq
        # firewall like a real router: nothing NEW may come in from outside
        iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A FORWARD -i \$L -o \$W -j ACCEPT
        iptables -A FORWARD -j DROP
        iptables -A INPUT -i \$W -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        iptables -A INPUT -i \$W -j DROP"
}

client_route() {   # container, gateway: replace the default route (from a helper sharing its netns)
    docker run --rm --net "container:$1" --cap-add NET_ADMIN alpine:3.20 \
        sh -c "ip route del default 2>/dev/null; ip route add default via $2"
}

up() {
    local mode=${1:-eim} masq=""
    [ "$mode" = symmetric ] && masq="--random-fully"   # new random port per connection
    docker network create --subnet 203.0.113.0/24 p2p-inet >/dev/null
    docker network create --subnet 192.168.77.0/24 p2p-home >/dev/null
    docker network create --subnet 100.64.77.0/24 p2p-carrier >/dev/null

    echo "== fake internet: STUN + MQTT server"
    docker run -d --name lab-server --network p2p-inet --ip 203.0.113.2 alpine:3.20 sleep infinity >/dev/null
    docker exec lab-server apk add -q python3 mosquitto
    docker cp "$HERE_W/stun_server.py" lab-server:/stun_server.py
    docker exec lab-server sh -c 'printf "listener 1883 0.0.0.0\nallow_anonymous true\n" > /m.conf'
    docker exec -d lab-server mosquitto -c /m.conf
    docker exec -d lab-server sh -c 'python3 -u /stun_server.py > /stun.log 2>&1'

    echo "== routers (carrier NAT mode: $mode)"
    router lab-homegw    203.0.113.10 p2p-home    192.168.77.254 ""
    router lab-carriergw 203.0.113.20 p2p-carrier 100.64.77.254  "$masq"

    echo "== PC (Alpine Linux) behind the home router"
    docker run -d --name lab-pc alpine:3.20 sleep infinity >/dev/null
    docker exec lab-pc apk add -q build-base
    docker cp "$SRC_W" lab-pc:/p2pchat
    docker exec lab-pc sh -c 'cd /p2pchat && make clean >/dev/null && make 2>&1 | grep -E "warning|error" || true'
    docker network disconnect bridge lab-pc
    docker network connect --ip 192.168.77.2 p2p-home lab-pc
    client_route lab-pc 192.168.77.254

    echo "== phone (Termux: Android bionic libc + Termux packages) behind the carrier NAT"
    if ! docker image inspect $PHONE_IMG >/dev/null 2>&1; then
        echo "   (first run: installing clang + make inside Termux, a few minutes)"
        docker run -d --name lab-phone-prep $TERMUX_IMG sleep infinity >/dev/null
        sleep 3
        docker exec -u system lab-phone-prep $TBASH -lc '(yes | pkg update; pkg install -y clang make git) >/dev/null 2>&1'
        docker commit lab-phone-prep $PHONE_IMG >/dev/null
        docker rm -f lab-phone-prep >/dev/null
    fi
    docker run -d --name lab-phone $PHONE_IMG sleep infinity >/dev/null
    sleep 2
    docker exec -u system lab-phone $TBASH -lc 'uname -sm; clang --version | head -1'
    docker cp "$SRC_W" lab-phone:$TERMUX_HOME/p2pchat
    docker exec lab-phone chown -R system:system $TERMUX_HOME/p2pchat
    docker exec -u system lab-phone $TBASH -lc 'cd ~/p2pchat && make clean >/dev/null && make 2>&1 | grep -E "warning|error" || echo "   built with no warnings"'
    docker network disconnect bridge lab-phone
    docker network connect --ip 100.64.77.2 p2p-carrier lab-phone
    client_route lab-phone 100.64.77.254
    echo "== lab is up"
}

test_chat() {
    local room="lab$RANDOM" T
    T=$(mktemp -d)
    local TW="$T"; command -v cygpath >/dev/null && TW="$(cygpath -w "$T")"
    local OPTS="-r $room --broker 203.0.113.2 --stun 203.0.113.2:3478"
    echo "== NAT type seen by each side"
    echo -n "pc:    "; docker exec lab-pc /p2pchat/p2pchat --stun 203.0.113.2:3478 --nat | tr '\n' ' '; echo
    echo -n "phone: "; docker exec -u system lab-phone $TBASH -lc "~/p2pchat/p2pchat --stun 203.0.113.2:3478 --nat" | tr '\n' ' '; echo

    head -c 200000 /dev/urandom > "$T/photo.jpg"
    docker cp "$TW/photo.jpg" lab-phone:$TERMUX_HOME/photo.jpg
    docker exec lab-phone chown system:system $TERMUX_HOME/photo.jpg

    # packet capture on the home router's internet side, for the encryption check
    docker exec lab-homegw sh -c 'pkill tcpdump; rm -f /cap.pcap' 2>/dev/null || true
    docker exec -d lab-homegw tcpdump -i any -U -w /cap.pcap tcp
    ( sleep 16; echo "hi phone, PC here"; sleep 8; echo "/quit" ) \
        | docker exec -i lab-pc sh -c "mkdir -p /tmp/$room && cd /tmp/$room && /p2pchat/p2pchat -n pc $OPTS" > "$T/pc.log" 2>&1 &
    sleep 1
    ( sleep 6; echo "/peers"; echo "/connect pc"; sleep 10; echo "hello from the phone on mobile data";
      echo "/send photo.jpg"; sleep 6; echo "/quit" ) \
        | docker exec -i -u system lab-phone $TBASH -lc "cd ~ && ~/p2pchat/p2pchat -n phone $OPTS" > "$T/phone.log" 2>&1 &
    wait

    clean() { sed 's/\x1b\[K//g; s/\r//g; s/^> //' "$1"; }
    echo "===== phone (behind carrier NAT 203.0.113.20) ====="; clean "$T/phone.log"
    echo "===== pc (behind home NAT 203.0.113.10) =====";        clean "$T/pc.log"
    echo "===== encryption check (capture at the home router) ====="
    docker exec lab-homegw sh -c 'sleep 1; pkill tcpdump; sleep 1
        echo "captured TCP packets: $(tcpdump -r /cap.pcap 2>/dev/null | wc -l)"
        echo "packets containing the chat text \"hello from the phone\": $(tcpdump -r /cap.pcap -A 2>/dev/null | grep -c "hello from the phone")"
        echo "packets containing the user name \"phone\" in clear: $(tcpdump -r /cap.pcap -A 2>/dev/null | grep -c "phone")"'
    echo "===== file check ====="
    docker cp lab-pc:/tmp/$room/received/photo.jpg "$TW/got.jpg" 2>/dev/null && cmp "$T/photo.jpg" "$T/got.jpg" \
        && echo "photo.jpg received byte-identical" || echo "file NOT received correctly"
    rm -rf "$T"
}

down() {
    docker rm -f lab-phone-prep lab-server lab-homegw lab-carriergw lab-pc lab-phone >/dev/null 2>&1 || true
    docker network rm p2p-inet p2p-home p2p-carrier >/dev/null 2>&1 || true
    echo "lab removed"
}

case "${1:-}" in
    up)   up "${2:-eim}" ;;
    test) test_chat ;;
    down) down ;;
    *)    echo "usage: $0 up [eim|symmetric] | test | down"; exit 2 ;;
esac
