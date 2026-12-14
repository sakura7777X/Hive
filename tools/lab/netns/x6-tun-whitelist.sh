#!/usr/bin/env bash
# X6: tcp_whitelist / udp_whitelist on a TUN node. b1 = m1 (whitelist 7443 / udp 9),
# b2 = m2. m1 serves HTTP on all addresses at 7443 and 8000; m2 serves 9000.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e
XARGS=()
stop_all; for n in p1 b1 b2; do uncut_all "$n"; done
linkcut b1 b2; linkcut b2 b1
P1="tcp://${IP[p1]}:11010"; M1=10.144.0.31; M2=10.144.0.32
new_network; PUB_SECURE=0 start_public p1
TOP_EXTRA='tcp_whitelist = ["7443"]
udp_whitelist = ["9"]' plain_node b1 main "$RPC" "$M1/24" "" "" "$P1"
plain_node b2 main "$RPC" "$M2/24" "" "" "$P1"
mkdir -p /var/empty
for p in 7443 8000; do setsid ip netns exec "$(ns b1)" python3 -I -m http.server "$p" --directory /var/empty >/dev/null 2>&1 </dev/null & echo $! >>"$RUN/x6.pids"; done
setsid ip netns exec "$(ns b2)" python3 -I -m http.server 9000 --directory /var/empty >/dev/null 2>&1 </dev/null & echo $! >>"$RUN/x6.pids"
wait_ping b2 "$M1" 30 >/dev/null; sleep 2
http() { inns "$1" curl -s -o /dev/null -m 4 -w '%{http_code}' "$2" | grep -q '^200$' && echo OK || echo BLOCKED; }
echo "m2 -> m1:7443 (whitelisted):     $(http b2 "http://$M1:7443/")"
echo "m2 -> m1:8000 (not whitelisted): $(http b2 "http://$M1:8000/")"
echo "m2 ping m1 (ICMP):               $(ping_ok b2 "$M1" && echo OK || echo BLOCKED)"
echo "m1 -> m2:9000 (m1's outbound):   $(http b1 "http://$M2:9000/")"
echo "m1 ping m2:                      $(ping_ok b1 "$M2" && echo OK || echo BLOCKED)"
udp() { # udp <port>: does a datagram from m2 reach a receiver on m1:<port>?
  rm -f "$RUN/x6.udp"
  inns b1 timeout 5 python3 -I -c 'import socket,sys;s=socket.socket(2,2);s.bind(("0.0.0.0",int(sys.argv[1])));s.settimeout(4);s.recvfrom(9);open(sys.argv[2],"w").write("x")' "$1" "$RUN/x6.udp" 2>/dev/null &
  local rp=$!; sleep 0.5
  inns b2 python3 -I -c 'import socket,sys,time
s=socket.socket(2,2)
for _ in range(5): s.sendto(b"x",(sys.argv[1],int(sys.argv[2]))); time.sleep(0.2)' "$M1" "$1"
  wait "$rp"; [[ -f $RUN/x6.udp ]] && echo ARRIVED || echo BLOCKED
}
echo "UDP m2 -> m1:9 (whitelisted):     $(udp 9)"
echo "UDP m2 -> m1:5353 (not allowed):  $(udp 5353)"
for p in $(cat "$RUN/x6.pids"); do kill "$p" 2>/dev/null; done; rm -f "$RUN/x6.pids"
