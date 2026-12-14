#!/usr/bin/env bash
# D-24 test 11: two plain-mode test nodes that can only meet through a real public plain
# EasyTier node (RELAY, default tcp://183.230.36.171:11010). Random network name and secret,
# no listeners, no direct connections. Temporary NAT for two extra namespaces only; removed
# at the end.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e; trap "" HUP
RELAY=${RELAY:-tcp://183.230.36.171:11010}
OUT=$(ip route show default | awk '{print $5; exit}')
IP[r1]=10.99.0.71; IP[r2]=10.99.0.72
for n in r1 r2; do
  ip netns add "hl-$n" 2>/dev/null
  ip link add "v-$n" type veth peer name eth0 netns "hl-$n" 2>/dev/null
  ip link set "v-$n" master "$BR" up
  inns "$n" ip addr replace "${IP[$n]}/24" dev eth0; inns "$n" ip link set eth0 up; inns "$n" ip link set lo up
  inns "$n" ip route replace default via 10.99.0.1
  mkdir -p "/etc/netns/hl-$n"; echo "nameserver 1.1.1.1" >"/etc/netns/hl-$n/resolv.conf"
done
inns r1 iptables -A OUTPUT -d 10.99.0.72 -j DROP; inns r2 iptables -A OUTPUT -d 10.99.0.71 -j DROP
old_fwd=$(cat /proc/sys/net/ipv4/ip_forward); echo 1 >/proc/sys/net/ipv4/ip_forward
iptables -t nat -A POSTROUTING -s 10.99.0.64/28 -o "$OUT" -j MASQUERADE
iptables -I FORWARD 1 -s 10.99.0.64/28 -o "$OUT" -j ACCEPT
iptables -I FORWARD 1 -d 10.99.0.64/28 -m state --state ESTABLISHED,RELATED -j ACCEPT
log "temporary NAT for r1, r2 via $OUT"
XARGS=()
new_network
FLAGS_EXTRA='disable_p2p = true' plain_node r1 main 15888 "10.146.0.1/24" "" "" "$RELAY"
FLAGS_EXTRA='disable_p2p = true' plain_node r2 main 15888 "10.146.0.2/24" "" "" "$RELAY"
if ms=$(wait_ping r1 10.146.0.2 90); then
  log "r1 -> r2 over the real public node: works after $ms ms"
  inns r1 ping -n -c 20 -i 0.5 10.146.0.2 | tail -2
else log "r1 -> r2 over the real public node: NO data in 90 s"; fi
echo "### r1 peers"; cli r1 15888 peer list | jq -c '.[] | {hostname, cost, tunnel_proto, lat_ms}' | sed 's/"hostname":"PublicServer_[^"]*"/"hostname":"PublicServer_<public node>"/'
echo "### r1 routes"; routes_brief r1 15888 | sed 's/PublicServer_[^ ]*/PublicServer_<public node>/g'
# cleanup
et_stop r1 main; et_stop r2 main
iptables -D FORWARD -d 10.99.0.64/28 -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -D FORWARD -s 10.99.0.64/28 -o "$OUT" -j ACCEPT
iptables -t nat -D POSTROUTING -s 10.99.0.64/28 -o "$OUT" -j MASQUERADE
echo "$old_fwd" >/proc/sys/net/ipv4/ip_forward
for n in r1 r2; do ip netns del "hl-$n"; ip link del "v-$n" 2>/dev/null; rm -rf "/etc/netns/hl-$n"; done
log "temporary NAT and r1/r2 removed"
