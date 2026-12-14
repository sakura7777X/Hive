#!/usr/bin/env bash
# X1: route injection by a secret holder (plain mode) and by a credential member (secure mode).
# Namespaces: b1 = m1, b2 = m2 (TUN members), x1 = inj (the injector, TUN), p1 = public node.
# Everything stays inside the lab namespaces: they have no default route to the outside.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e
XARGS=()   # extra command-line args for plain_node (arrays cannot prefix a call)

stop_all
for n in p1 b1 b2 x1 a1; do uncut_all "$n"; done
linkcut b1 b2; linkcut b2 b1; linkcut b1 x1; linkcut x1 b1; linkcut b2 x1; linkcut x1 b2
P1="tcp://${IP[p1]}:11010"
M1=10.144.0.31; M2=10.144.0.32; INJ=10.144.0.41

routes_m1() { inns b1 ip -4 route show | grep -v '10.99.0.0/24' | sed 's/^/    /'; }
# The probed addresses exist only on inj (a dummy interface in its namespace), so a reply to
# m1 proves the packets went over the road to inj. EasyTier's ICMP proxy answers from there.
inns x1 ip link add hldummy type dummy 2>/dev/null; inns x1 ip link set hldummy up
inns x1 ip addr replace 10.200.0.5/24 dev hldummy; inns x1 ip addr replace 192.0.2.7/32 dev hldummy
probe() { # probe <dst>: replies m1 gets out of 3
  inns b1 ping -n -c 3 -W 1 "$1" 2>/dev/null | sed -n 's/.* \([0-9]*\) received.*/\1/p'
}

echo "=== X1 (a)(b)(c): plain mode"
new_network
PUB_SECURE=0 start_public p1
plain_node b1 main "$RPC" "$M1/24" "" "" "$P1"
HN=m2 plain_node b2 main "$RPC" "$M2/24" "" "" "$P1"
XARGS=(--proxy-networks 10.200.0.0/24); HN=inj plain_node x1 main "$RPC" "$INJ/24" "" "" "$P1"; XARGS=()
ms=$(wait_ping b1 "$M2" 30) && log "m1 -> m2 works ($ms ms)"
sleep 8
echo "(a) m1 kernel routes with inj exporting 10.200.0.0/24:"; routes_m1
echo "    m1 route get 10.200.0.5: $(inns b1 ip route get 10.200.0.5 2>&1 | head -1)"
echo "    m1 ping replies from 10.200.0.5 (exists only on inj): $(probe 10.200.0.5) of 3"
echo "    m1 peer route list proxy_cidrs: $(cli b1 "$RPC" route list | jq -c '[.[] | select(.proxy_cidrs != "") | {hostname, proxy_cidrs}]')"

# (b) inj exports half the internet
XARGS=(--proxy-networks 0.0.0.0/1 --proxy-networks 128.0.0.0/1); HN=inj plain_node x1 main "$RPC" "$INJ/24" "" "" "$P1"; XARGS=()
sleep 12
echo "(b) m1 kernel routes with inj exporting 0.0.0.0/1 + 128.0.0.0/1:"; routes_m1
for d in 8.8.8.8 192.0.2.7 10.99.0.11; do echo "    m1 route get $d: $(inns b1 ip route get $d 2>&1 | head -1)"; done
echo "    m1 ping replies from 192.0.2.7 (exists only on inj): $(probe 192.0.2.7) of 3"
ping_ok b1 "$M2" && log "(b) m1 -> m2 still works" || log "(b) m1 -> m2 BROKEN"

# (c) m1 with manual routes
XARGS=(--manual-routes 10.88.0.0/24); plain_node b1 main "$RPC" "$M1/24" "" "" "$P1"; XARGS=()
ms=$(wait_ping b1 "$M2" 30) && log "(c) m1 (manual routes) -> m2 works ($ms ms)" || log "(c) m1 (manual routes) -> m2 BROKEN"
sleep 8
echo "(c) m1 kernel routes with --manual-routes 10.88.0.0/24:"; routes_m1
echo "    m1 route get 192.0.2.7: $(inns b1 ip route get 192.0.2.7 2>&1 | head -1)"
echo "    m1 ping replies from 192.0.2.7 (exists only on inj): $(probe 192.0.2.7) of 3"
echo "    TOML key: $(cli b1 "$RPC" node info | jq -r .config | grep -E '^(routes|manual)' | head -3)"

echo "=== X1 (d)(e): secure mode, credential member with a default card"
stop_all
new_network
start_public p1                       # secure-mode public node
start_admin a1 main "" "$P1"
sleep 2
C=$(card a1 m1); ET_CREDENTIAL=$C ET_PASS_ENV=ET_CREDENTIAL et_start b1 main "$RPC" "$(printf 'instance_name="main"\nhostname="b1"\nipv4="%s/24"\ndhcp=false\nlisteners=[]\n[network_identity]\nnetwork_name="%s"\n[[peer]]\nuri="%s"\n[flags]\n%s\n' "$M1" "$LAB_NET_NAME" "$P1" "$(et_flags_common)")" --network-name "$LAB_NET_NAME"
C=$(card a1 inj); ET_CREDENTIAL=$C ET_PASS_ENV=ET_CREDENTIAL et_start x1 main "$RPC" "$(printf 'instance_name="main"\nhostname="inj"\nipv4="%s/24"\ndhcp=false\nlisteners=[]\n[network_identity]\nnetwork_name="%s"\n[[peer]]\nuri="%s"\n[flags]\nenable_exit_node = true\n%s\n' "$INJ" "$LAB_NET_NAME" "$P1" "$(et_flags_common)")" --network-name "$LAB_NET_NAME" --proxy-networks 10.200.0.0/24
unset C
ms=$(wait_ping b1 "$INJ" 30) && log "(d) m1 -> inj works ($ms ms)" || log "(d) m1 -> inj FAILS"
sleep 10
echo "(d) m1 kernel routes, inj = credential member (default card) exporting 10.200.0.0/24:"; routes_m1
echo "    m1 ping replies from 10.200.0.5 (exists only on inj): $(probe 10.200.0.5) of 3"
echo "    admin a1 sees proxy_cidrs: $(cli a1 "$RPC" route list | jq -c '[.[] | select(.proxy_cidrs != "") | {hostname, proxy_cidrs}]')"
echo "    inj feature flags / version: $(cli x1 "$RPC" node info | jq -c '{proxy: .proxy_cidrs}')"
echo "(e) inj runs with enable_exit_node = true; m1 did not opt in (--exit-nodes): m1 route get 192.0.2.7: $(inns b1 ip route get 192.0.2.7 2>&1 | head -1)"
echo "    m1 ping replies from 192.0.2.7 (exists only on inj): $(probe 192.0.2.7) of 3"
