#!/usr/bin/env bash
# Phase 1, test 5: the standby relay switch (decision D-07 revised), by hand.
#
# vps: S1 = main node (secret, disable_relay_data, empty relay whitelist + relay_all_peer_rpc,
#      listeners 11010), S2 = standby relay (same network + secret, no address, no TUN,
#      listener 11020, peer 127.0.0.1:11010, hostname hive-relay) — started later.
# p1, p2: public nodes (secure mode). b1, b2: credential members listing p1, p2, S1 and S2.
#
# RELAY_WL_MODE=hive (default): S2's relay_network_whitelist is what Hive renders today (the
#   private-line names only, here none) → S2's own network is not in its whitelist, so it
#   advertises avoid_relay_data and the black hole stays.
# RELAY_WL_MODE=fixed: the whitelist also names the main network → S2 carries the data.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh

stop_all
for n in vps p1 p2 b1 b2 m3; do uncut_all "$n"; done
# members never reach each other directly (NAT), only through relays
linkcut b1 b2; linkcut b2 b1; linkcut m3 b1; linkcut m3 b2; linkcut b1 m3; linkcut b2 m3
new_network
start_public p1
start_public p2

S1_FLAGS='disable_relay_data = true
relay_network_whitelist = ""
relay_all_peer_rpc = true
private_mode = false'
HOSTNAME_OVERRIDE=s1 ADMIN_LISTENERS='"tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"' \
  start_admin vps main "$S1_FLAGS" "tcp://${IP[p1]}:11010" "tcp://${IP[p2]}:11010"
sleep 2
PEERS=("tcp://${IP[p1]}:11010" "tcp://${IP[p2]}:11010" "tcp://$DOMAIN:11010" "tcp://$DOMAIN:11020")
C=$(card vps b1); start_member b1 main "$C" "private_mode = true" "${PEERS[@]}"
C=$(card vps b2); start_member b2 main "$C" "private_mode = true" "${PEERS[@]}"
unset C

if [[ ${RELAY_WL_MODE:-hive} == fixed ]]; then RELAY_WL=$LAB_NET_NAME; else RELAY_WL=""; fi
log "S2 relay_network_whitelist = '${RELAY_WL:+<main network name>}' (mode ${RELAY_WL_MODE:-hive})"
start_relay() {
  ET_PASS_ENV="LAB_NET_SECRET" et_start vps relay "$RPC_RELAY" "$(cat <<EOF
instance_name = "relay"
hostname = "hive-relay"
dhcp = false
listeners = ["tcp://0.0.0.0:11020"]
stun_servers = []
[network_identity]
network_name = "$LAB_NET_NAME"
network_secret = "\${LAB_NET_SECRET}"
[[peer]]
uri = "tcp://127.0.0.1:11010"
[flags]
no_tun = true
bind_device = false
private_mode = false
relay_network_whitelist = "$RELAY_WL"
relay_all_peer_rpc = true
$(et_flags_common)
EOF
)" --secure-mode true
}

# --- step A: everything up, S2 off
ms=$(wait_ping b1 "$(vip b2)" 30) && log "A: b1->b2 works ($ms ms after start)" || log "A: b1->b2 FAILS with public nodes up"
sleep 3
echo "### A: b1 routes (S2 off, p1+p2 up)"; routes_brief b1 "$RPC"
echo "### A: b1 connectors"; cli b1 "$RPC" connector list | jq -c '[.[] | {u: .url.url, s: .status}]'

# --- noise of the dead :11020 peer while S2 is off
l0=$(wc -l <"$RUN/b1-main/out.log"); c0=$(awk '{print $14+$15}' /proc/"$(cat "$RUN/b1-main/pid")"/stat)
sleep 30
l1=$(wc -l <"$RUN/b1-main/out.log"); c1=$(awk '{print $14+$15}' /proc/"$(cat "$RUN/b1-main/pid")"/stat)
log "noise with S2 off: $(( l1 - l0 )) warn lines in 30 s on b1; CPU $(( c1 - c0 )) ticks (1 tick = 10 ms) in 30 s"
grep -v stun "$RUN/b1-main/out.log" | tail -n 3 | cut -c1-200

# --- step B: cut p1 and p2 for b1 and b2 → only S1 is left
for n in b1 b2; do linkcut "$n" p1; linkcut "$n" p2; done
tB=$(now_ms)
ms=$(wait_noping b1 "$(vip b2)" 60) && log "B: b1->b2 stops $ms ms after the cut" || log "B: b1->b2 still works 60 s after the cut (no black hole?)"
sleep 20
echo "### B: b1 routes 20 s later (only S1 left)"; routes_brief b1 "$RPC"
ping_ok b1 "$(vip b2)" && log "B: b1->b2 ping OK (!)" || log "B: b1->b2 ping fails (black hole)"
ping_ok b1 "$(vip vps)" && log "B: b1->S1 ping OK" || log "B: b1->S1 ping fails"

# --- step C: start S2
inns b1 ping -D -n -i 0.2 -W 1 "$(vip b2)" >"$RUN/pingC.log" 2>&1 &
PING_PID=$!
tC=$(now_ms)
start_relay
ms=$(wait_route b1 "$RPC" hive-relay 60) && log "C: b1 sees hive-relay $ms ms after S2 started" || log "C: hive-relay never showed up on b1"
ms=$(wait_ping b1 "$(vip b2)" 60) && log "C: b1->b2 works again $(( $(now_ms) - tC )) ms after S2 started" || log "C: b1->b2 still broken 60 s after S2 started"
sleep 5
echo "### C: b1 routes (S2 on)"; routes_brief b1 "$RPC"
echo "### C: b1 peers"; cli b1 "$RPC" peer list | jq -c '.[] | {hostname, cost, tunnel_proto}'
echo "### C: S2 routes"; routes_brief vps "$RPC_RELAY"
grep -v stun "$RUN/vps-relay/out.log" | tail -n 5 | cut -c1-200 | scrub

# --- step D: restore p1/p2, then stop S2: how long is traffic interrupted?
for n in b1 b2; do uncut_all "$n"; linkcut "$n" "$( [[ $n == b1 ]] && echo b2 || echo b1)"; done
linkcut b1 m3; linkcut b2 m3
sleep 30
echo "### D: b1 routes 30 s after p1/p2 came back (S2 still on)"; routes_brief b1 "$RPC"
kill "$PING_PID" 2>/dev/null || true
inns b1 ping -D -n -i 0.2 -W 1 "$(vip b2)" >"$RUN/pingD.log" 2>&1 &
PING_PID=$!
sleep 3
et_stop vps relay
tD=$(now_ms); log "D: S2 stopped"
sleep 40
kill "$PING_PID" 2>/dev/null || true
gap=$(grep -ao '^\[[0-9.]*\]' "$RUN/pingD.log" | tr -d '[]' | awk 'NR>1{d=$1-p; if(d>m)m=d} {p=$1} END{printf "%.1f", m}')
log "D: longest gap between ping replies around stopping S2: ${gap} s (0.2 s = no interruption)"
echo "### D: b1 routes 40 s after S2 stopped"; routes_brief b1 "$RPC"

# --- step E: "b1 reaches p1 only, b2 reaches p2 only" (both still reach the VPS)
linkcut b1 p2; linkcut b2 p1
sleep 20
ping_ok b1 "$(vip b2)" && log "E1: b1(p1 only) -> b2(p2 only) works (!)" || log "E1: b1(p1 only) -> b2(p2 only) unreachable"
routes_brief b1 "$RPC" | grep -E '^b2 '
# a third member with an --allow-relay card, on both public nodes
C=$(card vps m3 --allow-relay)
start_member m3 main "$C" "private_mode = true" "tcp://${IP[p1]}:11010" "tcp://${IP[p2]}:11010"; unset C
ms=$(wait_ping b1 "$(vip b2)" 60) && log "E2: with m3 (allow_relay) on p1+p2: b1->b2 works after $ms ms" || log "E2: with m3 on p1+p2: still unreachable"
routes_brief b1 "$RPC" | grep -E '^b2 '
et_stop m3 main
ms=$(wait_noping b1 "$(vip b2)" 120) && log "E3: m3 gone: b1->b2 stops after $ms ms" || log "E3: m3 gone, still works after 120 s"
t0=$(now_ms); start_relay
ms=$(wait_ping b1 "$(vip b2)" 60) && log "E4: S2 on: b1->b2 works after $(( $(now_ms) - t0 )) ms" || log "E4: S2 on: still unreachable"
routes_brief b1 "$RPC" | grep -E '^b2 '
et_stop vps relay
