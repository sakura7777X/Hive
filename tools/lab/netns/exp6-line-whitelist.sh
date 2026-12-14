#!/usr/bin/env bash
# Phase 1, test 6: a B–C private line (its own network) through the VPS as a shared node.
# b1 holds the line secret, c1 joins with a credential issued by b1. They reach each other
# only through the VPS: S1 (:11010, relay whitelist "" + relay_all_peer_rpc) and, later,
# S2 (:11020, whitelist = main network + exact line name).
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh

stop_all
for n in vps p1 p2 b1 c1; do uncut_all "$n"; done
linkcut b1 c1; linkcut c1 b1
new_network
export LINE_NAME="line-$(rand_alnum 10)" LINE_SECRET; LINE_SECRET=$(rand_alnum 32)

S1_FLAGS='disable_relay_data = true
relay_network_whitelist = ""
relay_all_peer_rpc = true
private_mode = false'
HOSTNAME_OVERRIDE=s1 ADMIN_LISTENERS='"tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"' \
  start_admin vps main "$S1_FLAGS"
eval "$(sed -n '/^start_relay() {/,/^}/p' exp5-standby-relay.sh)"

line_peers() { for u in "$@"; do printf '[[peer]]\nuri = "%s"\n' "$u"; done; }
start_line_b() { # b1: line admin (secret), secure mode from the command line
  ET_PASS_ENV="LINE_SECRET" et_start b1 line "$RPC" "$(cat <<EOF
instance_name = "line"
hostname = "b1"
ipv4 = "10.145.0.1/29"
dhcp = false
listeners = []
credential_file = "$RUN/b1-line/credentials.json"
[network_identity]
network_name = "$LINE_NAME"
network_secret = "\${LINE_SECRET}"
$(line_peers "$@")
[flags]
private_mode = true
$(et_flags_common)
EOF
)" --secure-mode true
}
start_line_c() { # c1: credential member of the line
  ET_CREDENTIAL=$1 ET_PASS_ENV="ET_CREDENTIAL" et_start c1 line "$RPC" "$(cat <<EOF
instance_name = "line"
hostname = "c1"
ipv4 = "10.145.0.2/29"
dhcp = false
listeners = []
[network_identity]
network_name = "$LINE_NAME"
$(shift; line_peers "$@")
[flags]
private_mode = true
$(et_flags_common)
EOF
)" --network-name "$LINE_NAME"
}
VPS_PEERS=("tcp://$DOMAIN:11010" "tcp://$DOMAIN:11020")

# --- 1: only S1 (control only)
start_line_b "${VPS_PEERS[@]}"
sleep 2
C=$(cli b1 "$RPC" credential generate --ttl 3600 --reusable false --credential-id c1 | jq -r .credential_secret)
start_line_c "$C" "${VPS_PEERS[@]}"
ms=$(wait_route c1 "$RPC" b1 30) && log "1: c1 sees b1 in its routes after $ms ms (S1 only)" || log "1: c1 never sees b1 (S1 only)"
ping_ok c1 10.145.0.1 && log "1: c1 -> b1 ping OK through S1 (!)" || log "1: c1 -> b1 ping fails through S1 (data dropped, as designed)"
echo "### 1: c1 routes"; routes_brief c1 "$RPC"
echo "### 1: S1 foreign networks"; cli vps "$RPC" peer list-foreign 2>/dev/null | jq -c 'to_entries? // . | tostring | .[0:300]' || true

# --- 2: S2 on with the exact line name in its whitelist
RELAY_WL="$LAB_NET_NAME $LINE_NAME"
t0=$(now_ms); start_relay
ms=$(wait_ping c1 10.145.0.1 60) && log "2: S2 on: c1 -> b1 works $(( $(now_ms) - t0 )) ms after S2 started" || log "2: S2 on: still no data"
echo "### 2: c1 routes"; routes_brief c1 "$RPC"

# --- 3: S2 whitelist WITHOUT the line name
et_stop vps relay
RELAY_WL="$LAB_NET_NAME"; start_relay
sleep 20
ping_ok c1 10.145.0.1 && log "3: S2 without the line name: c1 -> b1 works (!)" || log "3: S2 without the line name: no data"
routes_brief c1 "$RPC" | grep -E '^b1 ' || true
et_stop vps relay

# --- 4: secret holder must come first (S2 with the line name)
et_stop b1 line; et_stop c1 line
RELAY_WL="$LAB_NET_NAME $LINE_NAME"; start_relay
sleep 2
start_line_c "$C" "tcp://$DOMAIN:11020"
sleep 15
ping_ok c1 10.145.0.1 && log "4: c1 alone works (!)" || log "4: c1 alone (b1 offline) is not in"
grep -ai "not established\|secret-verified" "$RUN/vps-relay/out.log" "$RUN/c1-line/out.log" | tail -n 2 | cut -c1-220 || true
t0=$(now_ms); start_line_b "tcp://$DOMAIN:11020"
ms=$(wait_ping c1 10.145.0.1 90) && log "4: after b1 (secret holder) connected: c1 -> b1 works $(( $(now_ms) - t0 )) ms later" || log "4: c1 still not in 90 s after b1 came"
unset C
