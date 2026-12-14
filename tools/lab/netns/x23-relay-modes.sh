#!/usr/bin/env bash
# X2 + X3: the VPS's two nodes (S1 = introducer, S2 = standby relay) in secure vs plain mode,
# with PLAIN members of the same network. vps = S1 (:11010) and S2 (:11020, RPC 15889);
# b1 = m1, b2 = m2. Members can meet only through the VPS unless a case says otherwise.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e
XARGS=()
M1=10.144.0.31; M2=10.144.0.32
S1U="tcp://${IP[vps]}:11010"; S2U="tcp://${IP[vps]}:11020"
ISOLATED='disable_p2p = true'   # members: no listener (passed per case), no direct connections

S1_FLAGS='disable_relay_data = true
relay_network_whitelist = ""
relay_all_peer_rpc = true
private_mode = false'
secure_block() { # secure_block <env var with private key> <public key>
  printf '[secure_mode]\nenabled = true\nlocal_private_key = "${%s}"\nlocal_public_key = "%s"\n' "$1" "$2"
}
start_s1() { # start_s1 secure|plain
  local extra=""
  if [[ $1 == secure ]]; then gen_key S1_KEY; extra=$(secure_block S1_KEY "$GEN_PUB"); fi
  ET_PASS_EXTRA=S1_KEY FLAGS_EXTRA="$S1_FLAGS" HN=s1 plain_node vps main "$RPC" "10.144.0.10/24" \
    '"tcp://0.0.0.0:11010"' "$extra"
}
start_s2() { # start_s2 secure|plain
  local extra=""
  if [[ $1 == secure ]]; then gen_key S2_KEY; extra=$(secure_block S2_KEY "$GEN_PUB"); fi
  ET_PASS_EXTRA=S2_KEY FLAGS_EXTRA="bind_device = false
relay_network_whitelist = \"$LAB_NET_NAME\"
relay_all_peer_rpc = true
private_mode = false" HN=hive-relay plain_node vps relay "$RPC_RELAY" "" '"tcp://0.0.0.0:11020"' "$extra" "tcp://127.0.0.1:11010"
}
members() { # members <listeners toml body> <flags> <peer uris...>
  local l=$1 f=$2; shift 2
  FLAGS_EXTRA="$f" plain_node b1 main "$RPC" "$M1/24" "$l" "" "$@"
  FLAGS_EXTRA="$f" plain_node b2 main "$RPC" "$M2/24" "$l" "" "$@"
}
verdict() { # verdict <label> <timeout>
  local ms
  if ms=$(wait_ping b1 "$M2" "$2"); then log "$1: m1 -> m2 WORKS ($ms ms)"; else log "$1: m1 -> m2 does NOT work ($2 s)"; fi
  echo "    m1 peers: $(cli b1 "$RPC" peer list | jq -c '[.[] | select(.cost != "Local") | "\(.hostname) \(.cost) \(.tunnel_proto)"]')"
  echo "    m1 route to m2: $(routes_brief b1 "$RPC" | grep -E '^m2|^b2' | head -1)"
}
fresh() { stop_all; for n in vps b1 b2; do uncut_all "$n"; done; new_network; }

echo "=== X2 (i) secure S1 (S1-style flags, TOML key pair) + plain members, only S1"
fresh; start_s1 secure; sleep 2; members "" "$ISOLATED" "$S1U"
verdict "X2(i)" 30
echo "    S1 sees: $(routes_brief vps "$RPC" | tr '\n' ';')"
grep -av 'stun\|already encrypted\|Caused\|proto error\|^$' "$RUN/b1-main/out.log" | tail -n 2 | cut -c1-200

echo "=== X2 (ii) secure S2-style relay (relays data, whitelist = own network) as the only path"
fresh; start_s1 secure; start_s2 secure; sleep 2; members "" "$ISOLATED" "$S2U"
verdict "X2(ii)" 30
grep -av 'stun\|already encrypted\|Caused\|proto error\|^$' "$RUN/b1-main/out.log" | tail -n 2 | cut -c1-200

echo "=== X2 control: plain S1 + plain S2-style relay as the only path"
fresh; start_s1 plain; start_s2 plain; sleep 2; members "" "$ISOLATED" "$S2U"
verdict "X2(control)" 30

echo "=== X3 (i) plain S1 only, members WITH listeners and p2p allowed (direct underlay open)"
fresh; start_s1 plain; sleep 2; members '"tcp://0.0.0.0:11010"' "" "$S1U"
verdict "X3(i)" 40
sleep 10; echo "    after 10 s more: $(cli b1 "$RPC" peer list | jq -c '[.[] | select(.cost != "Local") | "\(.hostname) \(.cost) \(.tunnel_proto)"]')"

echo "=== X3 (ii) plain S1 only, members without listeners, p2p off"
fresh; start_s1 plain; sleep 2; members "" "$ISOLATED" "$S1U" "$S2U"
verdict "X3(ii)" 30
echo "=== X3 (iii) ... then a plain S2-style relay appears (members already list :11020)"
t0=$(now_ms); start_s2 plain
if ms=$(wait_ping b1 "$M2" 60); then log "X3(iii): m1 -> m2 works $(( $(now_ms) - t0 )) ms after S2 started"; else log "X3(iii): still no data 60 s after S2 started"; fi
echo "    m1 route to m2: $(routes_brief b1 "$RPC" | grep -E '^b2' | head -1)"
echo "    S2 avoid_relay_data: $(cli vps "$RPC_RELAY" node info | jq -c .feature_flag.avoid_relay_data)"
