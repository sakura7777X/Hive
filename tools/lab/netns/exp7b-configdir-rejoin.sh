#!/usr/bin/env bash
# Phase 1, test 7b: does a credential member inside a --config-dir process rejoin a
# shared node after a link drop? (Found in Phase 2: a B could not.) Setup as test 7, plus
# b2 = the same kind of member in a single -c process for comparison.
# Original test 7 header: one easytier-core process with --config-dir holding two networks, both
# no-TUN (like a B: credential member of the main network + secret holder of a C line),
# each with its own socks5_proxy port; and tcp_whitelist on the inbound side.
#
# x1: one process, main.toml (credential, socks5 :7446, tcp_whitelist ["7443"]) and
#     line.toml (line secret + explicit key pair, socks5 :7543, tcp_whitelist ["7443"]).
# a1: main-network admin (TUN), c1: line member (TUN, credential from x1). All meet at p1.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh

stop_all
for n in p1 a1 x1 c1 b2; do uncut_all "$n"; done
linkcut x1 a1; linkcut a1 x1; linkcut x1 c1; linkcut c1 x1
pkill -f 'http.server.*hivelab' 2>/dev/null || true
new_network
export LINE_NAME="line-$(rand_alnum 10)" LINE_SECRET; LINE_SECRET=$(rand_alnum 32)
start_public p1
start_admin a1 main "" "tcp://${IP[p1]}:11010"
sleep 2

K=$(mktemp); openssl genpkey -algorithm X25519 -out "$K" 2>/dev/null
export HIVE_ET_KEY_LINE; HIVE_ET_KEY_LINE=$(openssl pkey -in "$K" -outform DER | tail -c 32 | base64)
LINE_PUB=$(openssl pkey -in "$K" -pubout -outform DER | tail -c 32 | base64); rm -f "$K"
export ET_CREDENTIAL; ET_CREDENTIAL=$(card a1 x1)

D="$RUN/x1-multi"; mkdir -p "$D/conf.d"; chmod 700 "$D"
cat >"$D/conf.d/main.toml" <<EOF
instance_name = "main"
hostname = "x1"
ipv4 = "$(vip x1)/24"
dhcp = false
listeners = []
socks5_proxy = "socks5://127.0.0.1:7446"
tcp_whitelist = ["7443"]
udp_whitelist = ["9"]
[network_identity]
network_name = "$LAB_NET_NAME"
[[peer]]
uri = "tcp://${IP[p1]}:11010"
[flags]
no_tun = true
$(et_flags_common)
EOF
cat >"$D/conf.d/line.toml" <<EOF
instance_name = "line"
hostname = "x1"
ipv4 = "10.145.0.1/29"
dhcp = false
listeners = []
socks5_proxy = "socks5://127.0.0.1:7543"
tcp_whitelist = ["7443"]
udp_whitelist = ["9"]
credential_file = "$D/line-credentials.json"
[network_identity]
network_name = "$LINE_NAME"
network_secret = "\${LINE_SECRET}"
[[peer]]
uri = "tcp://${IP[p1]}:11010"
[secure_mode]
enabled = true
local_private_key = "\${HIVE_ET_KEY_LINE}"
local_public_key = "$LINE_PUB"
[flags]
no_tun = true
private_mode = true
$(et_flags_common)
EOF
setsid nohup ip netns exec "$(ns x1)" env -i PATH=/usr/bin:/bin ET_CREDENTIAL="$ET_CREDENTIAL" \
  LINE_SECRET="$LINE_SECRET" HIVE_ET_KEY_LINE="$HIVE_ET_KEY_LINE" \
  "$ET_CORE" --config-dir "$D/conf.d" -r 127.0.0.1:"$RPC" --rpc-portal-whitelist 127.0.0.1/32 \
  --console-log-level warn --network-name "$LAB_NET_NAME" >"$D/out.log" 2>&1 </dev/null &
echo $! >"$D/pid"; unset ET_CREDENTIAL
log "x1: one process, two networks (pid $(cat "$D/pid"))"
sleep 3
C=$(inns x1 "$ET_CLI" -p 127.0.0.1:$RPC -n line -o json credential generate --ttl 3600 --reusable false --credential-id c1 | jq -r .credential_secret)
ET_CREDENTIAL=$C ET_PASS_ENV=ET_CREDENTIAL et_start c1 line "$RPC" "$(cat <<EOF
instance_name = "line"
hostname = "c1"
ipv4 = "10.145.0.2/29"
dhcp = false
listeners = []
[network_identity]
network_name = "$LINE_NAME"
[[peer]]
uri = "tcp://${IP[p1]}:11010"
[flags]
private_mode = true
$(et_flags_common)
EOF
)" --network-name "$LINE_NAME"; unset C


C2=$(card a1 b2); start_member b2 main "$C2" "" "tcp://${IP[p1]}:11010"; unset C2
sleep 6
src_of() { # src_of <credential id>: how p1 lists that card's key (1 = node/admin, 2 = credential)
  local pub
  pub=$(jq -r --arg i "$1" '.[$i].pubkey' "$RUN/a1-main/credentials.json" | base64 -d | od -An -tu1 | tr -s ' \n' ' ' | sed 's/^ //; s/ $//' | tr ' ' ',')
  inns p1 "$ET_CLI" -p 127.0.0.1:$RPC -o json peer list-foreign --trusted-keys |
    jq -r --arg n "$LAB_NET_NAME" --arg p "$pub" '.[$n].trusted_keys[]? | select((.pubkey | map(tostring) | join(",")) == $p) | .source' | head -n1
}
log "p1 lists x1's key (config-dir) with source '$(src_of x1)', b2's key (single -c) with source '$(src_of b2)' (1 = node, 2 = credential)"
ping_ok a1 "$(vip x1)" && log "a1 -> x1 ok before the drop" || log "a1 -> x1 FAILS before the drop"
ping_ok a1 "$(vip b2)" && log "a1 -> b2 ok before the drop" || log "a1 -> b2 FAILS before the drop"
for n in x1 b2; do linkcut "$n" p1; done
sleep 45
for n in x1 b2; do uncut_all "$n"; done; linkcut x1 a1; linkcut x1 c1; linkcut b2 a1
log "links back"
for n in x1 b2; do
  ms=$(wait_ping a1 "$(vip $n)" 90) && log "$n rejoined: a1 -> $n works after $ms ms" || log "$n did NOT rejoin within 90 s"
done
grep -a "not trusted" "$RUN/p1-pub/out.log" | tail -n 1 | grep -o 'credential_trusted: [a-z]*' || true
kill "$(cat "$D/pid")" 2>/dev/null || true; rm -f "$D/pid"
