#!/usr/bin/env bash
# Phase 1, test 7: one easytier-core process with --config-dir holding two networks, both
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
for n in p1 a1 x1 c1; do uncut_all "$n"; done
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

# services: x1 has two localhost-only HTTP servers (allowed 7443, not allowed 8000);
# a1 and c1 serve on all addresses (port 9000) for the outbound SOCKS5 tests.
for p in 7443 8000; do
  setsid nohup ip netns exec "$(ns x1)" python3 -I -m http.server "$p" --bind 127.0.0.1 --directory /var/empty >/dev/null 2>&1 </dev/null &
  echo $! >"$D/http$p.pid"
done
for n in a1 c1; do
  setsid nohup ip netns exec "$(ns "$n")" python3 -I -m http.server 9000 --directory /var/empty >/dev/null 2>&1 </dev/null &
  echo $! >"$RUN/$n-http.pid"
done
sleep 5
echo "### x1 instances"; inns x1 "$ET_CLI" -p 127.0.0.1:$RPC -o json instance list 2>/dev/null | jq -c '.' | cut -c1-300 || true
for i in main line; do echo "### x1/$i routes"; inns x1 "$ET_CLI" -p 127.0.0.1:$RPC -n "$i" -o json route list | jq -r '.[] | "\(.hostname) len=\(.path_len) via=\(.next_hop_hostname) ip=\(.ipv4)"'; done
echo "### listeners in x1"; inns x1 ss -ltnp | awk 'NR>1{print $4, $6}' | sed 's/,fd=[0-9]*//g'

try() { # try <label> <ns> <curl args...>
  local l=$1 n=$2; shift 2
  if inns "$n" curl -s -o /dev/null -m 5 -w '%{http_code}' "$@" | grep -q '^[23]'; then log "$l: OK"; else log "$l: FAILED/blocked"; fi
}
try "a1 -> x1 main vip :7443 (whitelisted)"        a1 "http://$(vip x1):7443/"
try "a1 -> x1 main vip :8000 (not whitelisted)"    a1 "http://$(vip x1):8000/"
try "c1 -> x1 line vip :7443 (whitelisted)"        c1 "http://10.145.0.1:7443/"
try "c1 -> x1 line vip :8000 (not whitelisted)"    c1 "http://10.145.0.1:8000/"
try "x1 socks5 :7446 (main) -> a1:9000"           x1 --socks5-hostname 127.0.0.1:7446 "http://$(vip a1):9000/"
try "x1 socks5 :7543 (line) -> c1:9000"           x1 --socks5-hostname 127.0.0.1:7543 "http://10.145.0.2:9000/"
try "x1 socks5 :7446 (main) -> c1 line ip (wrong net)" x1 --socks5-hostname 127.0.0.1:7446 "http://10.145.0.2:9000/"
try "c1 -> a1 main vip (other network)"            c1 "http://$(vip a1):9000/"
try "c1 -> x1 main vip :7443 (other network)"      c1 "http://$(vip x1):7443/"

# cleanup of this test's extra processes
for f in "$D"/http*.pid "$RUN"/a1-http.pid "$RUN"/c1-http.pid; do kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; done
kill "$(cat "$D/pid")" 2>/dev/null || true; rm -f "$D/pid"
