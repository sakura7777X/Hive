#!/usr/bin/env bash
# Node recipes for the EasyTier experiments (sourced; needs common.sh).
# Virtual network 10.144.0.0/24; the last octet follows the underlay address.
set -euo pipefail

RPC=15888        # every namespace has its own loopback, so one RPC port per namespace...
RPC_RELAY=15889  # ...except the standby relay, which shares the vps namespace with S1

vip() { echo "10.144.0.${IP[$1]##*.}"; }

# start_public <node>: a simulated public shared node (own network, default relay settings).
# Secure mode on by default (PUB_SECURE=0 for a plain node): a node without secure mode
# rejects the Noise handshake of secure-mode clients ("unexpected packet type during
# handshake: 13"), so credential members could not use it at all.
start_public() {
  local n=$1 sec=()
  [[ ${PUB_SECURE:-1} == 1 ]] && sec=(--secure-mode true)
  export "PUB_SECRET_${n^^}=$(rand_alnum 24)"
  ET_PASS_ENV="PUB_SECRET_${n^^}" et_start "$n" pub "$RPC" "$(cat <<EOF
instance_name = "pub"
hostname = "$n"
dhcp = false
listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]
stun_servers = []
[network_identity]
network_name = "pub-$n"
network_secret = "\${PUB_SECRET_${n^^}}"
[flags]
no_tun = true
$(et_flags_common)
EOF
)" "${sec[@]}"
}

# peers_toml <uri>...
peers_toml() { for u in "$@"; do printf '[[peer]]\nuri = "%s"\n' "$u"; done; }

# start_admin <node> <tag> <extra-flags-toml> <peer uris...>
# Holds LAB_NET_SECRET (exported by the caller), secure mode, credential file.
# Secure mode comes from the command line: in v2.6.4 a TOML `[secure_mode] enabled = true`
# without local_private_key/local_public_key is NOT completed with a random key pair (only
# the CLI path calls process_secure_mode_cfg), and every connection then fails with
# "local private key is not set". With a single `-c` file CLI options merge into it.
start_admin() {
  local n=$1 tag=$2 flags=$3; shift 3
  ET_PASS_ENV="LAB_NET_SECRET" et_start "$n" "$tag" "${ADMIN_RPC:-$RPC}" "$(cat <<EOF
instance_name = "main"
hostname = "${HOSTNAME_OVERRIDE:-$n}"
ipv4 = "$(vip "$n")/24"
dhcp = false
listeners = [${ADMIN_LISTENERS:-}]
stun_servers = []
credential_file = "$RUN/$n-$tag/credentials.json"
[network_identity]
network_name = "$LAB_NET_NAME"
network_secret = "\${LAB_NET_SECRET}"
$(peers_toml "$@")
[flags]
$(et_flags_common)
$flags
EOF
)" --secure-mode true
}

# start_member <node> <tag> <credential> <extra-flags-toml> <peer uris...>
start_member() {
  local n=$1 tag=$2 cred=$3 flags=$4; shift 4
  ET_CREDENTIAL=$cred ET_PASS_ENV="ET_CREDENTIAL" et_start "$n" "$tag" "$RPC" "$(cat <<EOF
instance_name = "main"
hostname = "$n"
ipv4 = "$(vip "$n")/24"
dhcp = false
listeners = []
stun_servers = []
[network_identity]
network_name = "$LAB_NET_NAME"
$(peers_toml "$@")
[flags]
$(et_flags_common)
$flags
EOF
)" --network-name "$LAB_NET_NAME"
}

# card <admin node> <id> [generate args...] → prints the credential secret
card() {
  local n=$1 id=$2; shift 2
  local c
  c=$(cli "$n" "${ADMIN_RPC:-$RPC}" credential generate --ttl "${CARD_TTL:-3600}" --reusable false --credential-id "$id" "$@" |
    jq -r .credential_secret)
  mkdir -p "$RUN/cards"; chmod 700 "$RUN/cards"
  printf '%s' "$c" >"$RUN/cards/$id"
  echo "$c"
}
saved_card() { cat "$RUN/cards/$1"; }

# wait_route <node> <rpc> <hostname> <timeout_s>: prints ms until the hostname is in the route table
wait_route() {
  local t0; t0=$(now_ms); local end=$(( t0 + $4 * 1000 ))
  while (( $(now_ms) < end )); do
    if cli "$1" "$2" route list 2>/dev/null | jq -e --arg h "$3" 'any(.[]; .hostname == $h)' >/dev/null; then
      echo $(( $(now_ms) - t0 )); return 0
    fi
    sleep 0.2
  done
  return 1
}

new_network() {
  export LAB_NET_NAME="lab-$(rand_alnum 10)"
  export LAB_NET_SECRET; LAB_NET_SECRET=$(rand_alnum 32)
  # kept on tmpfs (root only) so later scripts can join the same network
  printf 'LAB_NET_NAME=%s\nLAB_NET_SECRET=%s\n' "$LAB_NET_NAME" "$LAB_NET_SECRET" >"$RUN/net.env"
  chmod 600 "$RUN/net.env"
}
load_network() { set -a; source "$RUN/net.env"; set +a; }

dump() { # dump <node> <rpc> <title>: scrubbed peer/route/connector lists
  echo "### $3: route list"; routes_brief "$1" "$2"
  echo "### $3: peer list"
  cli "$1" "$2" peer list | jq -c '.[] | {hostname, ipv4, cost, tunnel_proto, lat_ms}'
  echo "### $3: connector list"
  cli "$1" "$2" connector list | jq -c '.' | scrub
}
