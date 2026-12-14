#!/usr/bin/env bash
# Helpers for the shared-secret (plain mode) experiments X1–X7 (sourced after common.sh, nodes.sh).
set -euo pipefail

# x25519 key pair for TOML secure mode (EasyTier needs both keys in TOML, lab §2.1).
# Sets the private key in the env var named $1 and the public key in GEN_PUB (no subshell!).
gen_key() {
  local k; k=$(mktemp)
  openssl genpkey -algorithm X25519 -out "$k" 2>/dev/null
  export "$1=$(openssl pkey -in "$k" -outform DER | tail -c 32 | base64)"
  GEN_PUB=$(openssl pkey -in "$k" -pubout -outform DER | tail -c 32 | base64)
  rm -f "$k"
}

# plain_node <node> <tag> <rpc> <ipv4/len or ""> <listeners toml list body> <extra toml> <peer uris...>
# Holds LAB_NET_SECRET for LAB_NET_NAME. Extra command-line args: array XARGS (optional).
# ET_PASS_EXTRA: additional env var names to pass.
plain_node() {
  local n=$1 tag=$2 rpc=$3 ip=$4 lst=$5 extra=$6; shift 6
  local ipline="" tun="no_tun = true"
  [[ -n $ip ]] && { ipline="ipv4 = \"$ip\""; tun="no_tun = false"; }
  [[ ${NO_TUN:-} == 1 ]] && tun="no_tun = true"
  ET_PASS_ENV="LAB_NET_SECRET ${ET_PASS_EXTRA:-}" et_start "$n" "$tag" "$rpc" "$(cat <<EOF
instance_name = "$tag"
hostname = "${HN:-$n}"
$ipline
dhcp = false
listeners = [$lst]
${TOP_EXTRA:-}
[network_identity]
network_name = "$LAB_NET_NAME"
network_secret = "\${LAB_NET_SECRET}"
$(peers_toml "$@")
$extra
[flags]
$tun
$(et_flags_common)
${FLAGS_EXTRA:-}
EOF
)" "${XARGS[@]}"
}

# tcp_ok <ns> <ip> <port>: TCP connect within 3 s
tcp_ok() { inns "$1" timeout 3 bash -c "exec 3<>/dev/tcp/$2/$3" 2>/dev/null; }
