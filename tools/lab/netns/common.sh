#!/usr/bin/env bash
# Shared helpers for the network-namespace lab on the test box (run as root).
#
# The "internet": one bridge (hlbr0, 10.99.0.0/24), one namespace per node. Link cuts are
# iptables DROP rules inside a node's namespace (chain HLCUT), like a real dead route.
# Secrets are random per run and only live in the environment and in /run/hivelab (tmpfs).
set -euo pipefail

BR=hlbr0
RUN=${HIVELAB_RUN:-/run/hivelab}
ET_CORE=${ET_CORE:-/usr/local/bin/easytier-core}
ET_CLI=${ET_CLI:-/usr/local/bin/easytier-cli}
DOMAIN=hive.test

# name → underlay address
declare -A IP=(
  [vps]=10.99.0.10 [p1]=10.99.0.11 [p2]=10.99.0.12 [p3]=10.99.0.13
  [a1]=10.99.0.21 [b1]=10.99.0.31 [b2]=10.99.0.32
  [x1]=10.99.0.41 [c1]=10.99.0.51 [m3]=10.99.0.61
)
NODES=(vps p1 p2 p3 a1 b1 b2 x1 c1 m3)

ns() { echo "hl-$1"; }
inns() { local n=$1; shift; ip netns exec "$(ns "$n")" "$@"; }

# (no `tr </dev/urandom | head`: under pipefail the SIGPIPE kills the script)
rand_alnum() { head -c 600 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9' | cut -c "1-${1:-24}"; }

log() { printf '[%s] %s\n' "$(date +%H:%M:%S.%3N)" "$*" >&2; }
now_ms() { date +%s%3N; }

# Remove anything that looks like a secret from EasyTier output before it is shown.
scrub() {
  sed -E \
    -e 's/(network_secret|local_private_key|credential_secret|secret|private_key)([" ]*[:=][ "]*)[^", }]+/\1\2<redacted>/g'
}

# ---------------------------------------------------------------- EasyTier processes

# et_start <node> <tag> <rpc_port> <toml> [extra args...]
# Environment variables named in ET_PASS_ENV (space separated) are passed to the process.
et_start() {
  local node=$1 tag=$2 rpc=$3 toml=$4; shift 4
  local dir="$RUN/$node-$tag"
  mkdir -p "$dir"; chmod 700 "$dir"
  printf '%s\n' "$toml" >"$dir/cfg.toml"
  et_stop "$node" "$tag"
  local envs=()
  for k in ${ET_PASS_ENV:-}; do envs+=("$k=${!k}"); done
  # setsid + nohup: the node survives the SSH session that started it.
  setsid nohup ip netns exec "$(ns "$node")" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin "${envs[@]}" \
    "$ET_CORE" -c "$dir/cfg.toml" -r "127.0.0.1:$rpc" --rpc-portal-whitelist 127.0.0.1/32 \
    --console-log-level warn "$@" >"$dir/out.log" 2>&1 </dev/null &
  echo $! >"$dir/pid"
  log "started $node/$tag pid $(cat "$dir/pid") rpc $rpc"
}

et_stop() {
  local dir="$RUN/$1-$2"
  if [[ -f $dir/pid ]]; then
    local pid; pid=$(cat "$dir/pid")
    if kill -0 "$pid" 2>/dev/null; then
      # setsid made the netns-exec wrapper the session leader; kill the whole session.
      pkill -TERM -s "$pid" 2>/dev/null || true
      kill "$pid" 2>/dev/null || true
      for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
      pkill -KILL -s "$pid" 2>/dev/null || true
    fi
    rm -f "$dir/pid"
  fi
}

# cli <node> <rpc_port> args...   (JSON output)
cli() {
  local node=$1 rpc=$2; shift 2
  inns "$node" "$ET_CLI" -p "127.0.0.1:$rpc" -o json "$@"
}

# routes_brief <node> <rpc>: hostname path_len next_hop
routes_brief() {
  cli "$1" "$2" route list | jq -r '.[] | "\(.hostname) len=\(.path_len) via=\(.next_hop_hostname) ip=\(.ipv4)"'
}

# Common TOML pieces: no UPnP, no STUN, no hole punching (the lab "internet" has no NAT).
et_flags_common() {
  cat <<EOF
disable_upnp = true
disable_udp_hole_punching = true
disable_sym_hole_punching = true
EOF
}

# ---------------------------------------------------------------- link cuts

linkcut() { # cut <node> <other>: drop everything between them (both directions)
  inns "$1" iptables -A HLCUT -d "${IP[$2]}" -j DROP
  inns "$1" iptables -A HLCUT -s "${IP[$2]}" -j DROP
  log "cut $1 <-> $2"
}
uncut_all() { inns "$1" iptables -F HLCUT; log "restored all links of $1"; }

# ---------------------------------------------------------------- data plane

# ping_ok <node> <virtual ip> : one ping, 1 s timeout
ping_ok() { inns "$1" ping -n -c1 -W1 "$2" >/dev/null 2>&1; }

# wait_ping <node> <vip> <timeout_s>: prints elapsed ms on success, returns 1 on timeout
wait_ping() {
  local t0; t0=$(now_ms)
  local end=$(( t0 + $3 * 1000 ))
  while (( $(now_ms) < end )); do
    if ping_ok "$1" "$2"; then echo $(( $(now_ms) - t0 )); return 0; fi
    sleep 0.2
  done
  return 1
}

# wait_noping <node> <vip> <timeout_s>: prints elapsed ms until ping fails
wait_noping() {
  local t0; t0=$(now_ms)
  local end=$(( t0 + $3 * 1000 ))
  while (( $(now_ms) < end )); do
    if ! ping_ok "$1" "$2"; then echo $(( $(now_ms) - t0 )); return 0; fi
    sleep 0.2
  done
  return 1
}

# stop every EasyTier node started through et_start
stop_all() {
  local d t
  for d in "$RUN"/*/; do
    [[ -f $d/pid ]] || continue
    t=$(basename "$d"); et_stop "${t%%-*}" "${t#*-}"
  done
}
