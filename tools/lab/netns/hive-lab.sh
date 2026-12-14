#!/usr/bin/env bash
# Phase 2 helpers: run the real Hive binaries in the lab namespaces (sourced; needs common.sh).
#
# vps: hive-server (127.0.0.1:8080) + socat 10.99.0.10:8080 → 127.0.0.1:8080, and the S agent.
# Others: one hive-agent per namespace, TUN mode, EasyTier from /usr/local/bin.
# The test root is a throwaway one (rootsim.py); its words never leave that process.
set -euo pipefail

HIVE_BIN=${HIVE_BIN:-/data/home/hive/target/release}
H=$RUN/hive
DESK_PORT=8080
SERVER_HTTP="http://$DOMAIN:$DESK_PORT"

# hive <node> args... : the CLI against that node's agent
hive() {
  local n=$1; shift
  inns "$n" "$HIVE_BIN/hive" --api http://127.0.0.1:7480 --token-file "$H/$n/state/local-api.token" "$@"
}

agent_start() { # agent_start <node>
  local n=$1 d="$H/$1"
  mkdir -p "$d/state"; chmod 700 "$d"
  cat >"$d/agent.toml" <<EOF
state_dir = "$d/state"
easytier_dir = "/usr/local/bin"
no_tun = "never"
log_level = "${AGENT_LOG:-info}"
EOF
  agent_stop "$n"
  setsid nohup ip netns exec "$(ns "$n")" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
    "$HIVE_BIN/hive-agent" --config "$d/agent.toml" run >>"$d/agent.log" 2>&1 </dev/null &
  echo $! >"$d/agent.pid"
  log "agent $n started (pid $(cat "$d/agent.pid"))"
}

agent_stop() {
  local f="$H/$1/agent.pid"
  [[ -f $f ]] || return 0
  local pid; pid=$(cat "$f")
  if kill -0 "$pid" 2>/dev/null; then
    pkill -TERM -s "$pid" 2>/dev/null || true
    for _ in $(seq 50); do kill -0 "$pid" 2>/dev/null || break; sleep 0.1; done
    pkill -KILL -s "$pid" 2>/dev/null || true
  fi
  # the agent's own easytier-core children (they are in the same session)
  rm -f "$f"
}

# Rewrite the (unsigned) server field of a HIVEBADGE1 / HIVE1 code: the lab desk speaks
# plain HTTP behind socat, while `hive root appoint` insists on an https:// URL.
recode_server() { # recode_server <code> <new server>
  python3 -I - "$1" "$2" <<'PY'
import base64, json, sys
code, server = sys.argv[1], sys.argv[2]
prefix, body = code.split("-", 1)
pad = "=" * (-len(body) % 4)
obj = json.loads(base64.urlsafe_b64decode(body + pad))
obj["server"] = server
out = base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).decode().rstrip("=")
print(prefix + "-" + out)
PY
}

desk_init() { # desk_init <root public key>
  mkdir -p "$H"; chmod 700 "$H"
  rm -rf "$H/desk"
  "$HIVE_BIN/hive-server" init --data-dir "$H/desk" --public-url "https://$DOMAIN" --root-pubkey "$1" >/dev/null
  # public nodes: p1, p2 run secure mode (handed out with pass cards and shared admission),
  # p3 is a plain node with default settings (handed out only with shared admission).
  python3 -I - "$H/desk/hive-server.toml" "${IP[p1]}" "${IP[p2]}" "${IP[p3]}" <<'PY'
import re, sys
path, p1, p2, p3 = sys.argv[1:5]
t = open(path).read()
peers = (f'peers = [{{ uri = "tcp://{p1}:11010", secure = true }}, {{ uri = "tcp://{p2}:11010", secure = true }}, '
         f'{{ uri = "tcp://{p3}:11010", secure = false }}]')
t, n = re.subn(r"(?m)^peers = \[\]$", peers, t)
assert n == 1, "no 'peers = []' line in the generated config"
open(path, "w").write(t)
PY
}

desk_start() {
  local d="$H/desk"
  setsid nohup ip netns exec "$(ns vps)" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin \
    "$HIVE_BIN/hive-server" serve --config "$d/hive-server.toml" >>"$d/desk.log" 2>&1 </dev/null &
  echo $! >"$d/desk.pid"
  setsid nohup ip netns exec "$(ns vps)" socat "TCP-LISTEN:$DESK_PORT,bind=${IP[vps]},fork,reuseaddr" \
    "TCP:127.0.0.1:$DESK_PORT" >/dev/null 2>&1 </dev/null &
  echo $! >"$d/socat.pid"
  log "desk started (pid $(cat "$d/desk.pid")), socat $(cat "$d/socat.pid")"
}

desk_stop() {
  for f in "$H/desk/desk.pid" "$H/desk/socat.pid"; do
    if [[ -f $f ]]; then kill "$(cat "$f")" 2>/dev/null || true; rm -f "$f"; fi
  done
}

# wait_for <timeout_s> <command...>: ms until the command succeeds
wait_for() {
  local t0; t0=$(now_ms); local end=$(( t0 + $1 * 1000 )); shift
  while (( $(now_ms) < end )); do
    if "$@" >/dev/null 2>&1; then echo $(( $(now_ms) - t0 )); return 0; fi
    sleep 0.5
  done
  return 1
}
