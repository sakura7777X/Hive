#!/usr/bin/env bash
# Phase 2, step 1: public nodes, the desk, a throwaway test root, A, then S, B, X and a C
# under B, all enrolled through the real flows. Leaves everything running.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
source ./hive-lab.sh

stop_all
for n in "${NODES[@]}"; do agent_stop "$n"; done
desk_stop; pkill -f "$HIVE_BIN/hive-" 2>/dev/null || true; pkill -x easytier-core 2>/dev/null || true
rm -rf "$H"; mkdir -p "$H"; chmod 700 "$H"
for n in "${NODES[@]}"; do uncut_all "$n"; done
# devices never reach each other directly (they sit behind NAT); everyone reaches p1, p2, vps
DEV=(a1 b1 b2 x1 c1)
for i in "${DEV[@]}"; do for j in "${DEV[@]}"; do [[ $i != "$j" ]] && linkcut "$i" "$j"; done; done 2>/dev/null
start_public p1
start_public p2
PUB_SECURE=0 start_public p3   # plain public node, only for shared admission

# --- A: appointment by the throwaway root
mkdir -p "$H/a1/state"
agent_cfg() { cat <<EOF
state_dir = "$H/$1/state"
easytier_dir = "/usr/local/bin"
no_tun = "never"
log_level = "info"
EOF
}
agent_cfg a1 >"$H/a1/agent.toml"
APPT=$(inns a1 "$HIVE_BIN/hive-agent" --config "$H/a1/agent.toml" appoint-request --name A1 | grep -o 'HIVEAPPT1-[A-Za-z0-9_-]*')
R=$(python3 -I ./rootsim.py "$HIVE_BIN/hive" "$APPT" "https://$DOMAIN")
ROOT_PUB=$(jq -r .root_public <<<"$R"); BADGE=$(jq -r .badge_code <<<"$R"); unset R
log "test root ready (public key ${ROOT_PUB:0:20}…)"
desk_init "$ROOT_PUB"
desk_start
sleep 1
agent_start a1
sleep 1
t0=$(now_ms)
hive a1 enroll "$(recode_server "$BADGE" "$SERVER_HTTP")" >/dev/null
log "A enrolled ($(( $(now_ms) - t0 )) ms)"
hive a1 --json status | jq -c '{device_id, role, desk: .desk_connected}' 2>/dev/null || hive a1 --json status | head -c 400

# --- S, B, X via invites from A; C via B
enroll_role() { # enroll_role <node> <role> <name>
  local n=$1 code
  code=$(hive a1 --json invite --role "$2" --name "$3" --ttl 1h | jq -r '.code // .invite // .')
  agent_start "$n"; sleep 1
  local t0; t0=$(now_ms)
  hive "$n" enroll "$code" >/dev/null && log "$n ($2) enrolled in $(( $(now_ms) - t0 )) ms" || log "$n ($2) enrollment FAILED"
}
enroll_role vps S S1
enroll_role b1 B B1
enroll_role x1 X X1
CC=$(hive b1 --json c add --name C1 | jq -r '.code // .')
agent_start c1; sleep 1
t0=$(now_ms); hive c1 enroll "$CC" >/dev/null && log "c1 (C of b1) enrolled in $(( $(now_ms) - t0 )) ms" || log "c1 enrollment FAILED"
unset CC BADGE APPT
hive a1 --json devices | jq -c '.[] | {id: .device_id, role, name}' 2>/dev/null || hive a1 --json devices | head -c 1500
