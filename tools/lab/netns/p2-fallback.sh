#!/usr/bin/env bash
# Phase 2, step 3 (after p2-up.sh): the automatic standby relay switch with real agents.
# Cut every device from p1 and p2 (the VPS stays reachable) → the desk should start the
# standby relay on the S agent; restore → it should stop it after the probe wait.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
source ./hive-lab.sh

DEV=(a1 b1 x1 c1)
relay_pid() { pgrep -f 'hive/vps/state/et/relay' | head -n1; }
et_pids() { for n in "${DEV[@]}" vps; do printf '%s=%s ' "$n" "$(pgrep -f "hive/$n/state/et/conf.d" | head -n1)"; done; }
agent_pids() { for n in "${DEV[@]}" vps; do printf '%s=%s ' "$n" "$(cat "$H/$n/agent.pid")"; done; }
LINE_B=10.89.1.1

for p in 10.88.0.3 10.88.0.4; do ping_ok a1 "$p" || log "precondition: a1 cannot ping $p"; done
ping_ok c1 "$LINE_B" || log "precondition: c1 cannot ping its B"
E0=$(et_pids); A0=$(agent_pids)
log "easytier pids before: $E0"
[[ -z $(relay_pid) ]] || log "relay already running?!"

pkill -f "ping -D -n -i 0.2 -W 1" 2>/dev/null
# continuous pings (0.2 s) for the whole run
inns a1 ping -D -n -i 0.2 -W 1 10.88.0.4 >"$RUN/p2-ping-ax.log" 2>&1 & PAX=$!
inns c1 ping -D -n -i 0.2 -W 1 "$LINE_B" >"$RUN/p2-ping-cb.log" 2>&1 & PCB=$!

t0=$(now_ms)
for n in "${DEV[@]}"; do linkcut "$n" p1; linkcut "$n" p2; done 2>/dev/null
log "CUT p1/p2 for ${DEV[*]}"
down="" on="" up_ax="" up_cb=""
while (( $(now_ms) - t0 < 300000 )); do
  el=$(( $(now_ms) - t0 ))
  if [[ -z $down ]] && ! ping_ok a1 10.88.0.4; then down=$el; log "a1->x1 down at $el ms"; fi
  if [[ -z $on && -n $(relay_pid) ]]; then on=$el; now_ms >"$RUN/p2-relay-on-epoch-ms"; log "standby relay process started at $el ms"; fi
  if [[ -n $down && -z $up_ax ]] && ping_ok a1 10.88.0.4; then up_ax=$el; log "a1->x1 back at $el ms"; fi
  if [[ -n $on && -z $up_cb ]] && ping_ok c1 "$LINE_B"; then up_cb=$el; log "c1->b1 (line) answers at $el ms"; fi
  [[ -n $up_ax && -n $up_cb ]] && break
  sleep 0.5
done
sleep 5
echo "### a1 routes (relay on)"; inns a1 "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -r '.[] | "\(.hostname) len=\(.path_len) via=\(.next_hop_hostname)"'
echo "### desk log about the fallback"; grep -ai 'fallback\|relay\|中继' "$H/desk/desk.log" | tail -n 5 | cut -c1-200 || true
E1=$(et_pids); A1=$(agent_pids)
echo "$E0" >"$RUN/p2-pids-before"; echo "$A0" >"$RUN/p2-agents-before"
log "easytier pids during: $E1"
[[ "$E0" == "$E1" && "$A0" == "$A1" ]] && log "no agent or member easytier process restarted" || log "SOMETHING RESTARTED: before [$E0 | $A0] after [$E1 | $A1]"

log "cut phase done; run p2-restore.sh next"
pkill -f "ping -D -n -i 0.2 -W 1" 2>/dev/null
