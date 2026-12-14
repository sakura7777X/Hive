#!/usr/bin/env bash
# Phase 2, step 3b (after p2-fallback.sh): the automatic standby relay switch with real agents.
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

E0=$(cat "$RUN/p2-pids-before" 2>/dev/null); A0=$(cat "$RUN/p2-agents-before" 2>/dev/null)
inns a1 ping -D -n -i 0.2 -W 1 10.88.0.4 >"$RUN/p2-ping-ax.log" 2>&1 & PAX=$!
inns c1 ping -D -n -i 0.2 -W 1 "$LINE_B" >"$RUN/p2-ping-cb.log" 2>&1 & PCB=$!
on_ms=$(cat "$RUN/p2-relay-on-epoch-ms" 2>/dev/null || echo 0)
sleep 5
# restore and wait for the switch off (probe wait 10 min after it went on)
sleep 20
for n in "${DEV[@]}"; do uncut_all "$n"; done
for i in "${DEV[@]}"; do for j in "${DEV[@]}"; do [[ $i != "$j" ]] && linkcut "$i" "$j"; done; done 2>/dev/null
tr=$(now_ms); log "RESTORED p1/p2"
off=""
while (( $(now_ms) - tr < 1200000 )); do
  if [[ -z $(relay_pid) ]]; then off=$(( $(now_ms) - tr )); break; fi
  sleep 2
done
[[ -n $off ]] && log "standby relay stopped $off ms after restore ($(( ($(now_ms) - on_ms) / 1000 )) s after it started)" || log "standby relay still running 20 min after restore"
sleep 60
pkill -P $$ 2>/dev/null; pkill -f "ping -D -n -i 0.2 -W 1" 2>/dev/null
gap() { grep -ao '^\[[0-9.]*\]' "$1" | tr -d '[]' | awk -v from="$2" '$1>=from{ if(p) {d=$1-p; if(d>m)m=d}; p=$1} END{printf "%.1f", m}'; }
tsr=$(( tr / 1000 ))
log "after restore: longest gap a1->x1 $(gap "$RUN/p2-ping-ax.log" "$tsr") s, c1->b1 $(gap "$RUN/p2-ping-cb.log" "$tsr") s"
echo "### a1 routes (after)"; inns a1 "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -r '.[] | "\(.hostname) len=\(.path_len) via=\(.next_hop_hostname)"'
E2=$(et_pids); A2=$(agent_pids)
[[ "$E0" == "$E2" && "$A0" == "$A2" ]] && log "no restarts over the whole run" || log "RESTARTS: before [$E0 | $A0] end [$E2 | $A2]"
