#!/usr/bin/env bash
# D-24 tests 1 and 6: cut p1/p2/p3 for a1 b1 x1 c1 → the desk starts the standby relay →
# all four pairs recover. RESTORE=1 (default) restores the links afterwards.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
relay_pid() { pgrep -f 'hive/vps/state/et/relay/' | head -n1; }
pingers_start relay
log "desk: $(desk_state)"; log "modes: $(modes)"
E0=$(et_pids)
t0=$(now_ms); s0=$(now_s)
for n in "${DEV[@]}"; do linkcut "$n" p1; linkcut "$n" p2; linkcut "$n" p3; done 2>/dev/null
log "CUT p1/p2/p3"
on="" up=""
while (( $(now_ms) - t0 < 240000 )); do
  el=$(( $(now_ms) - t0 ))
  [[ -z $on && -n $(relay_pid) ]] && { on=$el; log "relay process started at $el ms"; }
  if [[ -n $on ]] && ping_ok a1 "$XIP" && ping_ok a1 "$BIP" && ping_ok x1 "$BIP" && ping_ok c1 "$LB"; then up=$el; log "all four pairs answer at $el ms"; break; fi
  sleep 0.5
done
sleep 3
log "interruption while switching on: $(gaps "$s0" "$(now_s)")"
log "relay mode: $(grep -q '^\[secure_mode\]' "$H"/vps/state/et/relay/conf.d/*.toml && echo secure || echo plain)"
inns a1 "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -r '.[] | "  \(.hostname) len=\(.path_len) via=\(.next_hop_hostname)"' | sed 's/hv-[A-Za-z0-9]*/hv-…/g'
[[ "$E0" == "$(et_pids)" ]] && log "no member easytier-core restarted" || log "RESTARTS: $E0 -> $(et_pids)"
pingers_stop
if [[ ${RESTORE:-1} == 1 ]]; then
  for n in "${DEV[@]}"; do uncut_all "$n"; done
  for i in "${DEV[@]}"; do for j in "${DEV[@]}"; do [[ $i != "$j" ]] && linkcut "$i" "$j"; done; done 2>/dev/null
  log "links restored (relay stays on until the desk's probe)"
fi
