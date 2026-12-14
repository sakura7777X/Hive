#!/usr/bin/env bash
# D-24 test 5: b1 is offline across two rekeys, comes back and gets the current config in
# Welcome. The two rekeys are triggered by revoking two throwaway X devices (enrolled in
# the m3 and b2 namespaces), so they don't use up the hourly `road.rekey` allowance.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
for n in m3 b2; do linkcut "$n" a1; linkcut "$n" b1; linkcut "$n" x1; linkcut "$n" c1; done 2>/dev/null
for n in m3 b2; do
  code=$(hive a1 --json invite --role X --name "T-$n" --ttl 1h | jq -r '.code // .')
  agent_stop "$n"; rm -rf "${H:?}/$n"; agent_start "$n"; sleep 1
  hive "$n" enroll "$code" >/dev/null && log "throwaway X in $n enrolled" || log "enroll in $n FAILED"
done
sleep 5
TA=$(hive m3 --json status | jq -r .device_id); TB=$(hive b2 --json status | jq -r .device_id)
log "gens: $(gens) m3:$(hive m3 --json status | jq -r '.road.networks[0].generation') b2:$(hive b2 --json status | jq -r '.road.networks[0].generation')"
agent_stop b1; sleep 2; log "b1 offline (agent and road stopped)"
g0=$(desk_state | jq -r .generation)
hive a1 revoke "$TA" --reason "lab: trigger rekey 1" >/dev/null; log "revoked $TA"
until [[ $(hive vps --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') == $((g0+1)) ]]; do sleep 0.5; done
sleep 5; log "after rekey 1: desk $(desk_state | jq -c '{generation, s: .rekey.state}') ui $(road_summary)"
hive a1 revoke "$TB" --reason "lab: trigger rekey 2" >/dev/null; log "revoked $TB"
until [[ $(hive vps --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') == $((g0+2)) ]]; do sleep 0.5; done
sleep 8; log "after rekey 2: desk $(desk_state | jq -c '{generation, s: .rekey.state}') ui $(road_summary)"
log "gens: $(gens)"
for n in m3 b2; do agent_stop "$n"; done
tb=$(now_ms); agent_start b1
g=$((g0+2))
while (( $(now_ms) - tb < 90000 )); do
  [[ $(hive b1 --json status 2>/dev/null | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') == "$g" ]] && break
  sleep 0.5
done
log "b1 back: runs generation $(hive b1 --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') after $(( $(now_ms) - tb )) ms"
ms=$(wait_ping b1 "$(ip_of A)" 30) && log "b1 -> a1 works ($ms ms later)" || log "b1 -> a1 FAILS"
ms=$(wait_ping c1 "$(line_b)" 30) && log "c1 -> b1 (line) works" || log "c1 -> b1 (line) FAILS"
sleep 12; log "progress: desk $(desk_state | jq -c '{generation, s: .rekey.state}') ui $(road_summary)"
log "gens: $(gens)"
