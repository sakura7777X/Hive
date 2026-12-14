#!/usr/bin/env bash
# D-24 test 12: `hive road stop` inside the 10 s boot window (desk blocked) keeps the road
# stopped, also when a rekey arrives later; `hive road start` then runs the newest generation.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
etp() { pgrep -f 'hive/b1/state/et/conf.d/' | head -n1; }
g_b1() { hive b1 --json status 2>/dev/null | jq -r '[.road.networks[]? | select(.id=="main") | .generation][0]'; }
agent_stop b1; sleep 2
inns b1 iptables -I OUTPUT -d "${IP[vps]}" -p tcp --dport "$DESK_PORT" -j DROP
t0=$(now_ms); agent_start b1
until hive b1 --json status >/dev/null 2>&1; do sleep 0.2; done
hive b1 road stop >/dev/null && log "hive road stop at $(( $(now_ms) - t0 )) ms after the agent started (desk blocked)"
sleep 20
p=$(etp); log "20 s later: easytier main process: ${p:-none}; road mode $(hive b1 --json status | jq -r .road.mode)"
inns b1 iptables -D OUTPUT -d "${IP[vps]}" -p tcp --dport "$DESK_PORT" -j DROP
sleep 8; log "desk unblocked: desk connected $(hive b1 --json status | jq -r .desk_connected); easytier $(etp); generation in status $(g_b1)"
g0=$(desk_state | jq -r .generation)
# trigger the rekey by revoking a throwaway X (keeps the hourly `road.rekey` allowance for test 8)
linkcut m3 a1; linkcut m3 b1; linkcut m3 x1; linkcut m3 c1
code=$(hive a1 --json invite --role X --name T-stop --ttl 1h | jq -r '.code // .'); agent_start m3; sleep 1
hive m3 enroll "$code" >/dev/null; sleep 5; T=$(hive m3 --json status | jq -r .device_id)
hive a1 revoke "$T" --reason "lab: trigger a rekey" >/dev/null && log "revoked throwaway $T to trigger a rekey"
until [[ $(desk_state | jq -r .generation) -gt $g0 ]]; do sleep 0.5; done
sleep 20
gn=$(desk_state | jq -r .generation)
log "after the rekey to generation $gn: b1 easytier $(etp || echo none); road mode $(hive b1 --json status | jq -r .road.mode); desk progress $(road_summary)"
t1=$(now_ms); hive b1 road start >/dev/null; log "hive road start"
until [[ $(g_b1) == "$gn" && -n $(etp) ]] || (( $(now_ms) - t1 > 30000 )); do sleep 0.5; done
log "road started: generation $(g_b1) (newest $gn), $(( $(now_ms) - t1 )) ms"
ms=$(wait_ping b1 "$(ip_of A)" 30) && log "b1 -> a1 works ($ms ms)" || log "b1 -> a1 FAILS"
sleep 12; log "progress: $(road_summary)"
agent_stop m3
