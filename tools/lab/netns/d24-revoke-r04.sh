#!/usr/bin/env bash
# D-24 test 4 (shared admission): revoke x1 → automatic rekey; x1 gets nothing new and is
# cut off. R-04: b1's agent is stopped before the revoke and started afterwards with the
# desk blocked: it should wait ~10 s, then run its saved (old) road — where x1 still is.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
A=$(id_of A); X=$(id_of X); B=$(id_of B)
AIP=$(ip_of A); BIP=$(ip_of B); XIP=$(ip_of X)
log "desk: $(desk_state | jq -c '{admission, generation}')"; log "gens: $(gens)"
agent_stop b1; sleep 2
log "b1's agent stopped (its EasyTier processes: $(pgrep -fc 'hive/b1/state/et/'))"
x_et=$(pgrep -f 'hive/x1/state/et/conf.d/' | head -n1)
g0=$(desk_state | jq -r .generation)
t0=$(now_ms)
hive a1 revoke "$X" --reason "lab: revoke in shared admission" >/dev/null && log "revoked x1"
while (( $(now_ms) - t0 < 60000 )); do
  g=$(desk_state | jq -r .generation)
  (( g > g0 )) && ping_ok a1 "$(ip_of S | head -1)" && break
  sleep 0.5
done
log "rekey after the revoke: generation $g0 -> $(desk_state | jq -r .generation), reason $(desk_state | jq -r .rekey.reason) ($(( $(now_ms) - t0 )) ms)"
sleep 10
log "gens now: $(gens)"
log "x1: desk connected = $(hive x1 --json status | jq -r .desk_connected); still the same easytier process: $([[ $x_et == "$(pgrep -f 'hive/x1/state/et/conf.d/' | head -n1)" ]] && echo yes || echo no); generation it runs: $(hive x1 --json status | jq -r '.road.networks[0].generation')"
ping_ok x1 "$AIP" && log "x1 -> a1 STILL WORKS (bad)" || log "x1 -> a1 fails (good)"
ping_ok x1 10.88.0.1 && log "x1 -> S STILL WORKS (bad)" || log "x1 -> S fails (good)"
ping_ok a1 10.88.0.1 && log "a1 -> S works" || log "a1 -> S FAILS"

# --- R-04: start b1 with the desk blocked (only the desk's HTTP port; the road stays reachable)
inns b1 iptables -I OUTPUT -d "${IP[vps]}" -p tcp --dport "$DESK_PORT" -j DROP
setsid ip netns exec "$(ns b1)" python3 -I -m http.server 8000 --directory /var/empty >/dev/null 2>&1 </dev/null & HP=$!
tb=$(now_ms); agent_start b1
road=""
while (( $(now_ms) - tb < 60000 )); do
  [[ -n $(pgrep -f 'hive/b1/state/et/conf.d/' | head -n1) ]] && { road=$(( $(now_ms) - tb )); break; }
  sleep 0.2
done
log "R-04: b1 started its saved road $road ms after its agent started (desk blocked)"
log "R-04: b1 runs generation $(hive b1 --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]'), desk connected = $(hive b1 --json status | jq -r .desk_connected)"
if ms=$(wait_ping b1 "$XIP" 30); then log "R-04: b1 MEETS the revoked x1 on the old network ($ms ms)"; else log "R-04: b1 does not reach x1 (30 s)"; fi
http() { inns "$1" curl -s -o /dev/null -m 4 -w '%{http_code}' "$2"; }
log "R-04: x1 -> b1:7443 (agent peer API): TCP $(inns x1 timeout 3 bash -c "exec 3<>/dev/tcp/$BIP/7443" 2>/dev/null && echo open || echo closed)"
log "R-04: x1 -> b1:8000 (another service on b1): HTTP $(http x1 "http://$BIP:8000/")"
log "R-04: x1 -> b1 /api over the peer API: $(inns x1 curl -sk -m 4 -o /dev/null -w '%{http_code}' "https://$BIP:7443/" ) (TLS without a valid badge)"
# unblock the desk
tu=$(now_ms); inns b1 iptables -D OUTPUT -d "${IP[vps]}" -p tcp --dport "$DESK_PORT" -j DROP
gnew=$(desk_state | jq -r .generation)
while (( $(now_ms) - tu < 120000 )); do
  [[ $(hive b1 --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') == "$gnew" ]] && break
  sleep 0.5
done
log "desk unblocked: b1 runs generation $gnew after $(( $(now_ms) - tu )) ms"
ms=$(wait_ping b1 "$AIP" 30) && log "b1 -> a1 works ($ms ms later)" || log "b1 -> a1 FAILS"
ping_ok b1 "$XIP" && log "b1 -> x1 STILL WORKS (bad)" || log "b1 -> x1 fails (good)"
kill "$HP" 2>/dev/null
log "gens: $(gens)"; log "progress: $(road_summary)"
