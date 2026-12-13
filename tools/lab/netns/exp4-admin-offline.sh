#!/usr/bin/env bash
# Phase 1, test 4: the management node (a1, the only secret holder) goes offline for
# OFFLINE_SECS (default 300). Do b1 and b2 keep talking through p1? Can b2 rejoin when it
# restarts while a1 is still away? Runs on top of exp1.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
OFF=${OFFLINE_SECS:-300}
./exp1-credentials.sh >/dev/null 2>&1
load_network
ping_ok b1 "$(vip b2)" || { log "precondition failed"; exit 1; }
et_stop a1 main
t0=$(now_ms); log "a1 stopped"
ok=0 bad=0
while (( $(now_ms) - t0 < OFF * 1000 )); do
  if ping_ok b1 "$(vip b2)"; then ok=$((ok+1)); else bad=$((bad+1)); log "b1->b2 ping failed at $(( ($(now_ms)-t0)/1000 )) s"; fi
  sleep 10
done
log "a1 offline ${OFF}s: b1->b2 pings ok=$ok failed=$bad"
routes_brief b1 "$RPC"
# b2 restarts while a1 is still away
et_stop b2 main
start_member b2 main "$(saved_card b2)" "" "tcp://${IP[p1]}:11010"
if ms=$(wait_ping b1 "$(vip b2)" 60); then log "b2 restarted without a1 and is reachable after $ms ms"
else log "b2 restarted without a1: NOT reachable for 60 s"; fi
routes_brief b2 "$RPC"
grep -v stun "$RUN/b2-main/out.log" | tail -n 4 | cut -c1-220 | scrub
# a1 comes back
start_admin a1 main "" "tcp://${IP[p1]}:11010"
if ms=$(wait_ping b1 "$(vip b2)" 60); then log "after a1 returned: b1->b2 works ($ms ms)"; else log "after a1 returned: still broken"; fi
