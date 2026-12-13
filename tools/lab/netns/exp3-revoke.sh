#!/usr/bin/env bash
# Phase 1, test 3: credential revoke. Runs on top of exp1 (p1, admin a1, members b1, b2).
# How long until the revoked member b1 is cut off; can it rejoin with the same card; does a
# fresh card work.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
./exp1-credentials.sh >/dev/null 2>&1
load_network
ping_ok b2 "$(vip b1)" || { log "precondition failed: b2 cannot ping b1"; exit 1; }

t0=$(now_ms)
cli a1 "$RPC" credential revoke b1 >/dev/null
log "revoked card b1 on a1"
gone_route="" gone_ping="" gone_a1=""
while (( $(now_ms) - t0 < 60000 )); do
  el=$(( $(now_ms) - t0 ))
  [[ -z $gone_ping ]] && ! ping_ok b2 "$(vip b1)" && gone_ping=$el
  [[ -z $gone_route ]] && ! cli b2 "$RPC" route list | jq -e 'any(.[]; .hostname=="b1")' >/dev/null && gone_route=$el
  [[ -z $gone_a1 ]] && ! cli a1 "$RPC" route list | jq -e 'any(.[]; .hostname=="b1")' >/dev/null && gone_a1=$el
  [[ -n $gone_ping && -n $gone_route && -n $gone_a1 ]] && break
  sleep 0.3
done
log "after revoke: b2->b1 ping fails at ${gone_ping:-never} ms; b1 leaves b2's routes at ${gone_route:-never} ms; leaves a1's routes at ${gone_a1:-never} ms"
echo "### b1's own view 5 s later"; sleep 5; routes_brief b1 "$RPC"
echo "### a1 credential list"; cli a1 "$RPC" credential list | jq -c '[.credentials[].credential_id]'

# same card again
start_member b1 main "$(saved_card b1)" "" "tcp://${IP[p1]}:11010"
if ms=$(wait_ping b2 "$(vip b1)" 30); then log "b1 rejoined with the REVOKED card after $ms ms (!)"; else log "b1 with the revoked card: not reachable for 30 s (good)"; fi
routes_brief b1 "$RPC"
grep -v stun "$RUN/b1-main/out.log" | tail -n 3 | cut -c1-220 | scrub

# fresh card
C=$(card a1 b1-new)
start_member b1 main "$C" "" "tcp://${IP[p1]}:11010"; unset C
if ms=$(wait_ping b2 "$(vip b1)" 30); then log "b1 rejoined with a fresh card after $ms ms"; else log "b1 with a fresh card: NOT reachable for 30 s"; fi
