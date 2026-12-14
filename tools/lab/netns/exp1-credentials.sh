#!/usr/bin/env bash
# Phase 1, test 1 (+2 with PRIVATE=1): secure mode + credential members meeting only at a
# simulated public node p1. Admin a1 holds the secret; b1, b2 join with credentials.
# Underlay: b1, b2, a1 cannot reach each other directly (cut), everyone reaches p1.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh

PRIV=${PRIVATE:-0}
flags=""; [[ $PRIV == 1 ]] && flags="private_mode = true"

for n in a1 b1 b2; do uncut_all "$n"; done
linkcut a1 b1; linkcut a1 b2; linkcut b1 b2; linkcut b1 a1; linkcut b2 a1; linkcut b2 b1

stop_all
new_network
start_public p1
start_admin a1 main "$flags" "tcp://${IP[p1]}:11010"
sleep 2
C1=$(card a1 b1); C2=$(card a1 b2)
t0=$(now_ms)
start_member b1 main "$C1" "$flags" "tcp://${IP[p1]}:11010"
start_member b2 main "$C2" "$flags" "tcp://${IP[p1]}:11010"
unset C1 C2

if ms=$(wait_route b1 "$RPC" b2 60); then log "b1 sees b2 in its route table after ${ms} ms"; else log "b1 never saw b2 (60 s)"; fi
if ms=$(wait_ping b1 "$(vip b2)" 60); then
  log "b1 -> b2 ping works $(( $(now_ms) - t0 )) ms after the members started"
else
  log "b1 -> b2 ping FAILED for 60 s"
fi
ping_ok b2 "$(vip a1)" && log "b2 -> a1 ping ok" || log "b2 -> a1 ping FAILED"
dump b1 "$RPC" "member b1"
echo "### admin a1: route list"; routes_brief a1 "$RPC"
echo "### admin a1: credential list"; cli a1 "$RPC" credential list | jq -c .
echo "### warn-level log lines: a1=$(wc -l <"$RUN/a1-main/out.log") b1=$(wc -l <"$RUN/b1-main/out.log") p1=$(wc -l <"$RUN/p1-pub/out.log")"
tail -n 5 "$RUN/b1-main/out.log" | scrub
