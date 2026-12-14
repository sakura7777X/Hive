#!/usr/bin/env bash
# X5: outage when two plain-mode members switch to a new network name + secret (restart one,
# then the other 1 s later), talking through a plain public node p1. Three rounds.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e
XARGS=()
stop_all; for n in p1 b1 b2; do uncut_all "$n"; done
linkcut b1 b2; linkcut b2 b1
P1="tcp://${IP[p1]}:11010"; M1=10.144.0.31; M2=10.144.0.32
up() { FLAGS_EXTRA='disable_p2p = true' plain_node b1 main "$RPC" "$M1/24" "" "" "$P1"; sleep "${GAP:-0}"
       FLAGS_EXTRA='disable_p2p = true' plain_node b2 main "$RPC" "$M2/24" "" "" "$P1"; }
new_network; PUB_SECURE=0 start_public p1
GAP=0 up
wait_ping b1 "$M2" 30 >/dev/null || log "precondition failed"
for round in 1 2 3; do
  sleep 5
  setsid ip netns exec "$(ns b1)" ping -D -n -i 0.2 -W 1 "$M2" >"$RUN/x5-ping.log" 2>&1 </dev/null & PP=$!
  sleep 3
  new_network; t0=$(date +%s.%N)
  GAP=1 up
  wait_ping b1 "$M2" 60 >/dev/null
  sleep 3; kill "$PP"
  gap=$(grep -ao '^\[[0-9.]*\]' "$RUN/x5-ping.log" | tr -d '[]' | awk 'NR>1{d=$1-p; if(d>m)m=d} {p=$1} END{printf "%.1f", m}')
  log "round $round: longest gap in the 0.2 s pings: $gap s"
done
