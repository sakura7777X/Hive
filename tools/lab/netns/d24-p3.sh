#!/usr/bin/env bash
# D-24 tests 3/7 (shared admission): cut p1 and p2 for a1 b1 x1 c1, keep the plain public
# node p3: do the main network and the B–C line still carry data (through p3)?
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
pingers_start p3
C0=$(c1_pid); s0=$(now_s)
for n in "${DEV[@]}"; do linkcut "$n" p1; linkcut "$n" p2; done 2>/dev/null
log "CUT p1/p2 (p3 stays)"
sleep 45
log "interruption: $(gaps "$s0" "$(now_s)")"
for p in "a1 $XIP" "a1 $BIP" "x1 $BIP" "c1 $LB"; do set -- $p; ping_ok "$1" "$2" && log "$1 -> $2 OK" || log "$1 -> $2 FAILS"; done
echo "### a1 routes"; inns a1 "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -r '.[] | "  \(.hostname) len=\(.path_len) via=\(.next_hop_hostname)"'
echo "### c1 routes (line)"; inns c1 "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -r '.[] | "  \(.hostname) len=\(.path_len) via=\(.next_hop_hostname)"'
log "relay running: $(pgrep -f 'et/relay/' >/dev/null && echo yes || echo no); C's road process unchanged: $([[ $C0 == $(c1_pid) ]] && echo yes || echo no)"
pingers_stop
