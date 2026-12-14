#!/usr/bin/env bash
# Phase 2, step 2 (after p2-up.sh): files, exec with/without a grant, C isolation, lights.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
source ./hive-lab.sh

id_of() { hive a1 --json devices | jq -r --arg r "$1" '.[] | select(.role==$r) | .device_id' | head -n1; }
A=$(id_of A); B=$(id_of B); X=$(id_of X); C=$(id_of C); S=$(id_of S)
log "devices: A=$A S=$S B=$B X=$X C=$C"
ok() { if "$@" >/tmp/p2.out 2>&1; then log "OK: ${*:2}"; else log "FAILED: ${*:2} :: $(tail -c 300 /tmp/p2.out | tr '\n' ' ')"; fi; }
no() { if "$@" >/tmp/p2.out 2>&1; then log "UNEXPECTED SUCCESS: ${*:2}"; else log "refused as expected: ${*:2} :: $(tail -c 200 /tmp/p2.out | tr '\n' ' ')"; fi; }

echo "### lights (A's view)"
hive a1 --json devices | jq -c '.[] | {name: .device_id, role, light, online, path: .path}' 2>/dev/null | cut -c1-200

# file to a public shelf: X puts a file on B's public shelf, A reads it back
printf 'hello from x1 %s\n' "$(date +%s)" >/tmp/hive-lab-file.txt
ok hive x1 put /tmp/hive-lab-file.txt "$B:/public/lab.txt"
rm -f /tmp/hive-lab-copy.txt
ok hive a1 get "$B:/public/lab.txt" /tmp/hive-lab-copy.txt
cmp -s /tmp/hive-lab-file.txt /tmp/hive-lab-copy.txt && log "OK: file content identical" || log "FAILED: file content differs"
ok hive b1 ls "me:/public/"

# exec: B on A without a grant → refused; request, A approves, then allowed
no hive b1 exec "$A" --timeout 10 -- echo hi
REQ=$(hive b1 --json request "$A" --exec --ttl 10m --reason "lab test" 2>/dev/null | jq -r '.id // .request.id // empty')
log "request id: ${REQ:-<none>}"
sleep 2
hive a1 --json inbox | jq -c '.[] | {id, state, from: .request.from}' 2>/dev/null | head -3
RID=$(hive a1 --json inbox | jq -r '.[] | select(.state=="pending") | .id' | head -n1)
ok hive a1 approve "$RID"
sleep 3
ok hive b1 exec "$A" --timeout 10 -- echo hi
# X is closed by default
no hive b1 exec "$X" --timeout 10 -- echo hi

# C reaches only its B
ok hive c1 status "$B"
no hive c1 status "$X"
no hive c1 status "$A"
ping_ok c1 10.88.0.3 && log "UNEXPECTED: c1 pings B's main address" || log "c1 cannot ping B's main address (good)"
ping_ok c1 10.88.0.4 && log "UNEXPECTED: c1 pings X's main address" || log "c1 cannot ping X's main address (good)"
LINEB=$(hive c1 --json status | jq -r '.road.networks[0].peers[0].ipv4 // empty')
[[ -n $LINEB ]] && { ping_ok c1 "$LINEB" && log "c1 pings B on the line ($LINEB)" || log "FAILED: c1 cannot ping B on the line ($LINEB)"; }
