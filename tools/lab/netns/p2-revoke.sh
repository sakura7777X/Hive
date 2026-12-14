#!/usr/bin/env bash
# Phase 2, step 4 (after p2-up.sh): A revokes B. How fast is B off the desk and off the road?
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
source ./hive-lab.sh

B=$(hive a1 --json devices | jq -r '.[] | select(.role=="B") | .device_id' | head -n1)
BIP=$(hive a1 --json devices | jq -r '.[] | select(.role=="B") | .ipv4' | head -n1)
ping_ok a1 "$BIP" || log "precondition: a1 cannot ping B ($BIP)"
t0=$(now_ms)
hive a1 revoke "$B" --reason "lab test" >/dev/null && log "revoke sent for $B"
road="" desk=""
while (( $(now_ms) - t0 < 120000 )); do
  el=$(( $(now_ms) - t0 ))
  [[ -z $road ]] && ! ping_ok a1 "$BIP" && { road=$el; log "a1 -> B ping fails at $el ms"; }
  [[ -z $desk ]] && [[ $(hive b1 --json status | jq -r .desk_connected) == false ]] && { desk=$el; log "B's desk connection gone at $el ms"; }
  [[ -n $road && -n $desk ]] && break
  sleep 0.5
done
hive a1 --json devices | jq -c --arg b "$B" '.[] | select(.device_id==$b) | {revoked, light, light_reason}'
if hive b1 exec "$(hive a1 --json status | jq -r .device_id)" --timeout 5 -- echo hi >/dev/null 2>&1; then
  log "UNEXPECTED: revoked B can still exec on A"; else log "revoked B cannot exec on A (good)"; fi
C=$(hive a1 --json devices | jq -r '.[] | select(.role=="C") | .device_id' | head -n1)
hive a1 --json devices | jq -c --arg c "$C" '.[] | select(.device_id==$c) | {device_id, revoked, light, light_reason}'
