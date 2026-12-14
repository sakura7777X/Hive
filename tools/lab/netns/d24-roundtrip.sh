#!/usr/bin/env bash
# D-24 test 8 (+ the second half of test 5 and a leak check with pass cards):
# cards → (save a card) → b1 comes back → shared → cards → the saved card is tried.
# Rekeys are spaced to stay inside 3 `road.rekey` per hour (start times as arguments).
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
wait_until() { while [[ $(date +%H:%M:%S) < $1 ]]; do sleep 5; done; }
wait_until "${T1:-12:21:05}"
echo "===== 8a: switch to pass cards"; ADMISSION=cards ./d24-rekey.sh
python3 -I - "$H/desk/hive.db" <<'PY'
import sqlite3, json, sys, datetime
db = sqlite3.connect(sys.argv[1])
for seq, ev in db.execute("select seq, event from audit order by seq desc limit 14"):
    e = json.loads(ev); t = datetime.datetime.utcfromtimestamp(e.get("at", 0)).strftime("%H:%M:%S")
    print("audit", seq, t, e.get("kind"), e.get("actor"), e.get("target"), e.get("summary"))
PY
for f in "$H"/vps/state/et/credentials*.json; do jq -r --arg f "$(basename "$f")" 'to_entries[] | "\($f) card created \(.value.created_at_unix | strftime("%H:%M:%S")) relay=\(.value.allow_relay)"' "$f"; done
MODE=save ./d24-oldcard.sh
echo "===== 5b: b1 comes back after two rekeys (manual, then the switch to cards)"
tb=$(now_ms); agent_start b1
g=$(desk_state | jq -r .generation)
while (( $(now_ms) - tb < 90000 )); do
  [[ $(hive b1 --json status 2>/dev/null | jq -r '[.road.networks[]? | select(.id=="main") | .generation][0]') == "$g" ]] && break; sleep 0.5
done
log "b1 back: runs generation $(hive b1 --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') (newest $g) after $(( $(now_ms) - tb )) ms; mode $(modes)"
ms=$(wait_ping b1 "$(ip_of A)" 60) && log "b1 -> a1 works ($ms ms later)" || log "b1 -> a1 FAILS"
ms=$(wait_ping c1 "$(line_b)" 30) && log "c1 -> b1 (line) works" || log "c1 -> b1 (line) FAILS"
sleep 15; log "progress: $(road_summary)"
echo "===== 10b: leak check with pass cards"; ./d24-leaks.sh
wait_until "${T2:-12:21:40}"
echo "===== 8b: to shared"; ADMISSION=shared ./d24-rekey.sh
wait_until "${T3:-12:32:20}"
echo "===== 8c: back to pass cards"; ADMISSION=cards ./d24-rekey.sh
echo "===== 8d: the card saved before the round trip"; MODE=try ./d24-oldcard.sh
log "roundtrip done"
