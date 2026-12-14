#!/usr/bin/env bash
# D-24 test 8 on the build with the held-letter entry: starting in pass-card admission,
# save b1's current card, take b1 offline, rekey cards → shared → cards, then check
#  - S runs the new generation (and reports it) before any member card is signed;
#  - only the newest generation's credentials file is left on S;
#  - the saved card (from before the round trip) does not get in;
#  - b1 comes back across the two rekeys and gets the newest generation and a card.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
export PAIRSET=1
log "start: desk $(desk_state | jq -c '{admission, generation}'); S files: $(ls "$H/vps/state/et" | grep cred | tr '\n' ' ')"
MODE=save FROM=b1 ./d24-oldcard.sh
agent_stop b1; sleep 2; log "b1 offline"
echo "===== cards -> shared"; ADMISSION=shared ./d24-rekey.sh
echo "===== shared -> cards"; ADMISSION=cards ./d24-rekey.sh
echo "===== order on S: audit and card times"
python3 -I - "$H/desk/hive.db" <<'PY'
import sqlite3, json, sys, datetime
db = sqlite3.connect(sys.argv[1])
rows = list(db.execute("select seq, event from audit order by seq desc limit 16"))
for seq, ev in reversed(rows):
    e = json.loads(ev)
    t = datetime.datetime.fromtimestamp(e.get("at", 0), datetime.timezone.utc).strftime("%H:%M:%S")
    print("audit", t, e.get("kind"), e.get("actor"), e.get("target"), e.get("summary"))
PY
for f in "$H"/vps/state/et/credentials*.json; do
  jq -r --arg f "$(basename "$f")" 'to_entries[] | "\($f) card signed \(.value.created_at_unix | strftime("%H:%M:%S")) relay=\(.value.allow_relay)"' "$f"
done
echo "===== the card saved before the round trip"; MODE=try ./d24-oldcard.sh
echo "===== b1 comes back"
tb=$(now_ms); agent_start b1; g=$(desk_state | jq -r .generation)
while (( $(now_ms) - tb < 90000 )); do
  [[ $(hive b1 --json status 2>/dev/null | jq -r '[.road.networks[]? | select(.id=="main") | .generation][0]') == "$g" ]] && break; sleep 0.5
done
log "b1 runs generation $(hive b1 --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') (newest $g) after $(( $(now_ms) - tb )) ms; modes $(modes)"
ms=$(wait_ping b1 "$(ip_of A)" 60) && log "b1 -> a1 works ($ms ms later)" || log "b1 -> a1 FAILS"
ms=$(wait_ping c1 "$(line_b)" 30) && log "c1 -> b1 (line) works ($ms ms)" || log "c1 -> b1 (line) FAILS"
sleep 15; log "progress: $(road_summary)"
log "cards-back done"
