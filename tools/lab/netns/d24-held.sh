#!/usr/bin/env bash
# D-24 test 13: the release entry for held operations. The 4th `hive rekey` within an hour
# is held; an X (the throwaway X in b2) lists it with `hive held`, releases one with
# `hive held release <id>` and drops another with `hive held drop <id>`.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
name_tag() { python3 -I -c 'import sqlite3,json,sys,hashlib; n=json.loads(sqlite3.connect(sys.argv[1]).execute("select doc from records where bucket=? and id=?",("system","main")).fetchone()[0])[0]; print(hashlib.sha256(n.encode()).hexdigest()[:8])' "$H/desk/hive.db"; }
gen() { desk_state | jq -r .generation; }
held() { hive b2 --json held; }
wait_done() { local t0; t0=$(now_ms); while (( $(now_ms) - t0 < 120000 )); do [[ $(road_summary | jq -r .rekey) == null && $(hive vps --json status | jq -r '[.road.networks[] | select(.id=="main") | .generation][0]') == "$(gen)" ]] && break; sleep 1; done; echo $(( $(now_ms) - t0 )); }
log "X used for releasing: $(hive b2 --json status | jq -r .device_id); A asking: $(hive a1 held 2>&1 | head -1)"
log "leftover held entries from the previous build: $(held | jq -c '[.[] | {id, kind}]')"
for id in $(held | jq -r '.[].id'); do hive b2 held drop "$id" >/dev/null && log "dropped leftover #$id"; done
log "held list now: $(held | jq -c .)"
n=0
while :; do
  g0=$(gen); out=$(hive a1 rekey 2>&1); n=$((n+1))
  log "rekey $n → $out"
  if grep -q '拦下' <<<"$out"; then break; fi
  log "  accepted; done after $(wait_done) ms (generation $(gen))"
  (( n >= 4 )) && break
done
g0=$(gen); t0=$(name_tag)
log "held list: $(held | jq -c '[.[] | {id, kind, admission, held_at: (.held_at | if . then (. | strftime("%H:%M:%S")) else null end), requested_by}]')"
id=$(held | jq -r '[.[] | select(.kind=="rekey")][0].id')
ts=$(now_ms); out=$(hive b2 held release "$id" 2>&1); log "hive held release $id → $out"
until [[ $(gen) -gt $g0 ]] || (( $(now_ms) - ts > 60000 )); do sleep 0.5; done
log "released: generation $g0 -> $(gen) after $(( $(now_ms) - ts )) ms, network name changed: $([[ $(name_tag) != "$t0" ]] && echo yes || echo no); done after $(wait_done) ms; desk $(desk_state | jq -c '{generation, s: .rekey.state, r: .rekey.reason}')"
log "held list after release: $(held | jq -c .)"
for p in "a1 $(ip_of B)" "a1 $(ip_of S)" "c1 $(line_b)"; do set -- $p; ping_ok "$1" "$2" && log "$1 -> $2 OK" || log "$1 -> $2 FAILS"; done
g0=$(gen); t0=$(name_tag)
out=$(hive a1 rekey 2>&1); log "one more rekey → $out"
id=$(held | jq -r '[.[] | select(.kind=="rekey")][0].id')
log "held list: $(held | jq -c '[.[] | {id, kind, held_at: (.held_at | if . then (. | strftime("%H:%M:%S")) else null end)}]')"
out=$(hive b2 held drop "$id" 2>&1); log "hive held drop $id → $out"
sleep 10
log "after drop: generation $g0 -> $(gen), network name changed: $([[ $(name_tag) != "$t0" ]] && echo yes || echo no); held list: $(held | jq -c .)"
log "audit:"; python3 -I - "$H/desk/hive.db" <<'PY'
import sqlite3, json, sys, datetime
db = sqlite3.connect(sys.argv[1])
rows = list(db.execute("select seq, event from audit order by seq desc limit 30"))
for seq, ev in reversed(rows):
    e = json.loads(ev)
    if e.get("kind") in ("rekey", "held", "hold") or "held" in json.dumps(e).lower() or "放行" in json.dumps(e, ensure_ascii=False):
        t = datetime.datetime.fromtimestamp(e.get("at", 0), datetime.timezone.utc).strftime("%H:%M:%S")
        print("  ", t, e.get("kind"), e.get("actor"), e.get("target"), e.get("summary"))
PY
log "held test done"
