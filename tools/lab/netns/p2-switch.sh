#!/usr/bin/env bash
# Phase 2 (re-test): the whole automatic standby relay cycle with real agents, after p2-up.sh.
#   1. cut a1 b1 x1 c1 from p1/p2 → desk starts the relay → traffic back
#   2. restore → desk switches the relay off after its wait (600 s) → measure gaps per pair
#   3. PROBE_FAIL=1: right after the switch-off, cut x1 from p1/p2 again → the desk should
#      switch back on inside the 90 s probe window and double its wait.
# Pings (0.2 s) run for the whole cycle on a1→x1, a1→b1, x1→b1 (main) and c1→b1 (line).
set -uo pipefail
trap "" HUP   # survive the SSH session that started it
cd "$(dirname "$0")"
source ./common.sh
source ./nodes.sh
source ./hive-lab.sh
set +e   # common.sh turns -e on; this script checks results itself

DEV=(a1 b1 x1 c1)
relay_pid() { pgrep -f 'hive/vps/state/et/relay/' | head -n1; }
et_pids() {
  for n in "${DEV[@]}" vps; do printf '%s=%s ' "$n" "$(pgrep -f "hive/$n/state/et/conf.d/" | head -n1)"; done
  printf 'b1-lines=%s' "$(pgrep -f 'hive/b1/state/et/lines/' | head -n1)"
}
agent_pids() { for n in "${DEV[@]}" vps; do printf '%s=%s ' "$n" "$(cat "$H/$n/agent.pid")"; done; }
ctl() { python3 -I -c 'import sqlite3,sys,json; d=json.loads(sqlite3.connect(sys.argv[1]).execute("select doc from records where bucket=? and id=?",("system","fallback")).fetchone()[0]); print(json.dumps({"enabled":d["state"]["enabled"],"reason":d["state"].get("reason"),"wait":d.get("wait"),"probe":d.get("probe")},ensure_ascii=False))' "$H/desk/hive.db"; }
ip_of() { hive a1 --json devices | jq -r --arg r "$1" '.[] | select(.role==$r) | .ipv4' | head -n1; }
BIP=$(ip_of B); XIP=$(ip_of X)
LINE_B=$(hive c1 --json status | jq -r '.road.networks[0].peers[] | select(.device|tostring|startswith("b1")) | .ipv4' | head -n1)
log "B=$BIP X=$XIP B-on-the-line=$LINE_B"
routes() { echo "### $1 routes ($2)"; inns "$1" "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -r '.[] | "  \(.hostname) len=\(.path_len) via=\(.next_hop_hostname)"'; }

stop_pings() { for f in "$RUN"/sw-ping-*.pid; do [[ -f $f ]] && { kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; }; done; }
stop_pings
for p in "a1 $XIP ax" "a1 $BIP ab" "x1 $BIP xb" "c1 $LINE_B cb"; do
  set -- $p
  ping_ok "$1" "$2" || log "precondition: $1 cannot ping $2"
  setsid ip netns exec "$(ns "$1")" ping -D -n -i 0.2 -W 1 "$2" >"$RUN/sw-ping-$3.log" 2>&1 </dev/null &
  echo $! >"$RUN/sw-ping-$3.pid"
done
E0=$(et_pids); A0=$(agent_pids)
log "pids before: $E0 | $A0"
log "controller: $(ctl)"

# ---- 1. cut
t0=$(now_ms)
for n in "${DEV[@]}"; do linkcut "$n" p1; linkcut "$n" p2; done 2>/dev/null
log "CUT p1/p2 for ${DEV[*]}"
down="" on="" up=""
while (( $(now_ms) - t0 < 300000 )); do
  el=$(( $(now_ms) - t0 ))
  [[ -z $down ]] && ! ping_ok a1 "$XIP" && { down=$el; log "a1->x1 down at $el ms"; }
  [[ -z $on && -n $(relay_pid) ]] && { on=$el; ton=$(now_ms); log "relay process started at $el ms"; }
  if [[ -n $on && -z $up ]] && ping_ok a1 "$XIP" && ping_ok a1 "$BIP" && ping_ok x1 "$BIP" && ping_ok c1 "$LINE_B"; then
    up=$el; log "all four pairs answer at $el ms"; break
  fi
  sleep 0.5
done
log "controller: $(ctl)"
routes a1 "relay on"

# ---- 2. restore and wait for the switch-off
sleep 20
for n in "${DEV[@]}"; do uncut_all "$n"; done
for i in "${DEV[@]}"; do for j in "${DEV[@]}"; do [[ $i != "$j" ]] && linkcut "$i" "$j"; done; done 2>/dev/null
tr=$(now_ms); log "RESTORED p1/p2"
sleep 60
routes a1 "60 s after restore, relay still on"
echo "### b1 main connectors"; inns b1 "$ET_CLI" -p 127.0.0.1:15888 -o json connector list | jq -c '[.[] | {u: .url.url, s: .status}]'
off=""
while (( $(now_ms) - tr < 1200000 )); do
  [[ -z $(relay_pid) ]] && { off=$(now_ms); break; }
  sleep 1
done
if [[ -n $off ]]; then log "relay stopped $(( (off - tr) / 1000 )) s after restore, $(( (off - ton) / 1000 )) s after it started"
else log "relay still running 20 min after restore"; fi
log "controller: $(ctl)"

# ---- 3. failed probe
if [[ ${PROBE_FAIL:-0} == 1 && -n $off ]]; then
  sleep 5
  linkcut x1 p1; linkcut x1 p2
  tf=$(now_ms); log "PROBE_FAIL: x1 cut from p1/p2 again, $(( (tf - off) / 1000 )) s after the switch-off"
  back=""
  while (( $(now_ms) - tf < 240000 )); do
    [[ -n $(relay_pid) ]] && { back=$(now_ms); break; }
    sleep 0.5
  done
  if [[ -n $back ]]; then log "relay back on $(( (back - tf) / 1000 )) s after x1's cut, $(( (back - off) / 1000 )) s after the switch-off"
  else log "relay NOT back within 240 s"; fi
  log "controller: $(ctl)"
  ms=$(wait_ping a1 "$XIP" 60) && log "a1->x1 works again ($ms ms after relay back)" || log "a1->x1 still broken"
fi
sleep 60
stop_pings
gap() { grep -ao '^\[[0-9.]*\]' "$1" | tr -d '[]' | awk -v a="$2" -v b="$3" '$1>=a && $1<=b { if(p) {d=$1-p; if(d>m)m=d}; p=$1} END{printf "%.1f", m}'; }
if [[ -n $off ]]; then
  a=$(( off / 1000 - 30 )); b=$(( off / 1000 + 60 ))
  [[ ${PROBE_FAIL:-0} == 1 ]] && b=$(( off / 1000 + 4 ))
  log "around the switch-off (off-30 s .. off+${b#*$(( off / 1000 ))}): longest gap a1->x1 $(gap "$RUN/sw-ping-ax.log" $a $b) s, a1->b1 $(gap "$RUN/sw-ping-ab.log" $a $b) s, x1->b1 $(gap "$RUN/sw-ping-xb.log" $a $b) s, c1->b1(line) $(gap "$RUN/sw-ping-cb.log" $a $b) s"
  [[ ${PROBE_FAIL:-0} == 1 ]] || true
  a2=$(( off / 1000 )); b2=$(( $(now_ms) / 1000 ))
  log "from the switch-off to the end: a1->b1 $(gap "$RUN/sw-ping-ab.log" $a2 $b2) s, c1->b1(line) $(gap "$RUN/sw-ping-cb.log" $a2 $b2) s, a1->x1 $(gap "$RUN/sw-ping-ax.log" $a2 $b2) s"
fi
routes a1 "end"
E2=$(et_pids); A2=$(agent_pids)
[[ "$E0" == "$E2" && "$A0" == "$A2" ]] && log "no agent or easytier-core restarted over the whole cycle" || log "RESTARTS: before [$E0 | $A0] end [$E2 | $A2]"
