#!/usr/bin/env bash
# D-24 test 8, last step: does a pass card saved before a cards → shared → cards round trip
# still get in? MODE=save copies the current card of the throwaway X in b2 (root-only tmpfs,
# never printed); MODE=try starts a bare credential member in m3 with it and the CURRENT
# network name (read from the desk DB, never printed). FROM = node whose card is saved (b1).
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
case ${MODE:-try} in
save)
  jq -r '.[] | select(.id=="main") | .auth.credential // empty' "$H/${FROM:-b1}/state/assignments.json" >"$RUN/oldcard"
  chmod 600 "$RUN/oldcard"
  log "saved a card of generation $(jq -r '.[] | select(.id=="main") | .generation' "$H/${FROM:-b1}/state/assignments.json") ($(wc -c <"$RUN/oldcard") bytes)";;
try)
  [[ -s $RUN/oldcard ]] || { log "no saved card"; exit 1; }
  agent_stop m3
  for n in a1 b1 x1 c1 b2; do linkcut m3 "$n"; done 2>/dev/null
  export LAB_NET_NAME; LAB_NET_NAME=$(python3 -I -c 'import sqlite3,json,sys; print(json.loads(sqlite3.connect(sys.argv[1]).execute("select doc from records where bucket=? and id=?",("system","main")).fetchone()[0])[0])' "$H/desk/hive.db")
  vip() { echo 10.88.0.200; }   # an unused address in the Hive subnet
  start_member m3 old "$(cat "$RUN/oldcard")" "" "tcp://$DOMAIN:11010" "tcp://${IP[p1]}:11010" "tcp://${IP[p2]}:11010"
  sleep 30
  echo "### m3 (old card) routes"; routes_brief m3 "$RPC" | sed 's/hv-[A-Za-z0-9]*/hv-…/g'
  inns a1 "$ET_CLI" -p 127.0.0.1:15888 -o json route list | jq -e 'any(.[]; .hostname=="m3")' >/dev/null && log "a1 SEES the old-card member (bad)" || log "a1 does not see the old-card member (good)"
  ping_ok m3 "$(ip_of A)" && log "old card reaches a1 (bad)" || log "old card cannot reach a1 (good)"
  grep -av 'stun\|already encrypted\|Caused\|proto error\|^$' "$RUN/m3-old/out.log" | tail -n 2 | cut -c1-160 | sed 's/hv-[A-Za-z0-9]*/hv-…/g' | scrub
  et_stop m3 old; rm -f "$RUN/oldcard";;
esac
