#!/usr/bin/env bash
# Helpers for the D-24 end-to-end tests (sourced after common.sh, nodes.sh, hive-lab.sh).
# Nothing here prints a network secret; network names are shown only as "hv-…" counts.
set +e

DEV=(a1 b1 x1 c1)
id_of() { hive a1 --json devices | jq -r --arg r "$1" '.[] | select(.role==$r) | .device_id' | head -n1; }
ip_of() { hive a1 --json devices | jq -r --arg r "$1" '.[] | select(.role==$r) | .ipv4' | head -n1; }
line_b() { hive c1 --json status | jq -r '.road.networks[0].peers[]? | select((.device // "") | startswith("b1")) | .ipv4' | head -n1; }

# desk state (no secrets): rekey progress, admission, generation
desk_state() {
  python3 -I - "$H/desk/hive.db" <<'PY'
import sqlite3, sys, json
db = sqlite3.connect(sys.argv[1])
def get(k):
    r = db.execute("select doc from records where bucket='system' and id=?", (k,)).fetchone()
    return json.loads(r[0]) if r else None
print(json.dumps({"admission": get("admission"), "generation": get("generation"), "rekey": get("rekey")}, ensure_ascii=False))
PY
}
# the dashboard's road summary as A's desktop app sees it
ui() { inns a1 curl -s -m 5 -H "Authorization: Bearer $(cat "$H/a1/state/local-api.token")" "http://127.0.0.1:7480/ui/v1$1"; }
road_summary() { ui /summary | jq -c '.road | {admission, rekey}'; }

# generation each device runs (per network): "a1:main=3 b1:main=3,cline…=0 …"
gens() {
  local n
  for n in vps "${DEV[@]}"; do
    printf '%s:%s ' "$n" "$(hive "$n" --json status 2>/dev/null | jq -r '[.road.networks[]? | "\(.id|sub("cline:.*";"line"))=\(.generation // "-")"] | join(",")')"
  done
}
# secure mode on or off in each running main config (from the TOML on disk; no secrets shown)
modes() {
  local n f
  for n in vps "${DEV[@]}"; do
    f="$H/$n/state/et/conf.d/main.toml"
    [[ -f $f ]] || { printf '%s:- ' "$n"; continue; }
    if grep -q '^\[secure_mode\]' "$f"; then printf '%s:secure ' "$n"
    elif grep -q 'network_secret' "$f"; then printf '%s:plain+secret ' "$n"
    else printf '%s:card ' "$n"; fi
  done
}
et_pids() { local n; for n in vps "${DEV[@]}"; do printf '%s=%s ' "$n" "$(pgrep -f "hive/$n/state/et/conf.d/" | head -n1)"; done; printf 'b1L=%s' "$(pgrep -f 'hive/b1/state/et/lines/' | head -n1)"; }
c1_pid() { pgrep -f "hive/c1/state/et/conf.d/" | head -n1; }

# continuous pings: pingers_start <tag> ; pingers_stop ; gaps <from epoch> <to epoch>
PAIRS=()
pingers_start() {
  local tag=$1 p; shift
  BIP=$(ip_of B); XIP=$(ip_of X); AIP=$(ip_of A); LB=$(line_b)
  SIP=$(ip_of S)
  if [[ -n ${PAIRSET:-} ]]; then PAIRS=("a1 $BIP ab" "a1 $SIP as" "c1 $LB cb")   # after x1 was revoked
  else PAIRS=("a1 $XIP ax" "a1 $BIP ab" "x1 $BIP xb" "c1 $LB cb"); fi
  for p in "${PAIRS[@]}"; do
    set -- $p
    [[ $# -eq 3 ]] || continue      # a pair whose address is unknown (device offline)
    setsid ip netns exec "$(ns "$1")" ping -D -n -i 0.2 -W 1 "$2" >"$RUN/$tag-$3.log" 2>&1 </dev/null &
    echo $! >"$RUN/$tag-$3.pid"
  done
  PTAG=$tag
}
pingers_stop() { local f; for f in "$RUN/$PTAG"-*.pid; do [[ -f $f ]] && { kill "$(cat "$f")" 2>/dev/null; rm -f "$f"; }; done; }
gaps() { # longest gap per pair between two epoch seconds
  local p out="" f
  for f in "$RUN/$PTAG"-*.log; do
    p=${f##*-}; p=${p%.log}
    out+="$p=$(grep -ao '^\[[0-9.]*\]' "$RUN/$PTAG-$p.log" | tr -d '[]' | awk -v a="$1" -v b="$2" '$1>=a && $1<=b { if(q) {d=$1-q; if(d>m)m=d}; q=$1} END{printf "%.1f", m}')s "
  done
  echo "$out(ax=a1↔x1 ab=a1↔b1 xb=x1↔b1 as=a1↔S cb=c1↔b1 line)"
}
now_s() { date +%s; }
