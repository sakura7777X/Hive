#!/usr/bin/env bash
# D-24 tests 2, 3, 8: `hive rekey [--admission shared|cards]` from a1, watched end to end.
# ADMISSION= (empty: same admission) | shared | cards
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
pingers_start rk
sleep 3
g0=$(desk_state | jq -r '.generation // 0')
log "before: desk $(desk_state | jq -c '{admission, generation, rekey: (.rekey|tostring|.[0:80])}')"
log "before: modes $(modes)"; log "before: gens $(gens)"
log "before: S credential files: $(ls "$H/vps/state/et/" | grep -i cred | tr '\n' ' ')"
C0=$(c1_pid)
args=(); [[ -n ${ADMISSION:-} ]] && args=(--admission "$ADMISSION")
s0=$(now_s); t0=$(now_ms)
out=$(hive a1 --json rekey "${args[@]}" 2>&1); log "hive rekey ${args[*]} → $(echo "$out" | head -c 200 | sed 's/hv-[A-Za-z0-9]*/hv-…/g')"
last=""
while (( $(now_ms) - t0 < 240000 )); do
  st=$(desk_state | jq -c '{a: .admission, g: .generation, r: (.rekey | if . then {g: .generation, s: .state, ad: .admission, reason} else null end)}')
  gs=$(gens); sm=$(road_summary | jq -c '.rekey | if . then {state, moved, total} else null end')
  cur="$st | $gs | ui:$sm"
  [[ $cur != "$last" ]] && { log "t+$(( ($(now_ms) - t0) / 1000 ))s desk $st"; log "        gens $gs"; log "        ui.summary.road.rekey $sm"; last=$cur; }
  g=$(desk_state | jq -r '.generation // 0')
  if (( g > g0 )) && [[ $sm == null ]] && ! grep -q "=$g0\b\|=-" <<<"$(gens | sed 's/line=[0-9-]*//g')"; then break; fi
  sleep 1
done
sleep 8
log "after: $(gaps "$s0" "$(now_s)")"
log "after: modes $(modes)"
log "after: S credential files: $(ls "$H/vps/state/et/" | grep -i cred | tr '\n' ' ')"
log "after: S1/S2 secure? main=$(grep -c '^\[secure_mode\]' "$H/vps/state/et/conf.d/main.toml") relay=$(cat "$H"/vps/state/et/relay/conf.d/*.toml 2>/dev/null | grep -c '^\[secure_mode\]') (relay running: $(pgrep -f 'et/relay/' >/dev/null && echo yes || echo no))"
log "after: public peers in a1's config: $(grep -A1 '^\[\[peer\]\]' "$H/a1/state/et/conf.d/main.toml" | grep uri | sed 's/.*tcp:\/\///; s/"//g' | tr '\n' ' ')"
[[ $C0 == "$(c1_pid)" ]] && log "C's road process unchanged (pid $C0)" || log "C's road process CHANGED ($C0 -> $(c1_pid))"
pingers_stop
