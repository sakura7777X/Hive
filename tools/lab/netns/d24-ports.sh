#!/usr/bin/env bash
# D-24 test 9: extra road ports set on the device itself (`hive settings --road-tcp/--road-clear`).
# The device is TN (default b1; x1 is revoked by then), with role TR; the client is CL (default
# a1). A listener on TN:8080; CL connects to it over the road.
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./hive-lab.sh; source ./d24-lib.sh
trap "" HUP
TN=${TN:-b1}; TR=${TR:-B}; CL=${CL:-a1}
BIP=$(ip_of "$TR"); B=$(id_of "$TR")
setsid ip netns exec "$(ns "$TN")" python3 -I -m http.server 8080 --directory /var/empty >/dev/null 2>&1 </dev/null & HP=$!
sleep 1
etp() { pgrep -f "hive/$TN/state/et/conf.d/" | head -n1; }
http() { inns "$CL" curl -s -o /dev/null -m 4 -w '%{http_code}' "http://$BIP:8080/"; }
view() { hive a1 --json devices | jq -c --arg b "$B" '.[] | select(.device_id==$b) | {open_ports}' ; }
wl() { grep -E '^(tcp|udp)_whitelist' "$H/$TN/state/et/conf.d/main.toml" | tr '\n' ' '; }
log "before: $CL -> $TN:8080 HTTP $(http); whitelist: $(wl); desk view: $(view)"
p0=$(etp)
t0=$(now_ms); hive "$TN" settings --road-tcp 8080 >/dev/null; log "hive settings --road-tcp 8080"
until [[ $(http) == 200 ]] || (( $(now_ms) - t0 > 30000 )); do sleep 0.5; done
log "after --road-tcp 8080: $CL -> $TN:8080 HTTP $(http) ($(( $(now_ms) - t0 )) ms); whitelist: $(wl); easytier restarted: $([[ $p0 != $(etp) ]] && echo yes || echo no)"
sleep 35; log "desk view (after a heartbeat): $(view)"
p1=$(etp); hive "$TN" settings --road-tcp 8080 >/dev/null; sleep 5
log "same ports again: easytier restarted: $([[ $p1 != $(etp) ]] && echo yes || echo no)"
p1=$(etp); hive "$TN" settings --public-shelf off >/dev/null; sleep 5; hive "$TN" settings --public-shelf on >/dev/null; sleep 5
log "unrelated setting (public shelf off/on): easytier restarted: $([[ $p1 != $(etp) ]] && echo yes || echo no)"
p1=$(etp); t0=$(now_ms); hive "$TN" settings --road-clear >/dev/null; log "hive settings --road-clear"
sleep 6; log "after --road-clear: $CL -> $TN:8080 HTTP $(http); whitelist: $(wl); easytier restarted: $([[ $p1 != $(etp) ]] && echo yes || echo no)"
sleep 35; log "desk view: $(view)"
kill "$HP" 2>/dev/null
hive "$TN" --json audit --limit 10 2>/dev/null | jq -c '.. | objects | select(has("summary")) | .summary' | grep -i 'port\|端口' | tail -3
