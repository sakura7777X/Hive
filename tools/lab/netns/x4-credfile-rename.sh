#!/usr/bin/env bash
# X4: does a management node's credential_file carry old cards across a network rename?
# p1 = secure public node, a1 = admin (secure mode, credential_file), b1 = member (card).
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e
stop_all; for n in p1 a1 b1; do uncut_all "$n"; done
P1="tcp://${IP[p1]}:11010"
member() { start_member b1 main "$(saved_card m1)" "" "$P1"; }

new_network
start_public p1
start_admin a1 main "" "$P1"; sleep 2
card a1 m1 >/dev/null
member
ms=$(wait_ping b1 "$(vip a1)" 30) && log "old network: member with card m1 joins ($ms ms)" || log "old network: member does not join"
et_stop b1 main; et_stop a1 main
log "credential_file keeps $(jq 'keys | length' "$RUN/a1-main/credentials.json") card(s) across the restart"

new_network                         # new name + new secret, same credential_file path
start_admin a1 main "" "$P1"; sleep 3
echo "    new admin credential list: $(cli a1 "$RPC" credential list | jq -c '[.credentials[]? | .credential_id]')"
member                              # old card, NEW network name
if ms=$(wait_ping b1 "$(vip a1)" 40); then log "RENAMED network: member with the OLD card gets in ($ms ms)"
else log "RENAMED network: member with the old card does NOT get in (40 s)"; fi
routes_brief b1 "$RPC"
