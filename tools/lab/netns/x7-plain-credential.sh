#!/usr/bin/env bash
# X7: credential commands against a PLAIN-mode instance that holds the secret.
set -uo pipefail
cd "$(dirname "$0")"
source ./common.sh; source ./nodes.sh; source ./plain.sh
set +e
XARGS=()
stop_all
new_network
plain_node a1 main "$RPC" "10.144.0.21/24" "" ""
sleep 2
for c in "credential list" "credential revoke some-id" "credential generate --ttl 60"; do
  out=$(cli a1 "$RPC" $c 2>&1); rc=$?
  echo "### easytier-cli -o json $c → exit $rc"; echo "$out" | head -n 4 | cut -c1-200 | scrub
done
