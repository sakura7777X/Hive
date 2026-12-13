#!/usr/bin/env bash
# Stop every lab process and remove the namespaces, the bridge and the runtime dir
# (it holds logs that may contain secrets). Installed tools and scripts stay.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh

for n in "${NODES[@]}"; do
  N=$(ns "$n")
  if ip netns list | grep -qw "^$N"; then
    # everything still running inside the namespace (EasyTier, hive, socat, http servers)
    for pid in $(ip netns pids "$N"); do kill -TERM "$pid" 2>/dev/null || true; done
  fi
done
sleep 1
for n in "${NODES[@]}"; do
  N=$(ns "$n")
  if ip netns list | grep -qw "^$N"; then
    for pid in $(ip netns pids "$N"); do kill -KILL "$pid" 2>/dev/null || true; done
    ip netns del "$N"
  fi
  rm -rf "/etc/netns/$N"
  ip link del "v-$n" 2>/dev/null || true
done
ip link del "$BR" 2>/dev/null || true
iptables -D FORWARD -i "$BR" -o "$BR" -j ACCEPT 2>/dev/null || true
rm -rf "$RUN"
log "lab torn down"
