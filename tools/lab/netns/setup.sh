#!/usr/bin/env bash
# Build the lab "internet" (idempotent). Run as root on the test box.
set -euo pipefail
cd "$(dirname "$0")"
source ./common.sh

mkdir -p "$RUN"; chmod 700 "$RUN"

if ! ip link show "$BR" >/dev/null 2>&1; then
  ip link add "$BR" type bridge
  ip addr add 10.99.0.1/24 dev "$BR"
fi
ip link set "$BR" up
# Docker sets FORWARD to DROP and loads br_netfilter: let bridged lab traffic through.
iptables -C FORWARD -i "$BR" -o "$BR" -j ACCEPT 2>/dev/null ||
  iptables -I FORWARD 1 -i "$BR" -o "$BR" -j ACCEPT

for n in "${NODES[@]}"; do
  N=$(ns "$n")
  ip netns list | grep -qw "^$N" || ip netns add "$N"
  if ! ip link show "v-$n" >/dev/null 2>&1; then
    ip link add "v-$n" type veth peer name eth0 netns "$N"
    ip link set "v-$n" master "$BR" up
    inns "$n" ip addr add "${IP[$n]}/24" dev eth0
  fi
  inns "$n" ip link set lo up
  inns "$n" ip link set eth0 up
  inns "$n" iptables -N HLCUT 2>/dev/null || true
  inns "$n" iptables -C INPUT -j HLCUT 2>/dev/null || inns "$n" iptables -I INPUT -j HLCUT
  inns "$n" iptables -C OUTPUT -j HLCUT 2>/dev/null || inns "$n" iptables -I OUTPUT -j HLCUT
  mkdir -p "/etc/netns/$N"
  printf '127.0.0.1 localhost\n%s %s\n' "${IP[vps]}" "$DOMAIN" >"/etc/netns/$N/hosts"
done
log "lab ready: $(ip netns list | grep -c '^hl-') namespaces on $BR"
