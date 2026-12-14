#!/usr/bin/env bash
# Keeps the desk's domain pointing at this VPS (CLAUDE.md decision 3: everything goes by name,
# the VPS gets new IPv4/IPv6 addresses when it restarts). Updates the A and AAAA records at
# Cloudflare when they differ from this machine's public addresses. DNS only: the Cloudflare
# proxy stays off.
#
# Settings live in /etc/hive-ddns.env (owner root, mode 600, never in the repository):
#   CF_API_TOKEN=<a token allowed only "Zone → DNS → Edit" for this one zone>
#   CF_ZONE_ID=<the zone id>
#   HIVE_DOMAIN=hive.example.com
set -euo pipefail
# shellcheck disable=SC1091
. /etc/hive-ddns.env
: "${CF_API_TOKEN:?}" "${CF_ZONE_ID:?}" "${HIVE_DOMAIN:?}"

api="https://api.cloudflare.com/client/v4/zones/$CF_ZONE_ID/dns_records"
auth=(-H "Authorization: Bearer $CF_API_TOKEN" -H "Content-Type: application/json")

# This machine's public address as Cloudflare sees it (no third-party lookup service).
public_ip() { # 4 | 6
  local host=1.1.1.1; [ "$1" = 6 ] && host="[2606:4700:4700::1111]"
  curl "-$1" -fsS --max-time 10 "https://$host/cdn-cgi/trace" 2>/dev/null | sed -n 's/^ip=//p'
}

update() { # record type, address
  local type=$1 ip=$2 found id current
  found="$(curl -fsS "${auth[@]}" "$api?type=$type&name=$HIVE_DOMAIN")"
  id="$(printf '%s' "$found" | python3 -I -c 'import json,sys; r=json.load(sys.stdin)["result"]; print(r[0]["id"] if r else "")')"
  current="$(printf '%s' "$found" | python3 -I -c 'import json,sys; r=json.load(sys.stdin)["result"]; print(r[0]["content"] if r else "")')"
  [ "$current" = "$ip" ] && return 0
  body="$(printf '{"type":"%s","name":"%s","content":"%s","ttl":60,"proxied":false}' "$type" "$HIVE_DOMAIN" "$ip")"
  if [ -n "$id" ]; then
    curl -fsS -X PUT "${auth[@]}" --data "$body" "$api/$id" >/dev/null
  else
    curl -fsS -X POST "${auth[@]}" --data "$body" "$api" >/dev/null
  fi
  echo "$HIVE_DOMAIN $type → $ip"
}

v4="$(public_ip 4 || true)"
v6="$(public_ip 6 || true)"
[ -n "$v4" ] && update A "$v4"
[ -n "$v6" ] && update AAAA "$v6"
[ -n "$v4$v6" ] || { echo "no public address found" >&2; exit 1; }
