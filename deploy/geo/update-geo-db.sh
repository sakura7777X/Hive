#!/usr/bin/env bash
# Downloads the monthly DB-IP City Lite database (IP Geolocation by DB-IP,
# https://db-ip.com, CC BY 4.0) for hive-server's offline device map.
# Tries the current UTC month first, falling back to the previous month.
# Decompresses to a temporary file in the target directory, sets mode 0644,
# and renames atomically so hive-server hot-reloads without restarting.
#
# Default destination: /var/lib/hive-server/geo.mmdb (override with HIVE_GEO_DB).
set -euo pipefail

dest="${HIVE_GEO_DB:-/var/lib/hive-server/geo.mmdb}"
dir="$(dirname "$dest")"
base="https://download.db-ip.com/free"

this_month="$(date -u +%Y-%m)"
prev_month="$(date -u -d "$(date -u +%Y-%m-01) -1 day" +%Y-%m 2>/dev/null || date -u -v1d -v-1d +%Y-%m)"

tmp_gz="$(mktemp "$dir/.geo.mmdb.gz.XXXXXX")"
tmp_db="$(mktemp "$dir/.geo.mmdb.XXXXXX")"
cleanup() {
  rm -f "$tmp_gz" "$tmp_db"
}
trap cleanup EXIT

fetched=""
for ym in "$this_month" "$prev_month"; do
  url="$base/dbip-city-lite-$ym.mmdb.gz"
  if curl -fsSL --max-time 120 -o "$tmp_gz" "$url"; then
    fetched="$ym"
    break
  fi
done

if [ -z "$fetched" ]; then
  echo "failed to download DB-IP City Lite for $this_month or $prev_month" >&2
  exit 1
fi

gzip -dc "$tmp_gz" > "$tmp_db"
chmod 0644 "$tmp_db"
mv -f "$tmp_db" "$dest"
echo "updated $dest (dbip-city-lite-$fetched)"
