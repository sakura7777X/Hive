#!/usr/bin/env bash
# Hive agent for a Linux machine whose system folders do not last and that only gets web
# traffic out (agent sandboxes). Everything lives in one folder in your home: no system
# service, no root, no EasyTier. The device uses the front desk only (`desk_only`,
# deploy/README.md section 5.1).
#
#   HIVE_RELEASE_BASE_URL=https://<where the release files are> bash install-home.sh
#
# What it does, and nothing else:
#   1. downloads hive-agent and the `hive` command and checks them against SHA256SUMS;
#   2. puts them into ~/hive (HIVE_HOME to change it) with a config and a start script;
#   3. starts the agent. Nothing outside that folder is touched.
# After every restart of the machine something has to run ~/hive/start.sh again, such as
# the platform's own hook: it starts the agent and returns at once if it already runs.
# Running the installer again upgrades; an enrolled device keeps its identity.
# To remove it: ~/hive/start.sh stop, then delete ~/hive.
set -euo pipefail
umask 077

BASE="${HIVE_RELEASE_BASE_URL:?set HIVE_RELEASE_BASE_URL to the release location}"
BASE="${BASE%/}"
DIR="${HIVE_HOME:-$HOME/hive}"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) T=x86_64-unknown-linux-musl ;;
  Linux-aarch64 | Linux-arm64) T=aarch64-unknown-linux-musl ;;
  *) echo "This machine ($(uname -s) $(uname -m)) is not supported." >&2; exit 1 ;;
esac
for c in curl sha256sum flock setsid; do
  command -v "$c" >/dev/null || { echo "The command $c is missing." >&2; exit 1; }
done

mkdir -p "$DIR/bin" "$DIR/state" "$DIR/log"
tmp="$(mktemp -d "$DIR/.install.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }

echo "Downloading Hive for $T …"
fetch "$BASE/SHA256SUMS" "$tmp/SHA256SUMS"
for f in "hive-agent-$T" "hive-$T"; do
  fetch "$BASE/$f" "$tmp/$f"
  want="$(awk -v f="$f" '$2 == f || $2 == "*"f { print $1 }' "$tmp/SHA256SUMS")"
  [ -n "$want" ] || { echo "$f is not listed in SHA256SUMS." >&2; exit 1; }
  got="$(sha256sum <"$tmp/$f" | cut -d' ' -f1)"
  [ "$got" = "$want" ] || { echo "Checksum mismatch for $f: refusing to install." >&2; exit 1; }
done

echo "Installing into $DIR …"
chmod 0755 "$tmp/hive-agent-$T" "$tmp/hive-$T"
rm -f "$DIR/bin/hive-agent.pending" # an unfinished automatic update would undo this one
mv -f "$tmp/hive-agent-$T" "$DIR/bin/hive-agent"
mv -f "$tmp/hive-$T" "$DIR/bin/hive"

if [ ! -e "$DIR/agent.toml" ]; then
  cat >"$DIR/agent.toml" <<TOML
# Written by install-home.sh. Nothing secret lives here.
state_dir = "$DIR/state"
desk_only = true
# Runs when another device sends this one a request. The platform's hook can look for the
# file and wake the assistant.
wake_hook = "touch '$DIR/state/wake'"
TOML
fi

{
  printf '#!/usr/bin/env bash\nD=%q\nexport HOME=%q\n' "$DIR" "$HOME"
  cat <<'SH'
# Starts the Hive agent unless it already runs; safe to call every few seconds.
#   start.sh         start it if needed
#   start.sh stop    stop it (the next plain call starts it again)
set -u
exec 9>"$D/state/keeper.lock" # held by the keeper below for as long as it lives
if [ "${1:-}" = stop ]; then
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    flock -n 9 && exit 0
    p="$(cat "$D/state/keeper.pid" 2>/dev/null)"
    # Its whole process group, and only if that number really is the keeper.
    grep -qs hive-keeper "/proc/${p:-x}/cmdline" && kill -- "-$p" 2>/dev/null
    sleep 1
  done
  echo "The Hive agent did not stop." >&2
  exit 1
fi
flock -n 9 || exit 0

# Commands that other devices run here need this machine's proxy settings. Whoever starts
# us (a hook) may not have them, so the last ones seen are remembered.
saved="$D/state/proxy.env"
now="$(export -p | grep -iE '^declare -x ((https?|all|no)_proxy|SSL_CERT_(FILE|DIR)|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|NODE_EXTRA_CA_CERTS)=')"
if printf '%s\n' "$now" | grep -qiE ' (https|all)_proxy='; then
  [ "$now" = "$(cat "$saved" 2>/dev/null)" ] || (umask 077; printf '%s\n' "$now" >"$saved")
elif [ -s "$saved" ]; then
  . "$saved"
fi

cd "$HOME" || exit 1
export NO_COLOR=1
# The keeper starts the agent again whenever it exits (after an update it exits on purpose).
setsid bash -c '
  echo $$ >"$1/state/keeper.pid"
  log="$1/log/agent.log"
  while :; do
    if [ "$(stat -c %s "$log" 2>/dev/null || echo 0)" -gt 5000000 ]; then mv -f "$log" "$log.1"; fi
    "$1/bin/hive-agent" --config "$1/agent.toml" run >>"$log" 2>&1 9>&-
    sleep 2
  done' hive-keeper "$D" </dev/null >/dev/null 2>&1 &
SH
} >"$tmp/start.sh"
printf '#!/bin/sh\nHIVE_STATE_DIR=%q exec %q "$@"\n' "$DIR/state" "$DIR/bin/hive" >"$tmp/hive"
chmod 0700 "$tmp/start.sh" "$tmp/hive"
mv -f "$tmp/start.sh" "$DIR/start.sh"
mv -f "$tmp/hive" "$DIR/hive"

# Only now stop the old one: whoever starts it next (a hook may be faster) gets the new files.
"$DIR/start.sh" stop
"$DIR/start.sh"
status=""
for _ in $(seq 1 30); do
  status="$("$DIR/hive" --json status 2>/dev/null)" && break
  sleep 1
done
echo
if [ -z "$status" ]; then
  echo "The agent did not answer within 30 seconds; see $DIR/log/agent.log" >&2
  exit 1
fi
echo "Done. The Hive agent runs. Make sure $DIR/start.sh is run again after a restart."
if printf '%s' "$status" | grep -Eq '"enrolled": ?true'; then
  echo "This device was already enrolled and keeps its identity; nothing else to do."
elif printf '%s' "$status" | grep -Eq '"pending_since": ?[0-9]'; then
  echo "This device is still waiting for its enrollment to be approved; check: $DIR/hive status"
else
  echo "Next: $DIR/hive enroll <the invite code you were given>"
fi
