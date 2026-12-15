#!/usr/bin/env bash
# Hive agent installer for Linux and macOS (plan §8.1, §14).
#
#   sudo HIVE_RELEASE_BASE_URL=https://<where the release files are> bash install.sh [--compact]
#
# What it does, and nothing else:
#   1. downloads hive-agent and the `hive` command for this machine from HIVE_RELEASE_BASE_URL
#      and checks them against that release's SHA256SUMS;
#   2. downloads the pinned official EasyTier build from GitHub and checks its SHA-256;
#   3. installs them under /opt/hive (the `hive` command into /usr/local/bin);
#   4. registers the agent as a system service (`hive-agent install`) and starts it.
# It does not touch the firewall or antivirus settings (decision D-09). Join the network
# afterwards with `sudo hive enroll <invite code>`.
#
# --compact installs the C package (for a machine managed by one B).
set -euo pipefail

BASE="${HIVE_RELEASE_BASE_URL:?set HIVE_RELEASE_BASE_URL to the release location}"
BASE="${BASE%/}"
PREFIX="${HIVE_PREFIX:-/opt/hive}"
PACKAGE=full
[ "${1:-}" = "--compact" ] && PACKAGE=compact

# Pinned EasyTier (CLAUDE.md §8). Official asset checksums from the v2.6.4 GitHub release.
ET_VERSION=2.6.4
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) T=x86_64-unknown-linux-musl; ET=linux-x86_64
    ET_SHA=61b659eaedba658fa66fe47d17e1426cdd77e5d02fa15fed447bb4357c09dfd6 ;;
  Linux-aarch64 | Linux-arm64) T=aarch64-unknown-linux-musl; ET=linux-aarch64
    ET_SHA=f533ec25a7ea714e09f645615012200278058525795cc3bb690ff011aec1a70f ;;
  Darwin-arm64) T=aarch64-apple-darwin; ET=macos-aarch64
    ET_SHA=4be1882d1aa36d31c1d6ba0596f2cf8a097e371f8da124212324b2e0f8df7e4b ;;
  Darwin-x86_64) T=x86_64-apple-darwin; ET=macos-x86_64
    ET_SHA=89fc28a6e6995259d76ce3f11775220e8a21c760e94df91a6a9db30a69b6982e ;;
  *) echo "This machine ($(uname -s) $(uname -m)) is not supported." >&2; exit 1 ;;
esac

[ "$(id -u)" = 0 ] || { echo "Please run as root (sudo)." >&2; exit 1; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

fetch() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1"; }
sha() {
  if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}
expect() { # file, expected sha256
  local got; got="$(sha "$1")"
  [ "$got" = "$2" ] || { echo "Checksum mismatch for $(basename "$1"): refusing to install." >&2; exit 1; }
}

agent="hive-agent-$T"
[ "$PACKAGE" = compact ] && agent="hive-agent-compact-$T"
echo "Downloading Hive ($PACKAGE) for $T …"
fetch "$BASE/SHA256SUMS" "$tmp/SHA256SUMS"
for f in "$agent" "hive-$T"; do
  fetch "$BASE/$f" "$tmp/$f"
  want="$(awk -v f="$f" '$2 == f || $2 == "*"f { print $1 }' "$tmp/SHA256SUMS")"
  [ -n "$want" ] || { echo "$f is not listed in SHA256SUMS." >&2; exit 1; }
  expect "$tmp/$f" "$want"
done

echo "Downloading EasyTier $ET_VERSION (official build) …"
zip="easytier-$ET-v$ET_VERSION.zip"
fetch "https://github.com/EasyTier/EasyTier/releases/download/v$ET_VERSION/$zip" "$tmp/$zip"
expect "$tmp/$zip" "$ET_SHA"
mkdir -p "$tmp/et"
if command -v unzip >/dev/null; then
  unzip -q "$tmp/$zip" -d "$tmp/et"
else
  python3 -I -m zipfile -e "$tmp/$zip" "$tmp/et"
fi

echo "Installing into $PREFIX …"
install -d -m 0755 "$PREFIX" "$PREFIX/easytier"
install -m 0755 "$tmp/$agent" "$PREFIX/hive-agent"
for b in easytier-core easytier-cli; do
  src="$(find "$tmp/et" -type f -name "$b" | head -n 1)"
  [ -n "$src" ] || { echo "$b missing from the EasyTier archive." >&2; exit 1; }
  install -m 0755 "$src" "$PREFIX/easytier/$b"
done
install -d -m 0755 /usr/local/bin
install -m 0755 "$tmp/hive-$T" /usr/local/bin/hive

"$PREFIX/hive-agent" install
echo
echo "Done. The Hive agent runs as a system service."
# Running the installer again upgrades: an enrolled device keeps its identity.
status="$(/usr/local/bin/hive --json status 2>/dev/null || true)"
if printf '%s' "$status" | grep -Eq '"enrolled": ?true'; then
  echo "This device was already enrolled and keeps its identity; nothing else to do."
elif printf '%s' "$status" | grep -Eq '"pending_since": ?[0-9]'; then
  echo "This device is still waiting for its enrollment to be approved; check with: sudo hive status"
elif printf '%s' "$status" | grep -Eq '"enrolled": ?false'; then
  echo "Next: sudo hive enroll <the invite code you were given>"
else
  echo "Could not read the agent's status yet; check with: sudo hive status"
fi
