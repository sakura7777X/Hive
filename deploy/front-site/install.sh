#!/usr/bin/env bash
# Puts an ordinary public website in front of the desk, with a hidden door to the web entry.
# Run it on the server, next to the site files (the deployment kit has them):
#
#   sudo bash install.sh
#
# It asks for the door's passphrase (hidden, never stored). The passphrase and the domain
# decide which folder the door lies in; the door holds the web entry path, so it is written
# here, on the server, and never travels. Run it again after a new `hive-server init` (the
# entry path changes), for another domain, or to change the passphrase.
#
# Needs: site/ (static files, index.html at its root) and door.js (with __ENTRY__ in it)
# beside this script, and the Caddyfile from deploy/caddy.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
CONFIG="${HIVE_SERVER_CONFIG:-/var/lib/hive-server/hive-server.toml}"
WWW=/var/www/front-site

[ "$(id -u)" = 0 ] || { echo "请用 sudo 运行。" >&2; exit 1; }
for f in "$HERE/site/index.html" "$HERE/door.js" "$CONFIG"; do
  [ -f "$f" ] || { echo "找不到 $f" >&2; exit 1; }
done

if [ -t 0 ]; then
  read -rsp "暗门口令（输入时不显示）：" words; echo
  read -rsp "再输一次：" again; echo
  [ "$words" = "$again" ] || { echo "两次不一样，什么都没有改。" >&2; exit 1; }
else
  IFS= read -r words
fi

rm -rf "$WWW.new"
install -d -m 0755 "$WWW.new"
cp -r "$HERE/site/." "$WWW.new/"
# The same derivation as the site's terminal (js/norma.js): PBKDF2 over the passphrase,
# salted with the domain.
printf '%s' "$words" | python3 -I -c '
import hashlib, os, re, sys
config, door, www = sys.argv[1:]
words = " ".join(sys.stdin.read().split()).lower()
if not words:
    sys.exit("口令不能为空。")
text = open(config, encoding="utf-8").read()
token = re.search(r"^entry_token\s*=\s*\"([A-Za-z0-9]{32})\"", text, re.M).group(1)
domain = re.search(r"^public_url\s*=\s*\"https://([^/:\"]+)", text, re.M).group(1).lower()
gate = hashlib.pbkdf2_hmac("sha256", words.encode(), ("cassell/" + domain).encode(), 600000, 20)
script = open(door, encoding="utf-8").read()
if script.count("__ENTRY__") != 1:
    sys.exit("door.js 不对：里面应该正好有一个 __ENTRY__。")
folder = os.path.join(www, "g", gate.hex())
os.makedirs(folder)
with open(os.path.join(folder, "door.js"), "w", encoding="utf-8") as f:
    f.write(script.replace("__ENTRY__", token))
' "$CONFIG" "$HERE/door.js" "$WWW.new"
unset words again

chown -R root:root "$WWW.new"
chmod -R u=rwX,go=rX "$WWW.new"
rm -rf "$WWW.old"
[ ! -e "$WWW" ] || mv "$WWW" "$WWW.old"
mv "$WWW.new" "$WWW"
echo "好了。打开网站首页，进右上角的终端，输入 /a 回车，再输入口令，就会开始登录。"
