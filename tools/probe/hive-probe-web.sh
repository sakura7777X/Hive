#!/usr/bin/env bash
# Hive 体检：只能走网页流量的电脑（agent 沙箱、容器）。只读：不安装、不改设置。
# 用法：HIVE_DESK=<前台域名> bash hive-probe-web.sh      大约 2 分钟
# 只连 <前台域名>:443，分别走直连和系统代理，看哪条路能用。完整体检（UDP、打洞）见 hive-probe.sh。
# 有的平台会先把第一次连新域名的连接扣住，等主人点批准；所以握手最多等 3 分钟。
set -u
export HIVE_DESK="${HIVE_DESK:?请先设置 HIVE_DESK=<前台域名>}"
say(){ printf '%s: %s\n' "$1" "$2"; }

echo "== hive-probe-web $(date -u +%FT%TZ) =="
say os "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-$(uname -s)}") | kernel $(uname -r) | $(uname -m)"
say virt "$(systemd-detect-virt 2>/dev/null || true) | pid1 $(cat /proc/1/comm 2>/dev/null) | up since $(uptime -s 2>/dev/null)"
say user "$(id -un) uid=$(id -u) home=$HOME"
cap=$(awk '/^CapEff/{print $2}' /proc/self/status)
say net_admin "$(( (0x$cap >> 12) & 1 )) net_raw $(( (0x$cap >> 13) & 1 )) tun_device $([ -c /dev/net/tun ] && echo yes || echo no)"
say limits "$(awk '/^(NoNewPrivs|Seccomp):/{printf "%s%s ", $1, $2}' /proc/self/status)"
df -hT "$HOME" / 2>/dev/null | awk 'NR>1{printf "disk: %s %s free %s of %s\n", $7, $2, $5, $3}'
say memory "$(awk '/MemTotal/{printf "%.1f GB", $2/1048576}' /proc/meminfo) | $(nproc) cores"
t=$(mktemp -d "$HOME/.hive-probe.XXXXXX") && printf '#!/bin/sh\necho yes\n' >"$t/x" && chmod +x "$t/x"
say home_can_run_programs "$("$t/x" 2>/dev/null || echo NO)"; rm -rf "$t"
for c in curl python3 flock setsid sha256sum; do command -v "$c" >/dev/null || say missing "$c"; done
say proxy_variables "$(env | grep -iE '^(https?|all|no)_proxy=' | cut -d= -f1 | sort | tr '\n' ' ')"

echo "如果平台弹出批准请求（目标是 $HIVE_DESK），请点“始终允许”；最多等 3 分钟。"
python3 - <<'PY'
import base64, os, socket, ssl, threading, time, urllib.parse
from email.utils import parsedate_to_datetime
DESK = os.environ["HIVE_DESK"]
HOLD, EVERY = 100, 25          # seconds: our heartbeat is every 30
APPROVAL = 180                 # the platform may hold the first connection until it is allowed

def head(s):                   # one HTTP head, byte by byte so nothing after it is lost
    b = b""
    while not b.endswith(b"\r\n\r\n"):
        c = s.recv(1)
        if not c: raise OSError("closed by the other side after %d bytes" % len(b))
        b += c
    return b.decode("latin-1")

def open_tls(proxy):
    if proxy:
        u = urllib.parse.urlsplit(proxy if "//" in proxy else "http://" + proxy)
        s = socket.create_connection((u.hostname, u.port or 3128), 15)
        auth = ""
        if u.username:
            pair = urllib.parse.unquote(u.username) + ":" + urllib.parse.unquote(u.password or "")
            auth = "Proxy-Authorization: Basic " + base64.b64encode(pair.encode()).decode() + "\r\n"
        s.sendall(f"CONNECT {DESK}:443 HTTP/1.1\r\nHost: {DESK}:443\r\n{auth}\r\n".encode())
        first = head(s).split("\r\n")[0]
        if " 200" not in first: raise OSError("the proxy answered: " + first)
    else:
        s = socket.create_connection((DESK, 443), 15)
    s.settimeout(APPROVAL)
    t = ssl.create_default_context().wrap_socket(s, server_hostname=DESK)
    t.settimeout(20)
    return t

def check(name, proxy, out):
    say = lambda k, v: out.append(f"{name}.{k}: {v}")
    try:
        t = open_tls(proxy)
        issuer = dict(p[0] for p in t.getpeercert()["issuer"])
        say("tls", f"ok {t.version()} issuer={issuer.get('organizationName')} / {issuer.get('commonName')}")
    except Exception as e:
        return say("tls", f"FAIL {type(e).__name__}: {e}")
    try:                       # does one connection stay up, with a request now and then?
        done, start = 0, time.time()
        while True:
            t.sendall(f"HEAD / HTTP/1.1\r\nHost: {DESK}\r\n\r\n".encode())
            h = head(t); done += 1
            if done == 1:
                date = [l[6:] for l in h.split("\r\n") if l.lower().startswith("date: ")]
                skew = round(time.time() - parsedate_to_datetime(date[0]).timestamp()) if date else "?"
                say("http", f"{h.split()[1]} clock_skew={skew}s")
            if time.time() - start >= HOLD: break
            time.sleep(EVERY)
        say("stays_open", f"ok, {done} requests over {round(time.time() - start)}s")
    except Exception as e:
        say("stays_open", f"FAIL after {round(time.time() - start)}s, {done} requests: {type(e).__name__}: {e}")
    try:                       # the line the Hive agent really uses; we only read its greeting
        t = open_tls(proxy)
        key = base64.b64encode(os.urandom(16)).decode()
        t.sendall((f"GET /api/v1/device/ws HTTP/1.1\r\nHost: {DESK}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                   f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").encode())
        status = head(t).split()[1]
        say("websocket", f"{status} greeting={'yes' if status == '101' and b'nonce' in t.recv(4096) else 'NO'}")
        t.close()
    except Exception as e:
        say("websocket", f"FAIL {type(e).__name__}: {e}")

env = {k.lower(): v for k, v in os.environ.items()}
proxy = env.get("https_proxy") or env.get("all_proxy")
routes = [("direct", None)] + ([("proxy", proxy)] if proxy else [])
if not proxy: print("proxy: none set")
outs = [[] for _ in routes]
jobs = [threading.Thread(target=check, args=(n, p, o)) for (n, p), o in zip(routes, outs)]
for j in jobs: j.start()
for j in jobs: j.join()
for o in outs: print("\n".join(o))
PY
echo "== done =="
