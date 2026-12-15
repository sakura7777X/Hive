#!/usr/bin/env bash
# Hive 环境体检（Linux）v1 —— 只读检查：不安装、不改系统，只在家目录留一个小记号文件
# 用法：bash hive-probe.sh      （有 sudo 更好，没有也能跑）
set -u
T=4                                   # 每项网络检查的超时（秒）
say(){ printf '%s: %s\n' "$1" "$2"; }
have(){ command -v "$1" >/dev/null 2>&1; }

echo "== hive-probe $(date -u +%FT%TZ) =="
say host "$(hostname 2>/dev/null)"
say os "$( (. /etc/os-release 2>/dev/null && echo "$PRETTY_NAME") || uname -s) | kernel $(uname -r) | $(uname -m)"

# 运行环境：虚拟机 / 容器
virt="unknown"
have systemd-detect-virt && virt="$(systemd-detect-virt 2>/dev/null || echo none)"
[ -f /.dockerenv ] && virt="$virt+docker"
grep -qaE 'docker|kubepods|containerd|lxc' /proc/1/cgroup 2>/dev/null && virt="$virt+container"
say virt "$virt"
say pid1 "$(cat /proc/1/comm 2>/dev/null)   (systemd = 可用系统服务)"

# 权限：root / 免密 sudo / NET_ADMIN / TUN
if [ "$(id -u)" = 0 ]; then say root "yes"
elif have sudo && sudo -n true 2>/dev/null; then say root "sudo-nopasswd"
else say root "no"; fi
capeff=$(awk '/^CapEff/{print $2}' /proc/self/status 2>/dev/null)
[ -n "${capeff:-}" ] && say net_admin "$(( (0x$capeff >> 12) & 1 ))   (1 = 当前进程有建网卡的能力)"
[ -c /dev/net/tun ] && say dev_net_tun "present" || say dev_net_tun "missing   (只能用 EasyTier 无 TUN 模式)"

# 资源与“会不会被重置”
say cpu_mem "$(nproc 2>/dev/null) cores / $(awk '/MemTotal/{printf "%.1f GB", $2/1048576}' /proc/meminfo)"
say disk_home "$(df -h "$HOME" 2>/dev/null | awk 'NR==2{print $4" free / "$2}')"
say uptime "$(uptime -p 2>/dev/null || uptime)"
mark="$HOME/.hive-probe-mark"
if [ -f "$mark" ]; then say reset_check "mark from $(cat "$mark") still here   (没被重置)"
else date -u +%FT%TZ > "$mark" 2>/dev/null; say reset_check "first run, mark written   (隔一天再跑一次)"; fi

# 代理
px=$(env | grep -iE '^(https?|all)_proxy=' | sed 's/=.*@/=***@/' | tr '\n' ' ')
say proxy "${px:-none}"

# 出站 HTTPS、公网 IP、时间误差
if have curl; then
  trace=$(curl -s -m "$T" https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null)
  if [ -n "$trace" ]; then
    say https_out "ok"
    say public_ip "$(echo "$trace" | awk -F= '/^ip=/{print $2}') @ $(echo "$trace" | awk -F= '/^loc=/{print $2}')"
  else say https_out "FAIL"; fi
  d=$(curl -sI -m "$T" https://www.cloudflare.com 2>/dev/null | awk -F': ' 'tolower($1)=="date"{print $2}' | tr -d '\r')
  if [ -n "$d" ]; then say clock_skew "$(( $(date +%s) - $(date -d "$d" +%s 2>/dev/null || date +%s) )) s"; fi
else say https_out "curl not installed"; fi

# 出站 TCP：公益节点 11010、通用 443
tcp(){ timeout "$T" bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null && echo ok || echo FAIL; }
RELAY="${HIVE_PROBE_RELAY:-225284.xyz}"   # public.easytier.cn no longer resolves (2026-12)
say tcp_11010 "$(tcp "$RELAY" 11010)   ($RELAY)"
say tcp_443 "$(tcp github.com 443)   (github.com)"

# UDP 与 NAT 类型（STUN，需要 python3）：同一端口问两台 STUN 服务器，看外面看到的端口是否一致
if have python3; then
python3 - <<'PY'
import os, socket, struct
servers = [("stun.l.google.com", 19302), ("stun.cloudflare.com", 3478)]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.bind(("0.0.0.0", 0))
seen = []
for host, port in servers:
    try:
        s.sendto(struct.pack("!HHI", 1, 0, 0x2112A442) + os.urandom(12), (socket.gethostbyname(host), port))
        data, _ = s.recvfrom(2048)
        i = 20
        while i + 4 <= len(data):
            t, n = struct.unpack("!HH", data[i:i + 4])
            v = data[i + 4:i + 4 + n]
            if t in (0x0020, 0x0001) and n >= 8:
                p = struct.unpack("!H", v[2:4])[0]
                ip = v[4:8]
                if t == 0x0020:
                    p ^= 0x2112
                    ip = bytes(a ^ b for a, b in zip(ip, struct.pack("!I", 0x2112A442)))
                seen.append((host, socket.inet_ntoa(ip), p))
                break
            i += 4 + n + (-n % 4)
    except Exception:
        pass
if not seen:
    print("udp_stun: FAIL   (UDP 可能被封，只能走 TCP/WSS)")
else:
    for h, ip, p in seen:
        print(f"udp_stun: {h} sees {ip}:{p}")
    if len(seen) == 2:
        same = seen[0][2] == seen[1][2]
        print("nat: " + ("cone   (端口一致，容易 P2P 直连)" if same else "symmetric   (端口不同，直连难，多半要走中继)"))
PY
else say udp_stun "python3 not installed, skipped"; fi
echo "== done =="
