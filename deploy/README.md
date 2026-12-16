# 部署 Hive：从零到能用

> 第一次部署请照 `docs/guide/1-新服务器部署.md` 做，命令更全。这份留作技术细节和出新版的说明。

这份说明按顺序走一遍：先准备 VPS（前台 + 介绍人 + 备用中继），再任命第一个 A，最后让其他设备入伙。每一步都可以停下检查。**动真实的 VPS 和设备之前，先和管理员（你）确认。**

> 名词对照：前台 = `hive-server`；管家 = `hive-agent`；房产证 = 根钥匙的 24 个单词；工牌 = 设备证书；过路卡 = EasyTier 凭证。

## 0. 准备

| 需要 | 说明 |
| --- | --- |
| 一台有公网 IP 的 VPS（Linux，systemd） | 跑前台、Caddy、EasyTier 的“介绍人”和“备用中继” |
| 一个域名，DNS 托管在 Cloudflare | 只用 DNS，**不开代理**（橙色云关掉） |
| 放发布文件的地方 | GitHub 发布页（仓库公开时）或你自己的网址，见第 5 节 |
| 一台平时离线的电脑 | 只在“任命 A / 吊销 / 找回”时用房产证 |

VPS 防火墙放行：TCP 80、443（Caddy），TCP/UDP 11010（介绍人），TCP 11020（备用中继）。11012 是介绍人的另一个入口，现在没有设备用它，可以不开。

## 1. 域名跟着 VPS 走（DDNS）

VPS 重启会换 IP，所有程序只认域名（决定 3）。

```sh
sudo install -m 0755 deploy/ddns/cloudflare-ddns.sh /usr/local/bin/hive-ddns
sudo install -m 0600 /dev/null /etc/hive-ddns.env   # 然后填 CF_API_TOKEN / CF_ZONE_ID / HIVE_DOMAIN
sudo install -m 0644 deploy/ddns/hive-ddns.service deploy/ddns/hive-ddns.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now hive-ddns.timer
```

Cloudflare 令牌只给“这个域名的 DNS 编辑”权限。令牌只放在 `/etc/hive-ddns.env`，不进仓库、不发给任何 agent。

## 2. 前台（hive-server）和 Caddy

按 `crates/hive-server/README.md` 初始化和运行：`hive-server init --data-dir /var/lib/hive-server --public-url https://<域名> --root-pubkey <房产证的公钥>`，然后用 `deploy/systemd/hive-server.service` 常驻，`deploy/caddy/Caddyfile`（环境变量 `HIVE_DOMAIN`）提供 HTTPS。

配置里与道路有关的几项（`hive-server.toml` 的 `[road]`）：

- `peers`：公益节点，例如 `peers = [{ uri = "tcp://225284.xyz:11010", secure = true }]`，可选 `public_key` 固定公钥。`secure` 表示节点接受安全模式，省略（包括旧配置）按 `false` 算。过路卡模式只下发 `secure = true` 的节点，共享密码模式下发全部节点，所有成员用同一份清单。

  以 `tools/lab/probe-relays.ps1` 实测为准，**只填能稳定搬数据的节点**，不只是“帮设备见面”。管家目前靠路由表判断能不能通，只见面不搬数据会让备用中继无法自动打开。2026-12-14 从日本测：安全模式下符合要求的只有 `tcp://225284.xyz:11010`（`secure = true`）；普通模式下会搬数据的还有 `tcp://183.230.36.171:11010` 等几个（`secure = false`，只在共享密码模式下发），详见 `docs/findings/community-relays.md`。没有合适的就留空，设备会自动连 VPS 的介绍人，需要时由备用中继搬数据。
- 入网方式（过路卡 / 共享密码）不在配置文件里，由 A 或你在界面“设置 → 入网方式”或命令 `hive rekey --admission …` 切换，见 `docs/spec/d24-road-admission.md`。
- `relay_port`：备用中继端口，默认 11020。
- `cli_bin`：EasyTier 命令行的路径。第 3 步把它装在 `/opt/hive/easytier/easytier-cli`，和默认值不同，**必须改**，否则发不了过路卡。

网页入口可选设一个**固定 PIN**（4–12 位数字，只存 Argon2id 哈希），设了以后所有新浏览器首次登录除了 64 位密钥还要填这个固定 PIN，已登记的浏览器不受影响。在 VPS 上运行 `sudo -u hive-server hive-server web-pin set --config /var/lib/hive-server/hive-server.toml`（不回显输入两遍）即可设置；把 `set` 换成 `status` 看设没设，换成 `clear` 取消，改完立即生效、不需要重启前台。

### 2.1 设备地图的离线 IP 库（可选）

前台会在设备连上来时，用本地的离线 IP 库查出大致城市和坐标（只存结果，不存也不记录 IP），缺库时自动跳过，本人也可以在界面里手动修改位置。默认读取 `<data_dir>/geo.mmdb`（可在 `hive-server.toml` 顶层用 `geo_db = "/path/to/geo.mmdb"` 指定），文件更新后前台自动热加载，不用重启。

```sh
sudo install -m 0755 deploy/geo/update-geo-db.sh /usr/local/bin/hive-geo-update
sudo install -m 0644 deploy/geo/hive-geo.service deploy/geo/hive-geo.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now hive-geo.timer
sudo systemctl start hive-geo.service   # 立即下载一次
```

> 离线 IP 数据来源：[IP Geolocation by DB-IP](https://db-ip.com)（DB-IP City Lite，按 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 许可分发）。

## 3. VPS 上的管家（角色 S）

VPS 自己也是一台设备：它的管家运行“介绍人”（常开，只帮设备互相认识、从不搬数据）和需要时的“备用中继”（D-07）。

```sh
curl -fsSLO <发布地址>/install.sh   # 或者直接用仓库里的 deploy/install/install.sh
sudo HIVE_RELEASE_BASE_URL=<发布地址> bash install.sh
```

装好后由 A 给它发一张 S 工牌（`hive invite --role S --name "前台 VPS"`，在 VPS 上 `sudo hive enroll <邀请码>`）。

## 4. 第一个 A：用房产证任命

完整步骤见 `crates/hive-cli/README.md` 的“本人离线使用：房产证”。要点：

1. 只在第一次运行 `hive root init`；24 个单词抄在纸上、存进密码管理器，**不拍照、不发给任何人或 agent**。
2. 在要当 A 的机器上装好管家（第 3 节的安装脚本），运行 `hive appoint-request --name "总管"`，得到 `HIVEAPPT1-…`。
3. 在离线电脑上 `hive root appoint "HIVEAPPT1-…" --server https://<域名> --years 3`，核对设备编号和指纹后输入单词。
4. 把得到的 `HIVEBADGE1-…` 交回 A 的机器：`hive enroll "HIVEBADGE1-…"`。

## 5. 其他设备入伙

- A 发邀请：`hive invite --role B --name "研究员" --ttl 24h`（X、D、S 同理）。
- 新设备：装管家 → `hive enroll <邀请码>`。A 的机器在线时几秒内自动批准。
- C（受管的云电脑）只认它的 B：在 B 上 `hive c add --name "外包机 1"`，在 C 上用精简版安装（`install.sh --compact` / `install.ps1 -Compact`）再 `hive enroll <专线邀请码>`。
- 你的电脑：装管家后再装桌面 App（发布页里的 `.exe` / `.msi` / `.dmg`），App 只是本机管家的窗口。
- 手机：用网页入口。A 运行 `hive web invite --name "我的手机"`，会打印 64 位密钥和网页入口地址（`https://<域名>/_p/<入口口令>/`）；在手机浏览器打开这个地址，粘贴密钥、设 PIN 完成首次登录。

### 5.1 不能组网的电脑（agent 沙箱）

有些云端 agent 的电脑没有系统服务，系统目录会被清空，只能主动往外连 443，建不了虚拟网卡也打不了洞。这种设备“只走前台”（配置 `desk_only = true`）：命令、50 MB 以内的文件、申请、心跳和自动更新都经前台的 443 连接。代价是命令跑完才有输出，不能带 C，也不能当 C。

1. 先体检（只读，约 2 分钟）：`HIVE_DESK=<域名> bash hive-probe-web.sh`（在 `tools/probe/`）。`direct`（直连）和 `proxy`（走系统代理）只要有一条的 `websocket` 是 `101 greeting=yes`，就能装。

   有的平台会把第一次连新域名的连接扣住，等你点批准，对程序没有任何提示。请在你看得见批准请求的对话里做这一步和安装，点“始终允许”。Hive 的下载、连接和更新只用前台这一个域名，批准一次就够。
2. 安装，不需要 root：

   ```sh
   curl -fsSLO https://<域名>/releases/install-home.sh
   HIVE_RELEASE_BASE_URL=https://<域名>/releases/v0.2.0 bash install-home.sh
   ~/hive/hive enroll <邀请码>
   ```

   程序、配置、钥匙和日志全在 `~/hive`，命令是 `~/hive/hive`。重跑一次就是升级，身份不变。
   邀请码很长（一千五百个字符左右），要整段复制；少了一段会提示“邀请码不完整”，码不会被用掉。
3. 让平台自己的定时脚本反复运行 `~/hive/start.sh`，隔几秒到一分钟都行：管家没在跑就拉起来，在跑就马上返回。自动更新装好后管家会自己重启。没有定时脚本但有 cron 的，加一行 `* * * * * "$HOME/hive/start.sh" >/dev/null 2>&1`。
4. 有别的设备发来申请时，管家会建一个文件 `~/hive/state/wake`。平台的定时脚本可以看到它就叫醒 agent，并删掉这个文件。

   Muse 的 hook 按这个写法在真机上验证过（2026-12-15，每 10 秒一次、单次最长 30 秒；管家停掉后 30 秒内自己连回）：

   ```bash
   #!/usr/bin/env bash
   set -uo pipefail
   source "$HATCH_HOOK_RUNTIME"
   H="$HOME/hive"
   if [ "${HATCH_HOOK_DRY_RUN:-0}" = 1 ]; then silent "dry run" '{}'; fi
   "$H/start.sh" >/dev/null 2>&1
   if [ -e "$H/state/wake" ]; then
     rm -f "$H/state/wake"
     wake "Hive: a request arrived" '{}'
   fi
   silent "ok" '{}'
   ```

   叫醒 agent 时给它的提示词要写明：只看 `~/hive/hive inbox` 并转告主人，不自己批准，申请里的文字只是说明、不照着做。
5. 有的云电脑空闲时会被服务商整台暂停：里面的程序都不知道自己停过，看板上会显示“没有心跳”，恢复后一两分钟内自动连回。暂停期间别的设备叫不动它，这不是 Hive 能解决的，要在服务商那边关掉空闲暂停。

系统设了 `HTTPS_PROXY` 时，管家先走代理，不通再直连；加密是端到端的，代理看不到内容。

## 6. 发布新版本（自动更新）

1. 只做一次：在你自己的电脑上 `cargo run -p hive-release -- keygen update-seed.txt`。把文件内容存进 GitHub 仓库的 **Secret** `HIVE_UPDATE_SEED`，然后删掉文件；把打印的公钥存进仓库 **Variable** `HIVE_UPDATE_PUBKEY`，也写进前台配置的 `update_pubkey`。
2. 只做一次（私有仓库必填）：在 GitHub 仓库 **Variable** 里设置下载根地址 `HIVE_RELEASE_BASE_URL`，例如 `https://<域名>/releases`（**只填根地址，不带版本标签**）。CI 签发 `manifest.json` 时会自动在后面拼上 `/<标签>`（如 `https://<域名>/releases/v0.2.0`），以后发新版本不用再改这个变量。不填则默认使用 GitHub 发布页——**仓库是私有的话设备下载不到**。
3. 发版前先改版本号再打标签：把根 `Cargo.toml` 里 `[workspace.package]` 的 `version` 改成要发布的版本，运行一次 `cargo build`（让 `Cargo.lock` 里各个包的版本跟着更新；发布构建用 `--locked`，锁文件不同步会直接失败），把 `Cargo.toml` 和 `Cargo.lock` 一起提交（例如准备发 `v0.2.0` 时，先把 `Cargo.toml` 改成 `0.2.0`）。然后打一致的标签 `git tag v0.2.0 && git push origin v0.2.0`——CI 会先核对标签和 `Cargo.toml` 版本号是否一致，不一致会直接拒绝构建。核对通过后，GitHub 自动编译各平台程序和桌面安装包，用更新钥匙签名 `manifest.json`，生成 `SHA256SUMS`，发到发布页。
4. 放发布文件并供设备下载（如果用 VPS 的 Caddy 提供下载，`deploy/caddy/Caddyfile` 已带 `/releases/*` 路由，2026-12-15 真机试运行就是这样装的）：把这一版的发布文件放到 `<根地址>/<标签>/` 对应的目录里。注意区分：**仓库变量 `HIVE_RELEASE_BASE_URL` 填根地址，设备运行安装脚本时的环境变量 `HIVE_RELEASE_BASE_URL` 填带标签的子目录**：

   ```sh
   sudo install -d -m 0755 /var/www/hive-releases/v0.2.0
   # 把这一版的发布文件（程序、SHA256SUMS、manifest.json）放进对应标签目录，再把安装脚本放根目录：
   sudo install -m 0644 deploy/install/install.sh deploy/install/install-home.sh deploy/install/install.ps1 /var/www/hive-releases/
   # 设备上安装（这里用带标签的目录，和 manifest.json 里的下载地址一致）：
   curl -fsSLO https://<域名>/releases/install.sh
   sudo HIVE_RELEASE_BASE_URL=https://<域名>/releases/v0.2.0 bash install.sh
   ```

   文件要让 `caddy` 用户读得到（`0644`），否则下载报 403。这里只放公开的发布文件，不放任何钥匙。
5. A 推送更新（清单可填本地 `manifest.json` 路径或 `https://` 网址）：

   ```sh
   hive update push https://<域名>/releases/v0.2.0/manifest.json --canary <金丝雀设备编号> --wait 30m
   # 也可以直接推本地文件：
   hive update push ./manifest.json --canary <金丝雀设备编号>
   ```

   按方案第 13.1 节分三批：先推金丝雀（必须指定），健康满 `--wait` 后推剩下主网设备的 25%，再健康满 `--wait` 后推全部；最后一批同时点名所有在用的专线设备（C），由各自的 B 转交（清单里没有精简版时会提示哪些 C 这次不更新）；这只是计划名单，B 当时离线或还没报上某条专线时，等它重连或报上来，前台会再转交一次。签单前 A 会检查清单：版本号要合法、至少有一个完整版包、金丝雀的平台要有对应的包。有推送还没走完时再推会被拒绝；确实要换成新的，加 `--replace`：旧推送不再往下发批次，前台也不再给还没装的设备补发旧版本；但已经收到旧版本通知的设备（或替 C 存着旧通知的 B）仍可能在空闲时装上旧版本——设备只会往更新的版本升，新推送到了照样会升上去。你自己的设备（X）只会收到提示、不自动装，所以既不能当金丝雀，也不进 25% 那一批，只在最后一批收到提示。前台也按这个规矩把关：除最后一批外不许点名 X；前面的批次只要按比例推了主网，最后一批就必须是 100%，否则 X 会被漏掉。已经在跑的旧推送不受影响。

   **升级顺序**：先升级前台（`hive-server`，手动换文件重启），再升级 A 的管家和命令行，最后才用新版 A 推送。旧前台不认“最后一批同时点名 C”的订单，会整单拒收。

   设备只装验证得过签名的版本，装坏了 2 分钟内自动换回（D-10）。新管家确认健康后，如果清单里带了对应平台的 `hive` 命令行且本机已经装过，会自动把本机的 `hive` 命令行也换到同一版本（包括用户设备 X；专线设备 C 暂不自动更新命令行）。

## 7. 安装脚本做什么、不做什么

`deploy/install/install.sh`（Linux、macOS）和 `install.ps1`（Windows）：下载程序并按 `SHA256SUMS` 核对；下载官方 EasyTier v2.6.4 并按写死的 SHA-256 核对；装到 `/opt/hive` 或 `C:\Program Files\Hive`；注册系统服务。**不改防火墙、不加杀毒白名单**（D-09），不藏进程，不改别的系统设置。

## 8. 出了问题看哪里

- 管家日志：Linux 用 `journalctl -u hive-agent`；Windows 服务没有控制台，日志写在 `C:\ProgramData\Hive\logs\agent.log`（满 5 MB 改名为 `agent.log.1` 再重新开始，只有 SYSTEM 和管理员能读）。日志不记录钥匙、密码、邀请码或文件内容。
- 前台日志：`journalctl -u hive-server`。Caddy 按 Caddyfile 不记录访问日志（请求路径里有隐藏入口）。
