# EasyTier v2.6.4 + Hive：Linux 网络命名空间实验记录

> 状态：第 1、2 阶段做完（第 3 阶段 Windows ↔ Linux 未做）。没测到的项标"未验证"。
> 日期：2026-12-13/14。机器：一台一次性 Linux 测试机（下称"测试机"，Debian 13，x86_64，4 核 8 GB）。
> 程序：官方 `easytier-linux-x86_64-v2.6.4.zip`，SHA-256 `61b659ea…09dfd6` 与 GitHub 发布页给出的值一致；`easytier-core --version` = `2.6.4-8428a89d`。
> 脚本：`tools/lab/netns/`（bash；`setup.sh` 建网，`teardown.sh` 拆网，`exp*.sh` 每个实验一个）。

## 0. 一页看懂

| 编号 | 实验 | 状态 | 一句话结论 |
| --- | --- | --- | --- |
| 0 | 安全模式的密钥从哪来 | **实测** | TOML 里只写 `[secure_mode] enabled = true` **不会**自动生成密钥对，所有连接都失败（`local private key is not set`）；命令行 `--secure-mode true` 才会生成。Hive 原来正是只写 TOML（bug 1，**已修复**） |
| 0 | 安全模式客户端能不能连普通共享节点 | **实测** | **不能**：没开安全模式的共享节点直接拒绝 Noise 握手（`unexpected packet type during handshake: 13`）。**凭证成员只能用本身开了安全模式的公益节点**（设计问题，需用户知道） |
| 1 | 安全模式 + 凭证经共享节点 p1 互通 | **实测** | 成员启动后 1.6 秒互相看到、能 ping；p1 显示为 `PublicServer_p1`，`path_len 1`；别的成员 `path_len 2`、`next_hop_hostname = PublicServer_p1` |
| 2 | 私有模式 + 安全模式同时开 | **实测** | 兼容，结果和 1 一样（1.6 秒） |
| 3 | 吊销凭证 | **实测** | 吊销后 0.16 秒内被吊销成员就从别人的路由表消失、ping 不通；旧卡回不来；新卡 2.4 秒入网 |
| 4 | 唯一握密钥的节点离线 | **实测** | 成员只能再互通 **约 2 分钟**，之后全断；期间重启的成员进不来；管理节点回来 2.4 秒恢复（设计问题，需用户知道） |
| 5 | 备用中继开关（手工复现） | **实测** | S2 白名单不含主网名时开了也救不回黑洞（bug 2，**已修复**）；修好后 S2 启动 → 数据恢复约 2.5 秒；公益节点恢复后关 S2 无中断 |
| 6 | VPS 当 B–C 专线共享节点 | **实测** | S1 只转控制（看得到、ping 不通）；S2 白名单含专线精确名 → 2.4 秒通；不含 → 不通；C 先来被拒，B 一到 5.4 秒后通 |
| 7 | `--config-dir` 两网络 + 无 TUN 白名单 | **实测** | 一个进程跑"主网凭证 + 专线握密钥"可行；两个 SOCKS5 端口各通各的网；`tcp_whitelist` 挡住其他本机端口，出站回包不受影响 |
| 7b | `--config-dir` 进程里的凭证成员 + 共享节点 | **实测** | 这种进程连着共享节点时，共享节点对该网络的凭证信任名单会出错：之后签的卡进不来（停掉该进程后 2.4 秒就能进）。Hive 的 B 正是这种进程（设计问题，见 9.1） |
| P2 | Hive 端到端（真实程序） | **实测** | 见第 10 节：A/S/B/X/C 全部入网；公共架传文件；无授权执行被拒、批准后可执行；C 只能碰它的 B；吊销 B 1.1 秒断路。**自动备用中继：断公益节点后 55 秒启动、58 秒恢复，无任何进程重启；600 秒后自动关，关时 A↔X 只丢 0.4 秒，但 B 因 9.1 回不到公益节点，被黑洞 3.5 分钟才被重新打开（bug 4）** |

Hive 代码里的问题（详见第 11 节）：

| bug | 位置 | 状态 |
| --- | --- | --- |
| 1 有密钥的节点安全模式没有密钥对，连不上任何人 | `crates/hive-et/src/config.rs`（render 的 `[secure_mode]`） | 已修复（feat/standby-relay `aac8376`） |
| 2 备用中继白名单不含主网名 → 广播 `avoid_relay_data`，开了也是黑洞 | `crates/hive-server/src/roster.rs`（relay 的 `relay_network_whitelist`） | 已修复（feat/standby-relay `71eb392`） |
| 3 经 S1 的黑洞路径被当成"能到达（经兜底）"，前台永远不开中继 | `crates/hive-et/src/status.rs` `classify` + `crates/hive-server/src/fallback.rs` `reaches` | 已修复（feat/standby-relay `82a5c6d`，本实验第 10 节实测确认） |
| 4 关中继时只要一方说"到得了"就算通；"挂在公益节点上"只看路由表不看连接状态 → B 被黑洞 3.5 分钟 | `crates/hive-server/src/fallback.rs:269`、`crates/hive-et/src/status.rs:72` | **已修复**（main `bef7eed`，第 14 节实测：B 不再被黑洞） |
| 5 有专线的 B 用 `--config-dir`，触发 EasyTier 信任名单问题（9.1） | `crates/hive-et/src/supervisor.rs` | **已修复**（main `a1ebc54`：专线单独进程；第 14.3 节实测问题消失） |

---

## 1. 环境和做法

- 一个网桥 `hlbr0`（10.99.0.0/24）当"互联网"，每个节点一个网络命名空间 `hl-<名字>`：
  `vps` .10、`p1` .11、`p2` .12（模拟公益节点）、`a1` .21、`b1` .31、`b2` .32、`x1` .41、`c1` .51、`m3` .61（备用的第三个成员）。
  每个命名空间的 `/etc/netns/hl-*/hosts` 把 `hive.test` 指向 vps（10.99.0.10）。
- 断某条线 = 在节点自己的命名空间里用 iptables 链 `HLCUT` 双向 DROP 对方地址（像真实网络里路由断了，不是立即拒绝）。
- 测试机装了 Docker（`FORWARD` 默认 DROP、加载了 br_netfilter），所以 `setup.sh` 给网桥加了一条 `FORWARD -i hlbr0 -o hlbr0 ACCEPT`；`teardown.sh` 删掉。
- 所有 EasyTier 节点都以 root 在命名空间里跑、**开 TUN**（虚拟网 10.144.0.0/24），数据面直接用 `ping` 虚拟 IP 测。
- 网络名、网络密钥每次随机；密钥用 `${VAR}` 占位符 + 环境变量传入；凭证用 `ET_CREDENTIAL` 环境变量；运行目录 `/run/hivelab`（tmpfs，root 700），拆网时删除。
- 所有节点 `--console-log-level warn`；引用日志前用 `scrub` 去掉密钥字段。
- 关掉 UPnP、UDP/对称 NAT 打洞；`stun_servers = []`（**注意：实测这一行没让它停止查 STUN**，日志里照样每 5 秒尝试解析 `stun.hot-chilli.net` 等默认服务器，见第 12 节）。
- 成员之间的直连一律切断（模拟 NAT 后面的设备），这样数据只能走共享节点 / 中继。

---

## 2. 实验 0：安全模式的两个前提（实测）

### 2.1 TOML 里开安全模式不会生成密钥

**怎么测的**：管理节点 a1 的 TOML 写 `[secure_mode] enabled = true`（和 `hive-et` 生成的一模一样，不写 `local_private_key`），连 p1。

**结果**：a1 每秒重连一次，日志 `reconn result: Some(Err(AnyhowError(local private key is not set)))`；只补上 `local_private_key` 后变成 `local public key is not set`。改成 TOML 不写 `[secure_mode]`、命令行加 `--secure-mode true` 后立刻连上。

**原因（读源码 v2.6.4）**：`common/config.rs::process_secure_mode_cfg` 负责"没给私钥就随机生成、没给公钥就从私钥推出"，但它只在命令行路径（`core.rs` 处理 `--credential` / `--secure-mode` 时）和 GUI 启动器里被调用；`-c` / `--config-dir` 读 TOML 时不调用。命令行选项只会合并进"唯一的 `-c` 文件"或"网络名等于 `--network-name` 的那个文件"（`core.rs::can_merge`）。

**对方案 / 代码的影响**：见第 11 节 bug 1（已修复，feat/standby-relay `aac8376`）。握网络密钥的节点（A、VPS 主节点 S1、备用中继 S2、B 自己的 C 专线）要么在 TOML 里同时写 `local_private_key` + `local_public_key`（私钥用占位符 + 环境变量），要么在命令行加 `--secure-mode true`（只对单文件或 `--network-name` 匹配的那个网络生效，`--config-dir` 多网络时不够用）。前者还顺带给 VPS 一个固定公钥，成员可以用 `peer_public_key` 钉住它。

### 2.2 安全模式客户端连不上普通共享节点

**怎么测的**：p1 按"默认设置"起（不开安全模式），a1（安全模式）和凭证成员 b1、b2 连它。

**结果**：p1 日志 `handle conn error error=WaitRespError("unexpected packet type during handshake: 13")`（13 = `NoiseHandshakeMsg1`），客户端 `conn closed during wait handshake response`，谁都进不了网。p1 加 `--secure-mode true` 后一切正常。

**原因（读源码 `peers/peer_conn.rs` 约 1252 行）**：服务端只有自己开了安全模式才会处理 Noise 握手，否则只认老式 `HandShake` 包。

**对方案的影响**（重要）：方案假设"公益节点优先、VPS 兜底"。但 Hive 所有成员都用凭证（安全模式），**只能用开了安全模式的公益节点**。现实里公益节点多数是默认配置（v2.6.x 默认不开安全模式），而且已知的几个公益节点域名都已解析不到。→ 实际上很可能"没有可用的公益节点"，备用中继会长期开着；或者 Hive 需要自己的成员中继。需要用户知道这一点。

---

## 3. 实验 1：安全模式 + 凭证经共享节点（实测，`exp1-credentials.sh`）

**怎么测的**：p1（共享节点，安全模式）；a1 握密钥（安全模式，`credential_file`）；在 a1 上签两张卡 `credential generate --ttl 3600 --reusable false --credential-id b1|b2`；b1、b2 用 `ET_CREDENTIAL` + `--network-name` 入网，`[[peer]]` 只写 p1。a1、b1、b2 之间的直连全部切断。

**结果**：

- b2 出现在 b1 路由表：成员启动后 **1.60 秒**；b1 → b2 ping 通：**1.62 秒**；b2 → a1 也通。
- 成员 b1 的 `route list`（每行：hostname / path_len / next_hop_hostname）：

  ```text
  b1               len=0 via=Local
  PublicServer_p1  len=1 via=DIRECT   (ipv4 为空)
  a1               len=2 via=PublicServer_p1
  b2               len=2 via=PublicServer_p1
  ```

- `peer list`：`PublicServer_p1` 的 `cost` = `"p2p"`、`tunnel_proto` = `"tcp"`；经它转的成员 `cost` = `"relay(2)"`、`tunnel_proto` = `""`、`lat_ms` 是 `"501.00"` / `"1000.00"` 这类大数（不是实际延迟，实际 ping < 1 ms）。
- `connector list`：`[{"url":{"url":"tcp://10.99.0.11:11010"},"status":0}]`（`status` 0 = 已连接，1 = 正在连）。
- `credential list`（a1）：`{"credentials":[{"credential_id":"b2","groups":[],"allow_relay":false,"expiry_unix":…,"allowed_proxy_cidrs":[],"reusable":false}, …]}`。
- 共享节点在成员眼里确实叫 `PublicServer_<共享节点的 hostname>`，`hive-et/src/status.rs` 的识别规则成立。
- WARN 日志里会出现 `packet is already encrypted zc_packet=ZCPacket { inner: b"…" }`，把一整个（已加密的）数据包原样打出来；不含明文密钥，但 hive-et 上传日志前应当截断这种行。

**对方案的影响**：凭证成员经共享节点互通成立（前提是共享节点开安全模式）。`lat_ms` 对"经中继"的对端不可信，`hive-et` 已经优先用 peer 行的延迟——经中继时应改用 `route list` 的 `path_latency`，或干脆不显示。

## 4. 实验 2：私有模式 + 安全模式（实测，`PRIVATE=1 exp1-credentials.sh`）

**怎么测的**：同实验 1，a1、b1、b2 都加 `[flags] private_mode = true`。

**结果**：和实验 1 一样，1.60 秒互相看到、1.62 秒 ping 通，路由表相同。

**对方案的影响**：两者可以同时开（读源码的结论成立）。"外来网络被私有模式拒绝"这一半没有测（成员没有监听器）。

## 5. 实验 3：吊销凭证（实测，`exp3-revoke.sh`）

**怎么测的**：在实验 1 的基础上 `easytier-cli credential revoke b1`，每 0.3 秒查一次：b2 → b1 ping、b2 和 a1 的路由表里有没有 b1。然后用同一张（已吊销）卡重启 b1；再签一张新卡 `b1-new` 重启 b1。

**结果**：

- 吊销后 **162 ms**（第一次检查）b2 → b1 就 ping 不通，b1 同时从 b2、a1 的路由表消失；5 秒后 b1 自己的路由表里只剩自己（连 `PublicServer_p1` 都没了）。
- 用旧卡重启：30 秒内一直进不来（好）。
- 新卡：**2.4 秒**入网、ping 通。
- `credential list` 里被吊销的卡直接消失。

**对方案的影响**：方案第 9.1 节"吊销即时生效"成立（同一共享节点下是亚秒级）。被吊销的设备想回来只能找前台领新卡——符合"换锁不锁死人"。

## 6. 实验 4：管理节点离线（实测，`exp4-admin-offline.sh`）

**怎么测的**：在实验 1 的基础上停掉 a1（**唯一**握网络密钥的节点），每 10 秒测一次 b1 → b2（两人只经 p1 相连），持续 300 秒；然后在 a1 仍离线时重启 b2（同一张卡），看它能否回来；最后把 a1 开回来。

**结果**：

- 前 **约 110–120 秒**照常互通（12 次成功），**第 121 秒起全部失败**，一直到 300 秒（17 次失败）。此时 b1 的路由表里只剩自己，连 `PublicServer_p1` 都没有了。
- a1 离线时重启 b2：60 秒内都进不来。
- a1 回来后 **2.4 秒**全部恢复（成员不用重启）。
- 读源码的线索：共享节点上一个外来网络必须由"握密钥的节点"建立（`foreign network … is not established by a secret-verified peer yet`），凭证成员的信任名单来自管理节点的路由信息；管理节点消失后这份信息过期（路由信息的过期时间是分钟级），成员就被踢掉。

**对方案的影响**（重要）：

- "管理节点离线时成员照通"**只能撑约 2 分钟**。凭证成员的入网完全依赖"至少有一个握密钥的节点在线，并且和它们连在同一张图里"。
- Hive 的设计里 VPS 的 S1 永远在线并握密钥，所以 A 睡觉没关系；但 **VPS 宕机（或 S1 和公益节点断开）超过约 2 分钟，全网凭证成员互相断开**，而且重启的设备进不来。这与铁律 1"前台坏了道路照通"有冲突：VPS 是道路上唯一常驻的管理节点。缓解办法：让 A（或一台常开的 B/D）也一直连着公益节点；或者接受"VPS 是道路的单点"并写进方案。
- 需要用户知道并拍板。

## 7. 实验 5：备用中继开关（D-07 修订版，手工复现；实测，`exp5-standby-relay.sh`）

**怎么测的**（完全照 `roster.rs` / `hive-et/src/config.rs` 生成的配置手写）：

- vps 命名空间里的 S1：握密钥、安全模式、`[flags] disable_relay_data = true`、`relay_network_whitelist = ""`、`relay_all_peer_rpc = true`、`private_mode = false`，监听 tcp/udp 11010，对端 p1、p2。
- 成员 b1、b2（凭证，私有模式）的对端列表一开始就有 p1、p2、`tcp://hive.test:11010`（S1）和 `tcp://hive.test:11020`（S2，还没开）。b1、b2 之间不能直连。
- S2：另一个 `easytier-core` 进程，同网络名 + 密钥、安全模式、没有 ipv4、`no_tun = true`、`bind_device = false`、监听 `tcp://0.0.0.0:11020`、对端 `tcp://127.0.0.1:11010`、hostname `hive-relay`、允许转发数据、`relay_all_peer_rpc = true`。
- `relay_network_whitelist` 两种写法各跑一遍：**hive**（和 Hive 现在生成的一样：只列 C 专线名，这里没有专线 → `""`）和 **fixed**（再加上主网自己的网络名）。

**结果**：

| 步骤 | hive 写法（`""`） | fixed 写法（含主网名） |
| --- | --- | --- |
| A. 全部正常，S2 关 | b1 → b2 经 `PublicServer_p1`（`path_len 2`），启动后 1.6 秒通 | 同左 |
| B. 切断 b1、b2 到 p1、p2 | 1.0 秒后不通。路由表：`b2 len=2 via=s1`，`PublicServer_p1/p2 len=2 via=s1` —— **路由照样指向 S1，数据被 S1 丢掉（黑洞）**；b1 → S1 本身能 ping 通 | 同左 |
| C. 启动 S2 | 1.6 秒后 b1 直连上 `hive-relay`（`cost p2p, tcp`），**但 60 秒内 b1 → b2 一直不通**，路由仍是 `b2 via=s1` | 1.6 秒连上 `hive-relay`，**2.4–2.8 秒数据恢复**；路由 `b2 len=2 via=hive-relay` |
| D. 恢复 p1、p2，再停 S2 | – | S2 开着时路由一直留在 `via=hive-relay`（不会自己回到公益节点）；停 S2 时用 0.1 秒间隔 ping 连测 3 次，**最长间隔 0.11 秒，没有丢包**，路由马上换回 `via=PublicServer_p1` |
| E. "b1 只连得上 p1、b2 只连得上 p2" | – | 不通（路由 `via=s1`，黑洞）。加一个用 `--allow-relay` 卡、同时连 p1 和 p2 的成员 m3：13.2 秒后通（`b2 len=4 via=PublicServer_p1`，经 p1 → m3 → p2）；停 m3 后 1.0 秒断；开 S2 后 1.2 秒通（`via=hive-relay`） |

- **为什么 hive 写法不行**（读源码 `peers/peer_manager.rs` 约 261 行）：节点自己的网络名**不在**自己的 `relay_network_whitelist` 里时，它会给本网络打上 `avoid_relay_data`（"有别的路就别走我"）。实测 S2 的 `node info` 里 `avoid_relay_data`：hive 写法 = `true`，fixed 写法 = `false`。于是 S1、S2 都是"别走我"，两条路一样差，路由选了 S1 → 继续黑洞。
- S2 启动后成员能接受它：S2 自己握密钥，凭证名单经 S1 学到（成员的凭证是在 S2 启动前签发的，照样能连上、能转发）。
- 关着的 S2 有多吵：成员每秒重连一次 `:11020`，每次一行 WARN `reconn_tasks done, reconn result: … Connection refused`（**60 秒 60 行**），CPU 60 秒约 0.6 秒（含全部后台活动，不只是重连）。但另有一种 WARN 更吵：`easytier::peers::encrypt::ring: packet is already encrypted zc_packet=ZCPacket { inner: b"…" }`，b1 上**每秒约 50 行**，每行带一整个包的原始字节；它和 S2 无关（实验 1 里也有），见第 12 节。

**对方案 / 代码的影响**：

1. **bug 2（`roster.rs` 约 226 行，已修复 `71eb392`）**：备用中继的 `relay_network_whitelist` 只有 C 专线名，没有主网名 → S2 广播 `avoid_relay_data`，**开了备用中继也救不回主网的黑洞**。修法：白名单里加上主网自己的网络名（精确名）。
2. 修好后切换本身很快：S2 启动到数据恢复约 **2.5 秒**，关 S2 时（公益节点已恢复）**没有中断**。符合 D-07 修订版"谁都不用重启"。
3. S2 开着时，即使公益节点回来了，流量也一直走 VPS（路由不会主动换），直到关掉 S2 —— 这正是"10 分钟后试着关"的意义，但也意味着这 10 分钟 VPS 承担全部流量。
4. "只有 S1 一条路"时，成员路由表里对方**照样存在**，只是 `next_hop_hostname = <S1 的 hostname>`。见第 11 节 bug 3（已修复，`82a5c6d`）：Hive 原来把这种路径当成"能到达（经兜底）"，所以**前台根本不会发现不通**。

## 8. 实验 6：VPS 当 B–C 专线的共享节点（实测，`exp6-line-whitelist.sh`）

**怎么测的**：专线是独立网络（随机名 `line-…`）；b1 握专线密钥（安全模式、私有模式），c1 用 b1 签的卡入网；两人之间不能直连，只能经 VPS。S1 同实验 5（`relay_network_whitelist = ""` + `relay_all_peer_rpc`、`disable_relay_data`）；S2 的白名单 = 主网名 + 专线精确名。

**结果**：

1. 只有 S1：c1 **1.6 秒**后在路由表里看到 b1（`b1 len=2 via=PublicServer_s1`；S1 在专线上叫 `PublicServer_s1`），但 **ping 不通**（S1 只转控制、丢数据）。S1 的 `peer list-foreign` 里能看到这个专线网络。
2. 开 S2（白名单含专线名）：**2.4 秒**后 c1 → b1 通，路由 `b1 via=PublicServer_hive-relay`。
3. S2 白名单**不含**专线名：20 秒后仍不通，路由留在 `via=PublicServer_s1`。
4. "握密钥的必须先来"：b1 不在时 c1 单独连 S2，被拒绝，S2 日志 `foreign network line-… is not established by a secret-verified peer yet`（每秒一行）；b1 一连上 S2，**5.4 秒**后 c1 → b1 通（c1 不用重启）。

**对方案的影响**：方案第 7.4 节成立：S1 对专线只做"介绍人"，数据要靠 S2 且白名单要写专线**精确名**；C 只能在它的 B 已经连到同一个节点之后才进得来（B 离线时 C 连不上 VPS 是正常现象，不是故障）。`hive-et/src/status.rs` 里 `PublicServer_hive-relay` / `PublicServer_<S1 hostname>` 的识别规则与实测一致。

## 9. 实验 7：一个进程 `--config-dir` 两个网络 + 无 TUN 入站白名单（实测，`exp7-configdir-notun.sh`）

**怎么测的**：x1 只跑**一个** `easytier-core --config-dir … --network-name <主网名>`，目录里两个文件（模仿 B）：`main.toml`（主网凭证成员，`ET_CREDENTIAL`）和 `line.toml`（专线握密钥，`[secure_mode]` 两把钥匙写在 TOML、私钥用占位符）。两个都 `no_tun = true`，SOCKS5 各一个端口（127.0.0.1:7446 / :7543），都 `tcp_whitelist = ["7443"]`、`udp_whitelist = ["9"]`。x1 本机有两个只听 127.0.0.1 的 HTTP 服务：7443（白名单内）、8000（白名单外）。a1（主网管理节点，TUN）、c1（专线成员，TUN，卡由 x1 的专线实例签发）都经 p1 相连。

**结果**：

- 两个实例都起来了，各自路由表正确；`easytier-cli -n main|line` 能分别操作，`credential generate` 在专线实例上正常。监听只有 127.0.0.1 上的 RPC 15888、SOCKS5 7446、7543。
- 主网凭证（命令行 `--network-name` + `ET_CREDENTIAL`）只作用于同名的 `main.toml`，专线照样以密钥身份运行 —— "B 主网用卡、专线握密钥"在一个进程里可行。
- 入站：a1 → x1 主网 IP:7443 **通**；:8000 **被挡**。c1 → x1 专线 IP:7443 **通**；:8000 **被挡**。→ `tcp_whitelist` 有效，本机其他 localhost 服务不会暴露。
- 出站（白名单不影响回包）：x1 经 SOCKS5 :7446 → a1:9000 **通**；经 :7543 → c1:9000 **通**。
- 隔离：经主网 SOCKS5 去专线地址不通；c1 → a1、c1 → x1 主网 IP 都不通（C 碰不到主网）。

**对方案的影响**：D-19（无 TUN 入站白名单）和"每个网络一个 SOCKS5 端口"成立；`--config-dir` 多网络可用（改动仍需重启整个进程，未在本实验测重启耗时）。

### 9.1 补充（实验 7b，`exp7b-configdir-rejoin.sh`）：`--config-dir` 进程里的凭证成员会"污染"共享节点的信任名单

**为什么测**：第 10 节端到端里，B（主网用卡 + 管 C 专线，所以是 `--config-dir` 一个进程两个网络）在断线恢复后**再也连不上** p1/p2。

**怎么测的**：在实验 7 的拓扑上（x1 = `--config-dir` 进程，主网凭证 + 专线握密钥），x1 入网**之后**再在 a1 上签一张卡给另一个普通成员 b2（单个 `-c` 文件），看 b2 能否经 p1 入网；再把 x1、b2 到 p1 的线断 45 秒再恢复。用 `easytier-cli peer list-foreign --trusted-keys` 看 p1 对这个网络的信任名单（source 1 = 管理节点公钥，2 = 凭证公钥）。

**结果**（跑了两遍，结果相同）：

- x1 的卡在 p1 名单里（source 2），断线恢复后 1.2 秒重新入网。
- **b2 的卡根本不在 p1 的名单里**，b2 一直进不来（p1 日志 `foreign peer identity not trusted … credential_trusted: false`），断线恢复后 90 秒仍进不来。
- 对照：停掉 x1 这个 `--config-dir` 进程后，**马上**再给 b2 签新卡，2.4 秒入网（实验 3 里后签的新卡也是 2.4 秒入网）。
- 端到端里（第 10 节）看到的是另一种表现：p1 名单里**有** B 的凭证公钥，但标成 source 1（"管理节点"）而不是 2（"凭证"），于是 B 以凭证身份重连时被拒。

**结论（实测现象，原因没查到底）**：EasyTier v2.6.4 里，只要有一个"`--config-dir` 多网络进程里的凭证成员"连在共享节点上，这个共享节点对该网络的凭证信任名单就会出错：之后签的卡不被信任，或者那个成员自己的卡被当成管理节点公钥、断线后回不来。单文件进程不受影响。

**对方案的影响**（需要主会话判断）：Hive 的 B 只要有 C 专线就是 `--config-dir` 进程（`hive-et` supervisor 多于一个网络就用 `--config-dir`）。这意味着：B 在公益节点上断线后回不来（只能走 S1 → 黑洞 → 等前台开备用中继），新设备、续期换卡后的设备也可能进不了公益节点。可选做法：B 的 C 专线另起一个 `easytier-core` 进程（但要处理实验室报告第 1 节说的"跨进程 RPC 门户可被访问"问题，用 `tcp_whitelist` 挡住）；或者向 EasyTier 上游报告。建议先在 v2.7 预发布版上复测一次。

---

## 10. 第 2 阶段：Hive 端到端（真实程序，实测）

**环境**：分支 `feat/standby-relay`（含 `aac8376`、`71eb392`、`82a5c6d`、`fb6efb9`）在测试机上 `cargo build --release -p hive-server -p hive-agent -p hive-cli`。p1、p2 = 开安全模式的模拟公益节点。vps 命名空间：`hive-server`（127.0.0.1:8080，`public_url = https://hive.test`，`road.peers` = p1、p2）+ `socat 10.99.0.10:8080 → 127.0.0.1:8080` + S 的管家。a1、b1、x1、c1 各一个管家（TUN 模式，root）。设备之间直连全部切断（模拟 NAT），都能到 p1、p2、vps。脚本：`p2-up.sh`、`p2-func.sh`、`p2-fallback.sh` + `p2-restore.sh`、`p2-revoke.sh`、`hive-lab.sh`。

**一次性测试根**：`rootsim.py` 在伪终端里驱动 `hive root init` 和 `hive root appoint`，24 个单词只在这个 Python 进程内存里，从不打印、不落盘，实验结束即作废。`hive root appoint` 只接受 `https://` 前台地址，而实验室前台是明文 HTTP，所以把工牌码里**不签名**的 `server` 字段改成 `http://hive.test:8080` 再 `hive enroll`（`hive-lab.sh` 的 `recode_server`）；A 签的邀请码自动带上这个地址。

**结果**：

| 项目 | 结果 |
| --- | --- |
| A 任命 + 入网 | `hive-agent appoint-request` → 测试根签发 → `hive enroll`：45 ms，前台已连上 |
| S、B、X 用 A 的邀请码入网 | S 12 ms，B 2.0 秒，X 2.0 秒（`hive invite --role … --ttl 1h` + `hive enroll`） |
| C（B 的专线） | `hive c add` 在 b1 上出 `HIVEC1` 码，c1 入网 5.3 秒 |
| 道路 | 各设备 EasyTier 都起来了（B 用 `--config-dir`，主网 + `cline-…` 两个实例）；主网地址 10.88.0.0/24（S 拿 .1），专线 10.89.1.0/29；A 看 B、X 是 `public_relay`（p1/p2），状态灯绿；C 黄灯（"只能走中继"，符合预期） |
| 公共架传文件 | x1 `hive put` 到 B 的 `/public/`，a1 `hive get` 回来，内容一致 |
| 无授权执行 | B → A `hive exec … echo hi` 被拒（A 侧日志 `needs_grant`）；B → X 同样被拒 |
| 申请 + 批准 | `hive request A --exec --ttl 10m` → A 的 `inbox` 里出现 → `hive approve` → 3 秒后 B → A 执行成功 |
| C 只能碰它的 B | c1 → B 的 `/clients/<c>/` 列目录、上传都成功；B → C `/inbox/` 上传成功；c1 → A、X 的 `status` 失败；c1 ping 不到 B、X 的主网地址，只能 ping B 的专线地址。另：c1 `hive status <B>` 返回 **403**（C 不能查它的 B 的状态——不知道是不是有意的，请主会话确认） |
| 吊销 B | `hive revoke`：B 的前台连接 **6 ms** 断开，A → B ping **1.1 秒**不通，B 无法再对 A 执行；之后 B 和它的 C 在看板上都是灰灯 |

### 10.1 自动备用中继（最重要）

**怎么测的**：全部正常后，切断 a1、b1、x1、c1 到 p1、p2 的线（vps 照常可达）。a1 → x1 和 c1 → b1（专线）各跑一个 0.2 秒间隔的 ping；每 0.5 秒检查一次 vps 里有没有备用中继进程（`…/et/relay/conf.d/relay.toml`）。全程记录各设备管家和 `easytier-core` 的 PID。

**结果（开）**：

- 切断后 **0.03 秒** a1 → x1 就不通（黑洞：路由 `via=s1-…`）。
- 前台在第 **55.4 秒**让 S 的管家起了备用中继进程（预期 30–45 秒，实测偏长；构成：EasyTier 发现旧连接断开 + 管家 10 秒一次的道路检查 + 前台 30 秒门槛 + 前台 10 秒一次的检查，本实验没有逐段拆开）。
- 第 **57.9 秒**（中继起来后 2.5 秒）a1 → x1 恢复，c1 → b1 专线也通了。a1 的路由：`b1/x1 len=2 via=hive-relay`，`PublicServer_p1/p2 len=2 via=hive-relay`。
- **没有任何管家或成员的 `easytier-core` 重启**（PID 前后一致）。

**结果（关）**：

- 中继开了约 9 分钟后恢复 p1、p2；前台在中继开满 **600 秒**那一刻（恢复后 60 秒）把它关掉。
- 关的那一刻：a1 → x1 最长间隔 **0.4 秒**（少 1 个包），c1 → b1 **0.2 秒**（不丢）。
- **但是 B 被丢进了黑洞约 3.5 分钟**：关掉中继后 a1 → b1、x1 → b1 都不通，a1 的路由 `b1 via=s1`。原因是 B 根本没回到 p1、p2（p1 每秒拒绝它：`foreign peer identity not trusted … credential_trusted: false`，见 9.1），而 B 自己上报的路由表里还写着 `PublicServer_p1 len=1 DIRECT`（它的 `connector list` 里 p1、p2 其实是 `status 1` 正在重连）。前台据此认为"没有备用中继也连得通"，就关了；关后 90 秒的观察窗口内也没发现不通（B 一侧仍说自己能到 A）。直到 **3 分 30 秒后**（00:21:47 关 → 00:25:17 再开）前台才按普通 30 秒门槛重新打开中继，B 恢复。整个过程同样没有进程重启。
- 这一段暴露了 Hive 判断逻辑的一个弱点（第 11 节 bug 4）和 EasyTier 的一个问题（9.1）。

---

## 11. Hive 代码里的问题（bug / 不一致）

| # | 位置 | 现象和证据 | 状态 |
| --- | --- | --- | --- |
| 1 | `crates/hive-et/src/config.rs`，`render()` 写 `[secure_mode]` 的地方（原来只有 `enabled = true`） | 握密钥的节点（A、S1、S2、B 的专线）没有密钥对，`easytier-core` 每秒报 `local private key is not set`，谁也连不上（§2.1） | **已修复**（feat/standby-relay `aac8376`；本实验 c35e9da 的改编版）。第 10 节端到端里 A、S、B 专线、S2 都正常 |
| 2 | `crates/hive-server/src/roster.rs`，备用中继 assignment 的 `relay_network_whitelist`（原来只有专线名） | S2 自己的网络名不在白名单 → EasyTier 给它打 `avoid_relay_data` → 开了 S2 路由照样走 S1，黑洞不解除（§7，hive 写法一列） | **已修复**（`71eb392`）。端到端 10.1：中继起来 2.5 秒后数据恢复 |
| 3 | `crates/hive-et/src/status.rs` `classify()` + `crates/hive-server/src/fallback.rs` `reaches()` | 经 S1 的路径原来算 `Fallback`（=能到达），前台看不到黑洞、永远不开中继（§7 第 4 点） | **已修复**（`82a5c6d`，现在算 `Unreachable`）。端到端 10.1：前台 55 秒自动打开 |
| 4 | `crates/hive-server/src/fallback.rs:269`（`!reaches(a,b) && !reaches(b,a)`：只要有一方说"到得了"就算通）+ `crates/hive-et/src/status.rs:72` 起（"挂在哪个公益节点上"只看 `route list` 里 `path_len == 1` 的 `PublicServer_*`，不看 `connector list` 的连接状态） | 10.1 关中继那一段：B 实际没连上 p1/p2（connector `status 1`，p1 拒绝），但它的路由表仍列着 `PublicServer_p1 len=1 DIRECT`，于是 (a) `holds_without_relay` 认为没有中继也通 → 关掉；(b) A 报告 B 不通（经 S1），B 却报告能到 A → 这一对不算不通。结果 B 黑洞 3.5 分钟，超过 90 秒观察窗口 | **已修复**（`bef7eed`，第 14 节实测通过） |
| 5 | 设计层面：`crates/hive-et/src/supervisor.rs`（多于一个网络就用 `--config-dir`） | 配合 EasyTier 的 9.1 问题：有 C 专线的 B 会让公益节点对主网的凭证信任名单出错，B 断线后回不来、后签的卡进不来 | **已修复**（`a1ebc54`，第 14.3 节实测通过） |
| 6 | 小问题：`hive c1 status <它的 B>` 返回 403 | C 能和 B 互传文件，但不能看 B 的状态 | 请确认是否有意 |

---

## 12. 其他观察

- **`stun_servers = []` 不生效**：日志里照样每 5 秒解析一次默认 STUN 服务器（`stun.hot-chilli.net`、`stun.fitauto.ru` 等）。命名空间里没有外网 DNS，所以只是报错；真实部署时它会向外查自己的公网地址。没有深究（可能要用 `--stun-servers` 命令行，或这是 v2.6.4 的问题）。
- **WARN 日志的噪音**：凭证成员上 `easytier::peers::encrypt::ring: packet is already encrypted zc_packet=ZCPacket { inner: b"…" }` 每秒约 50 行，每行带整个（已加密的）包；另有每个连不上的对端每秒一行重连失败。主会话已把 EasyTier 日志级别改成 `error`（`fb6efb9`），这些都是 WARN，不再出现；但 `foreign peer identity not trusted`、`not established by a secret-verified peer` 是 ERROR，会每秒一行。
- `peer list` 里经中继的对端 `lat_ms` 是 `"501.00"`、`"1000.00"` 这类假值（已在 `fb6efb9` 改用 `route list` 的 `path_latency`）。
- `node info` 的 `config` 字段里 `local_private_key` 是展开后的明文（和 `network_secret` 一样），上传前必须去掉。
- 备用中继开着时，即使公益节点恢复，路由也一直走 `hive-relay`（两条路一样长时不会主动换回），所以"开着的那 10 分钟"VPS 承担全部流量。

## 13. 没测到的（未验证）

- 第 3 阶段：Windows ↔ Linux（SSH 隧道）完全没做。
- 自动中继"开"的 55 秒没有逐段拆开（EasyTier 发现断线 / 管家检查 / 前台门槛 / 前台检查各占多少）。
- 关中继后"90 秒内又不通 → 立刻重开 + 等待时间翻倍"这条路径没有被触发（B 的黑洞被 B 自己的错误上报掩盖了，见 bug 4）。
- 前台重启后 3 分钟不关中继（`fb6efb9` 之后的新行为）没测。
- "A 只连得上 p1、B 只连得上 p2"在 Hive 端到端里没测（只在第 7 节手工测过）。
- 私有模式挡外来网络、`--reusable false` 被第二台设备使用、凭证到期、凭证续期换卡、`--config-dir` 改动时整个进程重启要多久，都没测。
- 9.1 的根本原因没查到（只确认了现象和"停掉 `--config-dir` 进程就好"）。

---

## 14. 复测：修好 bug 4、bug 5 之后的备用中继开关（实测，2026-12-14，`p2-switch.sh`）

**代码**：`lab/netns` = `f9787d2`（含 `bef7eed`：任一方到不了就算不通，路由/中继只认"第一跳是活连接"的；`a1ebc54`：B 的专线在单独的 `easytier-core` 进程里，主网回到单个 `-c` 文件）。测试机上 `git archive` + `cargo build --release -p hive-server -p hive-agent -p hive-cli`，`teardown.sh` → `setup.sh` → `p2-up.sh`（A、S、B、X 和 B 的 C 全部重新入网；B 现在有两个 EasyTier 进程：`et/conf.d` 主网、`et/lines` 专线）。

**怎么测的**：`p2-switch.sh`。四对设备全程 0.2 秒间隔 ping：a1→x1、a1→b1、x1→b1（主网）、c1→b1（专线）。切断 a1、b1、x1、c1 到 p1、p2 → 等前台自己开中继 → 恢复 → 等前台自己关。期间每次读前台数据库里的开关状态（`records` 表 `system/fallback`：enabled / reason / wait / probe），并记录所有管家和 `easytier-core` 的 PID。

### 14.1 第一轮（不制造"试关失败"）

| 时刻 | 结果 |
| --- | --- |
| 切断后 | 0.03 秒 a1→x1 不通 |
| 前台开中继 | **42.6 秒**（上次 55.4 秒），原因 `A1 和 B1 互相连不上` |
| 四对全部恢复 | **44.1 秒**（中继起来后 1.5 秒）；a1 路由 `b1/x1 via=hive-relay` |
| 开的过程中每对最长中断 | a1→x1 43.4 秒，a1→b1 43.2 秒，x1→b1 43.4 秒，c1→b1（专线）43.8 秒 |
| 恢复 p1、p2 后 60 秒 | a1 路由已回到 `via=PublicServer_p2`（中继还开着）；**B 主网的 4 个 connector 全部 `status 0`**（上次 p1、p2 一直是 1 并被拒） |
| 前台关中继 | 恢复后 578 秒、**开满 600 秒**时关；状态 `enabled=false, reason=Probe, probe=<时刻>` |
| 关的前 30 秒到关后 60 秒，每对最长间隔 | a1→x1 0.4 秒，a1→b1 0.4 秒，x1→b1 0.4 秒，c1→b1（专线）1.0 秒 |
| 关后 90 秒观察窗口 | 安静通过，`probe` 清空、`wait` 仍为 600 |
| 进程 | 全程**没有任何管家或 `easytier-core` 重启**（含 B 的专线进程） |

**结论**：**通过**。上次 B 被黑洞 3.5 分钟的问题没有再出现：B 断线后能回到 p1、p2（9.1 的信任名单问题在新的进程布局下没有出现，另见 14.3），关中继时每对最多少 1–2 个包。bug 4、bug 5 按实测已修复。

### 14.2 第二轮：试关失败（`PROBE_FAIL=1 p2-switch.sh`）

**怎么测的**：同 14.1 再走一遍；前台关中继 5 秒后，再把 x1 到 p1、p2 的线切断（只切 x1），看前台是不是在 90 秒观察窗口内立刻重开，并把下一次试关的等待时间翻倍。

**结果**：

| 时刻 | 结果 |
| --- | --- |
| 切断 → 开中继 | 40.1 秒；四对全部恢复 41.6 秒 |
| 关中继 | 开满 600 秒时（09:33:10），状态 `enabled=false, reason=Probe, wait=600` |
| 关后 5 秒切断 x1 | – |
| 中继重开 | x1 被切断后 **14 秒**（关后 19 秒，在 90 秒窗口内，没有再等 30 秒门槛），状态 `enabled=true, reason="A1 和 X1 互相连不上", wait=1200, probe=null` → **等待时间翻倍到 1200 秒** |
| a1→x1 | 中继重开 1.2 秒后恢复；从关中继到结束 a1→x1 最长中断 15.7 秒（就是故意切断 x1 的那段）；同一时段 a1→b1 0.2 秒、c1→b1（专线）0.4 秒 |
| 进程 | 全程没有任何重启 |

前台留下的记录（数据库 `notifications` 表的标题和 `audit` 表的摘要，原样摘录，不含密钥）：

```text
notify  备用中继已启用：A1 和 X1 互相连不上        (09:23:09)
notify  备用中继已关闭                              (09:33:09)
notify  备用中继已启用：A1 和 X1 互相连不上        (09:33:29)
audit   fallback  Relay enabled / Standby relay applied (s1-…)
audit   fallback  Relay disabled
audit   fallback  Relay enabled / Standby relay applied (s1-…)
```

**结论**：**通过**。试关失败 → 窗口内马上重开、等待翻倍，都和 `fallback.rs` 的设计一致。

**小问题（不影响功能）**：90 秒观察窗口安静结束时，前台又写了一条 `Relay disabled` 审计（第一轮里 09:19:39 关、09:21:19 又一条）。原因：`crates/hive-server/src/fallback.rs` `tick()` 里 `old != c.state` 就写审计，而窗口结束时只是 `reason` 从 `Probe` 变成 `None`，摘要文字却还是 "Relay disabled"。看审计的人会以为关了两次。建议窗口结束时不写或写成 "Relay stays off"。

### 14.3 实验 7c：新的进程布局下 9.1 的问题还在不在（实测，`exp7c-split-rejoin.sh`）

**怎么测的**：同实验 7b，只是 x1 改成 `a1ebc54` 的布局：主网凭证成员**单独一个进程**（单个 `-c` 文件，RPC 15888），专线握密钥另一个进程（RPC 15890）。x1 入网后再给普通成员 b2 签卡；然后 x1、b2 到 p1 断 45 秒再恢复。

**结果**：

- p1 的信任名单里 x1 和 b2 的卡**都是 source 2（凭证）**（7b 里 b2 的卡根本不在名单里）。
- 后签的卡正常：b2 入网，a1 → b2 通。
- 断线恢复后：x1 **1.2 秒**回来，b2 立即可达；p1 日志里 `not trusted` 出现 **0 次**。
- 专线断线后的重连没有单独测（脚本结束时专线进程被停掉）。

**结论**：**通过**。主网凭证成员独占一个进程后，9.1 的信任名单问题不再出现。bug 5 按实测已修复；它的根本原因（EasyTier 在 `--config-dir` 多网络进程里对凭证成员的处理）仍没查清，**其他使用场景里不要让凭证成员和别的网络共用一个 `--config-dir` 进程**。

### 14.4 复测小结

| 项目 | 结果 |
| --- | --- |
| 自动开中继（切断 → 中继进程起来） | 42.6 秒 / 40.1 秒（两轮），之前 55.4 秒 |
| 开中继时的中断（四对） | 43–44 秒（a1↔x1 43.4，a1↔b1 43.2，x1↔b1 43.4，b1↔c1 专线 43.8） |
| 自动关中继（开满 600 秒） | 两轮都按时关；关的时候 a1↔x1 0.4 秒、a1↔b1 0.4 秒、x1↔b1 0.4 秒、b1↔c1 1.0 秒；**B 不再被黑洞** |
| 试关失败 | 关后 19 秒（切断 x1 后 14 秒）重开，等待翻倍到 1200 秒 |
| 7b 信任名单问题 | 新布局下没有了 |
| 进程重启 | 两轮全程 0 次 |
| 新发现 | 窗口结束时多写一条 "Relay disabled" 审计（`crates/hive-server/src/fallback.rs:347`/`:355`），小问题 |
