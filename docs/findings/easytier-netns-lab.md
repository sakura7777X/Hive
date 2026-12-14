# EasyTier v2.6.4 + Hive：Linux 网络命名空间实验记录

> 状态：**进行中**（边做边记，没写完的项标"未验证"）。
> 日期：2026-12-13/14。机器：一台一次性 Linux 测试机（下称"测试机"，Debian 13，x86_64，4 核 8 GB）。
> 程序：官方 `easytier-linux-x86_64-v2.6.4.zip`，SHA-256 `61b659ea…09dfd6` 与 GitHub 发布页给出的值一致；`easytier-core --version` = `2.6.4-8428a89d`。
> 脚本：`tools/lab/netns/`（bash；`setup.sh` 建网，`teardown.sh` 拆网，`exp*.sh` 每个实验一个）。

## 0. 一页看懂

| 编号 | 实验 | 状态 | 一句话结论 |
| --- | --- | --- | --- |
| 0 | 安全模式的密钥从哪来 | **实测** | TOML 里只写 `[secure_mode] enabled = true` **不会**自动生成密钥对，所有连接都失败（`local private key is not set`）；命令行 `--secure-mode true` 才会生成。**Hive 的 `hive-et` 正是只写 TOML → A、S（VPS）连不上任何人（bug 1）** |
| 0 | 安全模式客户端能不能连普通共享节点 | **实测** | **不能**：没开安全模式的共享节点直接拒绝 Noise 握手（`unexpected packet type during handshake: 13`）。凭证成员只能经"本身开了安全模式"的公益节点入网 |
| 1 | 安全模式 + 凭证经共享节点 p1 互通 | **实测** | p1 开安全模式时：成员启动后 1.6 秒互相看到、能 ping；p1 显示为 `PublicServer_p1`，`path_len 1`；别的成员 `path_len 2`、`next_hop_hostname = PublicServer_p1` |
| 2 | 私有模式 + 安全模式同时开 | **实测** | 兼容，结果和 1 完全一样（1.6 秒） |
| 3 | 吊销凭证 | **实测** | 吊销后 **0.16 秒内**（第一次检查时）被吊销成员就从别人的路由表消失、ping 不通；旧卡重启后 30 秒仍进不来；新卡 2.4 秒入网 |
| 4 | 管理节点离线 5 分钟 | 进行中 | |
| 5 | 备用中继开关（D-07 修订版） | 未验证 | |
| 6 | 共享节点白名单（B–C 专线） | 未验证 | |
| 7 | `--config-dir` 两个网络 / `tcp_whitelist` | 未验证 | |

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
- 关掉 UPnP、UDP/对称 NAT 打洞；`stun_servers = []`（**注意：实测这一行没让它停止查 STUN**，日志里照样每 5 秒尝试解析 `stun.hot-chilli.net` 等默认服务器，见第 9 节）。
- 成员之间的直连一律切断（模拟 NAT 后面的设备），这样数据只能走共享节点 / 中继。

---

## 2. 实验 0：安全模式的两个前提（实测）

### 2.1 TOML 里开安全模式不会生成密钥

**怎么测的**：管理节点 a1 的 TOML 写 `[secure_mode] enabled = true`（和 `hive-et` 生成的一模一样，不写 `local_private_key`），连 p1。

**结果**：a1 每秒重连一次，日志 `reconn result: Some(Err(AnyhowError(local private key is not set)))`；只补上 `local_private_key` 后变成 `local public key is not set`。改成 TOML 不写 `[secure_mode]`、命令行加 `--secure-mode true` 后立刻连上。

**原因（读源码 v2.6.4）**：`common/config.rs::process_secure_mode_cfg` 负责"没给私钥就随机生成、没给公钥就从私钥推出"，但它只在命令行路径（`core.rs` 处理 `--credential` / `--secure-mode` 时）和 GUI 启动器里被调用；`-c` / `--config-dir` 读 TOML 时不调用。命令行选项只会合并进"唯一的 `-c` 文件"或"网络名等于 `--network-name` 的那个文件"（`core.rs::can_merge`）。

**对方案 / 代码的影响**：见第 10 节 bug 1。握网络密钥的节点（A、VPS 主节点 S1、备用中继 S2、B 自己的 C 专线）要么在 TOML 里同时写 `local_private_key` + `local_public_key`（私钥用占位符 + 环境变量），要么在命令行加 `--secure-mode true`（只对单文件或 `--network-name` 匹配的那个网络生效，`--config-dir` 多网络时不够用）。前者还顺带给 VPS 一个固定公钥，成员可以用 `peer_public_key` 钉住它。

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
- 关着的 S2 有多吵：成员每秒重连一次 `:11020`，每次一行 WARN `reconn_tasks done, reconn result: … Connection refused`（**60 秒 60 行**），CPU 60 秒约 0.6 秒（含全部后台活动，不只是重连）。但另有一种 WARN 更吵：`easytier::peers::encrypt::ring: packet is already encrypted zc_packet=ZCPacket { inner: b"…" }`，b1 上**每秒约 50 行**，每行带一整个包的原始字节；它和 S2 无关（实验 1 里也有），见第 9 节。

**对方案 / 代码的影响**：

1. **bug 2（`roster.rs` 约 226 行）**：备用中继的 `relay_network_whitelist` 只有 C 专线名，没有主网名 → S2 广播 `avoid_relay_data`，**开了备用中继也救不回主网的黑洞**。修法：白名单里加上主网自己的网络名（精确名）。
2. 修好后切换本身很快：S2 启动到数据恢复约 **2.5 秒**，关 S2 时（公益节点已恢复）**没有中断**。符合 D-07 修订版"谁都不用重启"。
3. S2 开着时，即使公益节点回来了，流量也一直走 VPS（路由不会主动换），直到关掉 S2 —— 这正是"10 分钟后试着关"的意义，但也意味着这 10 分钟 VPS 承担全部流量。
4. "只有 S1 一条路"时，成员路由表里对方**照样存在**，只是 `next_hop_hostname = <S1 的 hostname>`。见第 10 节 bug 3：Hive 把这种路径当成"能到达（经兜底）"，所以**前台根本不会发现不通**。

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
