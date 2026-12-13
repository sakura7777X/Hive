# EasyTier v2.6.4 第 0 阶段实验记录（单机 Windows 实验室）

> 状态：**未做完**。实验做到一半，主会话要求收尾，所以 a–i 里只有"凭证签发/列出"和"CLI 的 JSON 输出"拿到了实测结果；其余标为 **未验证**。很多结论是读 v2.6.4 源码（GitHub tag `v2.6.4`）得到的，下文都写明了"读源码"还是"实测"，两者分量不同：读源码的结论在真正写 `hive-et` 之前还要实测。
>
> 日期：2026-12-13。机器：Windows 11 Pro（中文），只用无 TUN 模式，所有监听只绑 127.0.0.1。

## 0. 一页看懂

| 编号 | 实验 | 状态 | 一句话结论 |
| --- | --- | --- | --- |
| – | 下载、核对官方程序 | 实测 | 资产名 `easytier-windows-x86_64-v2.6.4.zip`，版本 `2.6.4-8428a89d`，SHA-256 与发布页一致 |
| – | 冒烟：单个安全模式管理节点 | 实测 | 只绑 127.0.0.1；但**启动日志和 `node info`/`node config` 里都有明文网络密钥** |
| a | 安全模式 + 凭证入网 | **部分实测** | 签发、列出凭证都正常；成员入网这一步因为本机回环的一个 Windows 坑（见 a）没跑通，修好后还没重跑 → 成员互通 **未验证** |
| b | 安全模式 + 私有模式同时开 | **未验证** | 脚本已写好（`exp-a-credentials.ps1 -PrivateMode`）没跑；读源码：私有模式只拦"不同网络名"的外来节点，不拦同网凭证节点，应当兼容 |
| c | 吊销凭证 | **未验证** | 没写脚本 |
| d | 管理节点离线 5 分钟 | **未验证** | 没写脚本 |
| e | 中继数据开关 | **未验证（读源码有结论）** | 开关只有配置文件键 `[flags] disable_relay_data`，没有命令行参数；有别的路时会绕开，**只有它一条路时会变黑洞** |
| f | 共享节点的中继白名单 | **未验证（读源码有结论）** | 支持精确网络名；不在白名单的网络：不开 `relay_all_peer_rpc` 直接拒绝连接，开了则只转控制信息、丢数据 |
| g | 一个进程用 `--config-dir` 跑两个网络 | **未验证（读源码）** | 每个 `*.toml` 一个实例，共用一个 RPC 门户 |
| h | `easytier-cli` 的 JSON 输出 | **部分实测** | `node info` / `peer list` / `route list` / `credential generate` / `credential list` 字段名已记录（见 h） |
| i | 安全模式连公益节点 | **未验证** | 没跑 |

**和方案（plan.md）冲突、写代码前必须知道的 8 件事**（详见第 9 节）：

1. `disable_relay_data` 不是命令行参数，只能写在 TOML `[flags]` 里；运行中切换只有 RPC 能做，`easytier-cli` 没有这个命令 → 要么"改配置 + 重启"，要么 hive-et 自己实现 RPC 客户端。
2. 中继开关在"只有这一条路"时会把数据吞掉（黑洞），不是自动绕路（源码 + 官方自带测试）。
3. `--socks5 <端口>` 会绑 0.0.0.0（所有网卡），SOCKS5 又没有密码 → 必须用 TOML `socks5_proxy = "socks5://127.0.0.1:端口"`。
4. 无 TUN 节点收到发往"自己虚拟 IP:端口"的连接，会转去连本机 `127.0.0.1:端口` → **本机只监听 localhost 的服务，全网都能访问到**；必须配 `tcp_whitelist`/`udp_whitelist`（或 ACL）做入站过滤。
5. 凭证成员只能用命令行 `--credential`（或环境变量 `ET_CREDENTIAL`）表达；纯 TOML 写不出"凭证节点"（读源码，待实测）。
6. `credential generate` 默认 `--reusable true`（一张卡可多台同时用），要"一机一卡"得显式 `--reusable false`。
7. 明文密钥会出现在：INFO 级启动日志、`easytier-cli node info`/`node config` 输出、管理节点的 `credential_file`（存着所有已发凭证的私钥）。
8. 不写监听地址时默认监听 0.0.0.0:11010；默认还会做 UPnP/NAT-PMP 端口映射。

---

## 1. 环境和做法

- 程序：`tools/lab/get-easytier.ps1` 从 GitHub Release 下载 `easytier-windows-x86_64-v2.6.4.zip`，按发布页给的 SHA-256 `27af91e2…5f84` 核对后解压到 `tools/lab/.bin/v2.6.4/`（已在 `tools/lab/.gitignore` 里排除）。没有安装驱动、服务，没有改系统设置、防火墙。
- 所有节点都是本机上的多个 `easytier-core` 进程：
  - `no_tun = true`（不建虚拟网卡）；
  - 监听器、RPC 门户、SOCKS5 全部显式绑 `127.0.0.1`，端口互不相同（47000–47999 段）；
  - 关掉 UPnP、UDP/TCP/对称 NAT 打洞，`stun_servers = []`；
  - 网络名（`lab-xxxxxxxxxx`）和密钥每次运行随机生成；管理节点的密钥用 TOML 占位符 `network_secret = "${LAB_NET_SECRET}"` + 环境变量传入，不写进配置文件；凭证用环境变量 `ET_CREDENTIAL` 传；
  - 运行目录 `tools/lab/.run/`（被 git 忽略），实验结束默认删除（因为日志里有明文密钥）。
- 数据面的测法（脚本里已写好，还没跑通）：成员开 SOCKS5（127.0.0.1），用 `curl --socks5` 访问另一个节点"虚拟 IP:端口"上的 HTTP；HTTP 服务是 `python -I -m http.server --bind 127.0.0.1`。
- 实验结束后按 PID 停掉了所有自己启动的 `easytier-core` 和 `http.server` 进程，确认剩余 0 个；`.run/` 已清空。

### 无 TUN 节点的入站流量是怎么送到本机服务的（读源码）

`gateway/tcp_proxy.rs`、`udp_proxy.rs`、`kcp_proxy.rs`：无 TUN 时，发给"本节点虚拟 IP:端口"的 TCP/UDP 由 EasyTier 自带的用户态协议栈（smoltcp）接住，再由 EasyTier 进程自己去连 **`127.0.0.1:端口`**。

- 好处：本机服务只要监听 127.0.0.1 就能被虚拟网里的人访问，不用 TUN、不用 root。
- 风险：**本机所有只听 localhost 的服务都会被全网访问到**（数据库、调试端口、管家的本地管理接口……）。EasyTier 只挡两类端口：本进程自己的监听端口、本进程自己的 RPC 门户端口（`protected_port.rs`，按进程登记）。同一台机器上如果跑了**两个** `easytier-core` 进程，A 进程的网络里的人可以经 A 的虚拟 IP 访问到 B 进程的 RPC 门户（因为对 A 来说那只是本机另一个端口）→ 能调用 `credential generate` 之类。
- 对策：无 TUN 节点必须配入站白名单：`tcp_whitelist = ["<管家端口>"]`、`udp_whitelist = [...]`（源码 `acl_processor.rs`：列表非空时生成"放行所列端口 + 丢弃其他端口"的入站规则；列表为空 = 全部放行）。同一台机器尽量只跑一个 `easytier-core` 进程（多个网络用 `--config-dir`）。以上 **未实测**。

---

## 2. 冒烟测试（实测，`tools/lab/exp-0-smoke.ps1`）

**怎么测的**：起一个管理节点（安全模式、网络密钥经 `${LAB_NET_SECRET}` 占位符 + 环境变量、`credential_file`、SOCKS5 写在 TOML），看它绑了哪些端口、CLI 输出什么、日志里有什么。

**结果**：

- RPC 门户启动后约 0.1 秒就能用。
- 监听只有三个，都在 127.0.0.1：监听器 `tcp 127.0.0.1:47011`、RPC `tcp 127.0.0.1:47051`、SOCKS5 `tcp 127.0.0.1:47081`（TOML `socks5_proxy = "socks5://127.0.0.1:47081"` 生效）。
- 例外：启动时的 NAT 类型探测会短暂开一个 `udp 0.0.0.0:<随机端口>`（即使 `stun_servers = []`），不到 1 毫秒就关了，属于出站探测、不是监听。节点信息里仍然出现了本机公网 IP（说明它还是向外查了一次；这里不记录具体 IP）。
- TOML 里的 `${LAB_NET_SECRET}` 被正确展开（`node config` 里的值就是传入的密钥）。日志里会写一行"Config file ... uses environment variables, marked as READ_ONLY and NO_DELETE"。
- **明文密钥出现的地方**（实测）：
  - INFO 级启动日志（stdout）里有一整段 `Starting easytier from config file ... with config:` 加完整 TOML，含 `network_secret`；
  - `easytier-cli -o json node info` 的 `config` 字段是完整 TOML，含 `network_secret`；
  - `easytier-cli node config` 打印同样的 TOML。
- 冒烟节点的 `feature_flag` 里有 `avoid_relay_data`、`is_credential_peer`、`disable_p2p`、`need_p2p` 等字段（见 h）。

**对方案的影响**：hive-et 启动 `easytier-core` 时把控制台日志级别设成 `warn`（或者自己过滤），**任何 EasyTier 日志、`node info`、`node config` 的原文都不能直接上传前台或写进审计**；要先去掉 `network_secret`、`local_private_key`。

---

## 3. 实验 a：安全模式 + 凭证入网（部分实测，`tools/lab/exp-a-credentials.ps1`）

**怎么测的**：A 握网络密钥、开安全模式和 `credential_file`；在 A 上签 3 张凭证：

```text
easytier-cli -p 127.0.0.1:<A的RPC> -o json credential generate --ttl 3600
easytier-cli -p 127.0.0.1:<A的RPC> -o json credential generate --ttl 3600 --allow-relay --groups hive-dev,hive-b --reusable false
easytier-cli -p 127.0.0.1:<A的RPC> -o json credential generate --ttl 3600 --credential-id lab-fixed-id   （连续调两次）
```

然后起成员 M1、M2（TOML 里只有网络名 + `[secure_mode] enabled = true`，凭证经环境变量 `ET_CREDENTIAL` 传入，`[[peer]]` 指向 A），计划测 M1↔M2、M↔A 的数据。

**结果（实测）**：

- 签发正常，`-o json` 输出就两个字段：`{"credential_id":"<uuid>","credential_secret":"<base64私钥>"}`。
- 有效期参数是 `--ttl`（秒）；`credential list` 里 `expiry_unix` = 签发时间 + ttl（实测差值正好 3600）。
- `--credential-id lab-fixed-id` 调两次：返回**同一个 id、同一个 secret**（幂等，适合"重发同一张卡"）。
- `credential list`（管理节点上）不显示私钥，字段：`credential_id, groups, allow_relay, expiry_unix, allowed_proxy_cidrs, reusable`。默认值：`groups=[]`、`allow_relay=false`、`allowed_proxy_cidrs=[]`、**`reusable=true`**。
- 在成员上跑 `credential list` 输出纯文本 `No active credentials`（不是 JSON）。
- `credential_file` 在第一次签发时创建，是一个以 credential_id 为键的 JSON，每项有 `pubkey`、**`secret`（明文私钥）**、`groups`、`allow_relay`、`allowed_proxy_cidrs`、`reusable`、`expiry_unix`、`created_at_unix`。
- **成员没能入网**：M1、M2 每秒重连一次 `tcp://127.0.0.1:47111`，都报 `os error 10049 AddrNotAvailable`，160 秒内 A 的路由表里一直只有自己。原因（读源码 `connector/mod.rs`）：`bind_device` 默认是 `true`，连接器会把套接字绑到物理网卡地址，Windows 上从物理网卡地址去连 127.0.0.1 就会 10049。已经在 `lab-common.ps1` 里加上 `[flags] bind_device = false`，**还没重跑确认**。
- 因此：成员能否互相看到、能否互通数据、纯 TOML 写凭证（M3）行不行、`--reusable false` 的卡被第二台设备（M4）使用时会怎样 —— 全部 **未验证**。

**读源码得到、待实测的点**：

- 凭证节点的判定是"`network_secret` 为空（None）且开了安全模式"（`peer_manager.rs`）。命令行 `--credential` 会把身份设成"无密钥"；而 TOML 加载器总会把缺失的 `network_secret` 变成空字符串（`config.rs` `new_from_str`），所以**纯 TOML（`[secure_mode] local_private_key = <凭证>`、不写 network_secret）大概率不会被当成凭证节点**。v2.6.4 里成员应该用：`easytier-core -c member.toml`，加环境变量 `ET_CREDENTIAL=<凭证私钥>`（等同 `--credential`）。
- `--credential` 会顺带打开安全模式（文档和源码一致）。
- 凭证节点默认不能替别人转发（`allow_relay=false`），不能声明子网代理。

**对方案的影响**：

- 第 6.2 节的"过路卡"能签、能列，有效期用 `--ttl` 秒数；每张卡建议 `--reusable false`（"一机一卡"），并且用 `--credential-id <设备名或编号>` 让重发幂等 —— `--reusable false` 的实际效果还要测。
- 管理节点（A 和 VPS）上的 `credential_file` 等于"所有过路卡的私钥库"，要按密钥文件保护（权限、备份、不进日志）。
- 本机多节点实验要加 `bind_device = false`；真实部署里对端都是远程地址，默认值一般没问题，但 hive-et 要能配这个开关。

---

## 4. 实验 b：安全模式 + 私有模式同时开（未验证）

**怎么测（脚本已写好）**：`exp-a-credentials.ps1 -PrivateMode`：A、M1、M2 都加 `[flags] private_mode = true`，重复实验 a；另起一个不同网络名和密钥的节点 F 去连 A，看 A 的 `peer list-foreign` 和日志里有没有 "private mode is turned on, foreign network secret mismatch"。

**读源码**（`peer_manager.rs` `add_tunnel_as_server`）：私有模式只在"对方网络名 ≠ 本节点网络名"时检查；同网络名的凭证成员不经过这道检查（之后照常做安全模式握手）。外来网络只有两种能进：密钥和本节点相同，或是已被信任的凭证节点。→ 预计**两者能同时开**，但必须实测。

**结果**：未验证。

---

## 5. 实验 c：吊销凭证（未验证）

**计划怎么测**：在实验 a 跑通的基础上 `easytier-cli credential revoke <credential_id>`，每 0.5 秒看 A 和 M2 的 `route list` 里 M1 还在不在、M1→M2 的数据还通不通，记下用时；再用同一张卡重启 M1 看能否回来；换一张新卡看能否回来。

**结果**：未验证（脚本未写）。文档说"吊销后经路由同步传播，已连上的临时节点会被自动移除"，方案第 9.1 节依赖这一点，必须实测时间。

---

## 6. 实验 d：管理节点离线 5 分钟（未验证）

**计划怎么测**：成员 M2 的 `[[peer]]` 同时写 A 和 M1；停掉 A，每 30 秒测 M1↔M2 数据，持续 5 分钟；然后在 A 仍离线时重启 M2，看它能否只靠 M1 重新入网并互通（关键在于成员之间的"信任名单"是不是只能靠管理节点在线才维持）。

**结果**：未验证（脚本未写）。

---

## 7. 实验 e：中继数据开关 `disable_relay_data`（未验证，读源码有明确结论）

**参数名（实测 `--help` + 读源码）**：

- `easytier-core --help` 里**没有** `--disable-relay-data`（v2.6.3 发布说明称它为"运行时配置选项"）。
- 配置文件：`[flags]` 段的 `disable_relay_data = true`（源码 `FlagsInConfig`，`common.proto` 字段 41）。
- 运行中切换：RPC `api.config.ConfigRpc/PatchConfig` 的 `InstanceConfigPatch.disable_relay_data`（`api_config.proto` 字段 14）。`easytier-cli` v2.6.4 用 PatchConfig 只做了 connector / mapped-listener / port-forward / whitelist，**没有改这个开关的命令**。所以用官方 CLI 只能"改 TOML + 重启进程"。

**行为（读源码 `peer_manager.rs`、`peer_ospf_route.rs`、`foreign_network_manager.rs`，以及官方测试 `tests/three_node.rs::config_patch_disable_relay_data_test`）**：

- 打开后，这个节点收到"要转给别人"的数据包直接丢弃（控制面 RPC 照常转）；对外网（共享节点模式）的中继数据也一并丢弃。
- 同时它在路由信息里广播 `feature_flag.avoid_relay_data = true`，别的节点计算路由时给"经过它"的边加一个极大的代价（`i32::MAX`）。
  - **有第二条路**（例如另一台允许转发的中继 R2）→ 自动绕到 R2。
  - **只有它一条路** → 路由仍然指向它，数据被它丢掉 = **黑洞**。官方测试就是这么断言的：三节点 A–B–C，B 打开开关后 A 的下一跳仍是 B，A→C 的 ping 失败；关掉后恢复。
- 另一个相关行为：如果节点自己的网络名不在自己的 `relay_network_whitelist` 里，它也会对本网络设 `avoid_relay_data`（"有别的路就别走我"）。

**切换要多久**：未实测。读源码：RPC 修改立刻生效，别的节点在下一轮路由同步后感知（官方测试给 5 秒等待）；"改配置 + 重启"的耗时取决于重启后重新握手、路由收敛，要实测。

**对方案的影响**（第 7.2、7.3 节、复查意见里的"黑洞风险"）：

- 复查意见担心的黑洞**是真的**：当 VPS 是某两台设备之间唯一的路时，VPS 关着转发 = 这两台不通，而且不会"自动找别的路"（因为没有别的路）。好在这正是兜底要打开的场景：管家检测到"互相够不着"就该打开 VPS 的转发。
- 有公益中继或成员中继可走时，VPS 关转发后流量会绕开它（源码），这符合"公益优先、VPS 兜底"。
- 方案写"管家关掉它并重启 VPS 上的实例"——在 v2.6.4 用官方 CLI 只能这么做；若想不重启，需要 hive-et 自己实现 EasyTier 的 RPC 协议（或把 `easytier` crate 当库用），这是新的设计决定，需要用户拍板。

---

## 8. 实验 f：共享节点的中继白名单（未验证，读源码有结论）

**参数（实测 `--help` + 读源码）**：

- TOML：`[flags] relay_network_whitelist = "net1 net2"`（**空格**分隔的字符串；默认 `"*"` = 所有网络；空串 = 不给任何外来网络转发）；`[flags] relay_all_peer_rpc = true`。
- 命令行：`--relay-network-whitelist net1 net2`（clap 设了 `value_delimiter=','`，所以也可以写 `net1,net2`；不带值 = 空白名单），`--relay-all-peer-rpc`。
- 匹配用 `wildmatch`：支持 `*` 和 `?` 通配；不含通配符的名字就是**精确匹配**。所以随机网络名可以逐个精确列出，不必用 `hive-c-*` 这种前缀（复查意见指出前缀可被蹭用，确实如此）。

**行为（读源码 `foreign_network_manager.rs::add_peer_conn`）**：

- 外来网络不在白名单、且没开 `relay_all_peer_rpc` → **直接拒绝连接**。
- 不在白名单、但开了 `relay_all_peer_rpc` → 接受连接，只转发控制信息（RPC，用于互相发现、打洞），**数据包丢弃**。
- 一个外来网络里，第一个连上共享节点的必须是"握网络密钥"的节点；只拿凭证的节点先来会被拒绝（"foreign network ... is not established by a secret-verified peer yet"）。→ C 专线经 VPS 时，B（握 C 专线密钥）必须先连上 VPS，C 才能经 VPS 入网。
- `disable_relay_data` 打开时，外来网络的中继数据同样被丢弃（与白名单叠加）。

**结果**：未实测。

**对方案的影响**（第 7.4 节）：白名单可以用精确随机名；但白名单不在 `PatchConfig` 里，**改白名单 = 改配置 + 重启**。"平时空白名单 + `relay_all_peer_rpc`"的写法与源码一致。

---

## 9. 实验 g：一个进程用 `--config-dir` 加载两个网络（未验证，读源码）

**读源码（`core.rs::run_main`、`config.rs::load_config_from_file`）**：

- `--config-dir <目录>`：目录里每个 `*.toml` 启一个网络实例，同在一个进程里；RPC 门户是**进程级**的（只能用命令行 `-r`，TOML 里没有 `rpc_portal` 键），多个实例共用；`easytier-cli` 用 `-n/--instance-name` 或 `-i/--instance-id` 选实例。
- 命令行上的网络参数（如 `--credential`）只合并进"网络名与命令行 `--network-name` 相同"的那个文件 → 一个进程里只能有一个网络用命令行凭证。（B 在主网用凭证、在 C 专线当管理节点握密钥，这种组合可以；一个进程里两个网络都用凭证则不行，需要两个进程——又会碰到第 1 节"跨进程 RPC 门户可被访问"的问题。）
- 文件用了 `${VAR}` 占位符就被标成只读、不可删；运行时增删网络实例没有 CLI 命令，加一条 C 专线 = 加文件 + 重启整个进程（会短暂打断同进程里的主网）。
- 隔离：每个实例有自己的网络名、密钥、虚拟 IP 段和路由表；B 不开子网代理时两个网络互不转发（未实测）。

**结果**：未验证。

---

## 10. 实验 h：`easytier-cli` 的 JSON 输出（部分实测）

统一写法：`easytier-cli -p 127.0.0.1:<RPC端口> -o json <子命令>`（`-o/--output` 取值 `table|json`；`--no-trunc` 只影响表格）。以下是 v2.6.4 实测输出的字段（值为示例，密钥已删）：

`node info` → 一个对象：

```json
{"peer_id":4074273145,"ipv4_addr":"10.77.0.1/24","proxy_cidrs":[],"hostname":"smoke-admin",
 "stun_info":{"udp_nat_type":0,"tcp_nat_type":2,"last_update_time":1797166133,"public_ip":["<公网IP>"],"min_port":0,"max_port":65535},
 "inst_id":"327b6d8d-…","listeners":["ring://327b6d8d-…","tcp://127.0.0.1:47011"],
 "config":"<完整 TOML 文本，含 network_secret！>","version":"2.6.4-8428a89d",
 "feature_flag":{"is_public_server":false,"avoid_relay_data":false,"kcp_input":true,"no_relay_kcp":false,"support_conn_list_sync":true,"quic_input":true,"no_relay_quic":false,"is_credential_peer":false,"need_p2p":false,"disable_p2p":false,"ipv6_public_addr_provider":false},
 "ip_list":{"public_ipv4":null,"interface_ipv4s":[{"addr":0}],"public_ipv6":null,"interface_ipv6s":[{"part1":0,"part2":0,"part3":0,"part4":0}],"listeners":[]},
 "public_ipv6_addr":null,"ipv6_public_addr_prefix":null}
```

`peer list` → 数组，每项（本机那一项 `cost` 为 `"Local"`）。注意数字字段是**字符串**，没有值时是 `"-"`：

```json
[{"cidr":"10.77.1.2/24","ipv4":"10.77.1.2","hostname":"M1-member","cost":"Local","lat_ms":"-","loss_rate":"-","rx_bytes":"-","tx_bytes":"-","tunnel_proto":"-","nat_type":"Unknown","id":"2761720453","version":"2.6.4-8428a89d"}]
```

`route list` → 数组，每项。注意 `ipv4` **带前缀长度**（`"10.77.1.2/24"`），而 `peer list` 的 `ipv4` 不带：

```json
[{"ipv4":"10.77.1.2/24","hostname":"M1-member","proxy_cidrs":"","next_hop_ipv4":"-","next_hop_hostname":"Local","next_hop_lat":0.0,"path_len":0,"path_latency":0,"next_hop_ipv4_lat_first":"-","next_hop_hostname_lat_first":"Local","path_len_lat_first":0,"path_latency_lat_first":0,"version":"2.6.4-8428a89d"}]
```

`credential generate` → `{"credential_id":"28944e02-…","credential_secret":"<base64，敏感>"}`

`credential list`（管理节点）→

```json
{"credentials":[{"credential_id":"9099dcbb-…","groups":["hive-dev","hive-b"],"allow_relay":true,"expiry_unix":1797169838,"allowed_proxy_cidrs":[],"reusable":false}]}
```

`credential list`（非管理节点）→ 纯文本 `No active credentials`（不是 JSON，解析时要容错）。

`node config` → 纯文本 TOML（含明文密钥）。

**未验证**：多节点时 `peer list` 里远端节点的 `cost`/`tunnel_proto`/`lat_ms` 取值，`route list` 里经中继时的 `next_hop_*`/`path_len`，`peer list-foreign`、`connector list`、`stats show` 的 JSON。

**对方案的影响**：hive-et 读状态优先用 `-o json`；不要解析表格（帮助文字和部分输出会随系统语言变成中文）。`peer list`/`route list` 的数字是字符串、`ipv4` 前缀格式不统一，解析层要做归一化。

---

## 11. 实验 i：安全模式连公益节点（未验证）

没有跑。读源码的相关点：凭证节点不能是它所在网络里第一个连上共享节点的（见实验 f），所以"只拿过路卡的设备经公益节点入网"要求同网的管理节点也连着同一个公益节点。官方文档还说"开了安全模式的客户端连不上不支持安全模式的旧服务器"，公益节点版本不一，必须实测。

---

## 12. 官方文档和 v2.6.4 实际不一致的地方

| 位置 | 文档说 | v2.6.4 实际（`--help` 实测 / 源码） |
| --- | --- | --- |
| 配置参数页 | 有 `--quic-listen-port` | `--help` 里没有（源码里已标 deprecated） |
| 配置参数页 | 没有安全模式参数 | 有 `--secure-mode`、`--local-private-key`、`--local-public-key`、`--credential`、`--credential-file`；另外还缺 `--disable-upnp`、`--enable-udp-broadcast-relay`、`--instance-recv-bps-limit`、`--disable-relay-quic`、`--enable-relay-foreign-network-quic`、`--ipv6-public-addr-*`、`--check-config`、`--daemon` |
| v2.6.3 发布说明 | `disable_relay_data` 是"运行时配置选项" | 没有命令行参数，没有 CLI 命令；只有 TOML `[flags]` 和 RPC PatchConfig |
| SOCKS5 页 | `--socks5 12333` "让本机 12333 端口提供服务" | 源码写死绑 `0.0.0.0:12333`（所有网卡） |
| 无 TUN 页 | "别人能经虚拟 IP 访问它" | 实际是转到本机 `127.0.0.1:端口`，所以只听 localhost 的服务也会暴露 |
| 安全模式页（凭证参数表） | 只列 `groups`、`allow_relay`、`allowed_proxy_cidrs` | 还有 `--reusable`（**默认 true**）和 `--credential-id`（自定义 ID，重复调用返回同一张卡）；有效期参数叫 `--ttl`（秒） |
| 安全模式页 | 固定对端公钥用 `[[peer]] peer_public_key` | 只能写 TOML；命令行 `-p` 加的对端没有公钥字段 |
| 共享节点页（私有模式） | "只允许同网络名和密钥的节点连" | `--help`：还允许"密钥相同的外来网络"和"已被信任的凭证节点"；源码：同网络名的节点根本不经过这道检查 |
| 共享节点页（白名单） | 空格分隔 | TOML 是空格分隔的字符串；命令行可用多个参数或逗号分隔 |
| 配置参数页（日志） | 日志参数不能写进 `-c` 配置文件 | 与源码一致；补充：INFO 级启动日志会打出含密钥的完整 TOML |

---

## 13. 和方案冲突或需要补充的地方（给主会话）

1. **第 7.2/7.3 节**：`disable_relay_data` 是 TOML `[flags]` 键，没有命令行参数；用官方 CLI 只能"改配置 + 重启 VPS 上的 easytier-core"。只有一条路时会黑洞（源码 + 官方测试），兜底开关的触发条件正好应覆盖这种情况。要不要让 hive-et 自己实现 EasyTier RPC 来热切换 —— 需要用户决定。
2. **第 6.5 节**：不要用 `--socks5 <端口>`，改 TOML `socks5_proxy = "socks5://127.0.0.1:<端口>"`。
3. **第 6.5 节 + 第 5.7 节**："无 TUN 也能被访问"意味着本机 localhost 服务全部暴露给虚拟网。第 5.7 节的"入站默认拒绝、只放行管家端口"在无 TUN 节点上必须用 `tcp_whitelist`/`udp_whitelist`（或 ACL）实现；同一台机器不要跑多个 easytier-core 进程。
4. **第 6.2 节**：过路卡用 `--ttl <秒>`；建议 `--reusable false` + `--credential-id <设备ID>`；成员启动用 `ET_CREDENTIAL` 环境变量（纯 TOML 表达不了凭证节点，待实测确认）。
5. **第 6.1 / 7.4 节**：白名单可以写精确随机名，不必用 `hive-c-*`；改白名单要重启；C 专线经 VPS 时 B 必须先连上 VPS。
6. **第 6.3 节 `--config-dir`**：一个进程只能给一个网络用命令行凭证；加专线要重启整个进程。
7. **安全红线（CLAUDE.md 第 13 节）**：EasyTier 自己会把明文密钥写进 INFO 日志、`node info`、`node config`、`credential_file`，hive-et 要统一处理（日志级别、脱敏、文件权限）。
8. **默认值陷阱**：不写监听器 = 监听 0.0.0.0:11010；UPnP 端口映射默认开；`bind_device` 默认开（本机回环对端会 10049）。hive-et 生成配置时这几项都要显式写。

---

## 14. hive-et 应该怎么生成配置（v2.6.4）

"状态"一栏：**实测** = 本次在 v2.6.4 上跑过；**读源码** = 只读了 v2.6.4 源码；**未验证** = 都没有。

| 用途 | TOML 键（v2.6.4） | 命令行参数 / 环境变量 | 状态 | 备注 |
| --- | --- | --- | --- | --- |
| 网络身份：管理节点（A、VPS、B 对自己的专线） | `[network_identity]` 下 `network_name = "…"`、`network_secret = "…"`；可写成 `network_secret = "${HIVE_ET_SECRET}"` 由环境变量传入 | `--network-name`、`--network-secret` / `ET_NETWORK_NAME`、`ET_NETWORK_SECRET` | 实测（含占位符展开） | 密钥只用字母数字（配置会做 `${}`/`$VAR` 展开）；不用占位符时可加 `--disable-env-parsing` |
| 网络身份：凭证成员 | TOML 只写 `network_name`；凭证**不要**写进 TOML | `--credential <私钥>` / `ET_CREDENTIAL`（自动开安全模式） | 读源码；入网未验证 | 纯 TOML `[secure_mode] local_private_key` 大概率不被当成凭证节点（待实测） |
| 签发凭证 | 管理节点 `credential_file = "<路径>"`（顶层键） | `easytier-cli -p 127.0.0.1:<rpc> -o json credential generate --ttl <秒> [--allow-relay] [--groups a,b] [--allowed-proxy-cidrs x/y] [--reusable false] [--credential-id <id>]`；`--credential-file` / `ET_CREDENTIAL_FILE` | 实测（generate、list、文件格式） | `credential_file` 里存明文私钥；`--reusable` 默认 true |
| 吊销 / 列出凭证 | – | `easytier-cli … credential revoke <credential_id>`；`credential list` | list 实测；revoke 未验证 | 非管理节点上 list 输出纯文本 |
| 安全模式 | `[secure_mode]` 下 `enabled = true`；固定身份加 `local_private_key = "<base64>"`（`local_public_key` 可省） | `--secure-mode`、`--local-private-key`、`--local-public-key` | 实测（启用） | 共享节点要固定私钥，客户端才能固定它的公钥 |
| 固定对端公钥 | `[[peer]]` 下 `uri = "…"`、`peer_public_key = "<base64>"` | 无（`-p` 不能带公钥） | 读源码 | 经公益/共享节点时必须用，否则只是"加密但未验身份" |
| 私有模式 | `[flags] private_mode = true` | `--private-mode true` / `ET_PRIVATE_MODE` | 未验证 | 源码：只拦不同网络名的外来节点 |
| 监听器 | `listeners = ["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010", "wss://0.0.0.0:11012"]`；不监听写 `listeners = []` | `-l/--listeners`、`--no-listener` | 实测（只绑所写地址） | **必须显式写**，否则默认 0.0.0.0:11010 |
| 对端（引路节点） | `[[peer]] uri = "tcp://域名:11010"`（可多个） | `-p/--peers`、`-e/--external-node` | 实测（会按秒重连）；入网未验证 | 本机回环对端需 `bind_device = false`（Windows 实测 10049） |
| 无 TUN | `[flags] no_tun = true` | `--no-tun` / `ET_NO_TUN` | 实测 | 入站转到本机 127.0.0.1:端口（读源码），必须配入站白名单 |
| 入站白名单（无 TUN 必配） | `tcp_whitelist = ["<管家端口>"]`、`udp_whitelist = ["…"]`（顶层键；空 = 全放行） | `--tcp-whitelist`、`--udp-whitelist`；运行中 `easytier-cli whitelist set-tcp 80,443` | 读源码；未验证 | 生成"放行所列 + 丢弃其他"的入站 ACL |
| SOCKS5 | `socks5_proxy = "socks5://127.0.0.1:<端口>"`（顶层键） | **不要用** `--socks5 <端口>`（绑 0.0.0.0） | 实测（只绑 127.0.0.1）；数据面未验证 | SOCKS5 无密码 |
| RPC 门户 | 无（v2.6.4 TOML 没有此键） | `-r/--rpc-portal 127.0.0.1:<端口>`、`--rpc-portal-whitelist 127.0.0.1/32` / `ET_RPC_PORTAL` | 实测 | 进程级；`--config-dir` 时多个网络共用，用 `easytier-cli -n <instance_name>` 选 |
| 中继数据开关 | `[flags] disable_relay_data = true` | 无命令行参数；运行中只能 RPC `PatchConfig`（`easytier-cli` 无命令） | 读源码；未验证 | 只有一条路时会黑洞；切换耗时未测 |
| 中继白名单（共享节点） | `[flags] relay_network_whitelist = "netA netB"`（空串=不转任何外来网络；默认 `"*"`）、`[flags] relay_all_peer_rpc = true` | `--relay-network-whitelist netA netB`（或逗号）、`--relay-all-peer-rpc` | 读源码；未验证 | 精确名可用；改了要重启 |
| P2P 控制 | `[flags] disable_p2p = true`；另有 `p2p_only`、`lazy_p2p`、`need_p2p` | `--disable-p2p`、`--p2p-only`、`--lazy-p2p`、`--need-p2p` | 未验证 | `disable_p2p` 仍会与 `need_p2p` 节点建直连 |
| 静态 IPv4 | `ipv4 = "10.88.0.5/24"`、`dhcp = false` | `-i/--ipv4`、`-d/--dhcp` | 实测 | |
| 主机名 / 实例名 | `hostname = "…"`、`instance_name = "…"` | `--hostname`、`-m/--instance-name` | 实测 | 实例名用于 CLI 选实例 |
| 多网络一个进程 | 目录里每个网络一个 `*.toml` | `--config-dir <目录>` / `ET_CONFIG_DIR` | 读源码；未验证 | 只有一个网络能用命令行凭证；加网络要重启 |
| 端口映射 / 打洞 / STUN | `[flags] disable_upnp = true`（默认会做 UPnP/NAT-PMP）；`disable_udp_hole_punching`、`disable_tcp_hole_punching`、`disable_sym_hole_punching`；顶层 `stun_servers = []`、`stun_servers_v6 = []` | `--disable-upnp`、`--disable-*-hole-punching`、`--stun-servers` | 实测（配置生效） | 真实部署要不要关打洞，按 NAT 情况定；UPnP 建议关 |
| 绑物理网卡 | `[flags] bind_device = false/true`（默认 true） | `--bind-device` | 实测（true 时连 127.0.0.1 报 10049） | |
| 日志 | 不能写进 TOML | `--console-log-level warn`、`--file-log-level`、`--file-log-dir` | 实测（INFO 日志含明文密钥） | hive-et 默认用 warn，或自己过滤 |
| 检查配置 | – | `easytier-core -c <文件> --check-config` | 读源码 | 只做解析检查 |

---

## 15. 文件清单和复现方法

- `tools/lab/.gitignore`：排除 `.bin/`、`.run/`、`run/`、`*.log`、`*.pid`。
- `tools/lab/get-easytier.ps1`：下载并核对官方 v2.6.4（实测可用）。
- `tools/lab/lab-common.ps1`：公共函数（随机名/密钥、生成 TOML、启动/停止节点、调 CLI、SOCKS5 测试、检查绑定地址、脱敏）。
- `tools/lab/exp-0-smoke.ps1`：冒烟测试（实测可用）。
- `tools/lab/exp-a-credentials.ps1`：实验 a；加 `-PrivateMode` 即实验 b。第一次运行卡在 10049，已在 `lab-common.ps1` 加 `bind_device = false`，**需要重跑**。
- 实验 c、d、e、f、g、i 的脚本**没有写**。
- `docs/findings/easytier-v2.6.4-cli.md`：`easytier-core` 和 `easytier-cli` 全部子命令的 `--help` 原文。

运行方式（PowerShell）：

```powershell
powershell -ExecutionPolicy Bypass -File tools\lab\get-easytier.ps1
powershell -ExecutionPolicy Bypass -File tools\lab\exp-0-smoke.ps1
powershell -ExecutionPolicy Bypass -File tools\lab\exp-a-credentials.ps1            # 实验 a
powershell -ExecutionPolicy Bypass -File tools\lab\exp-a-credentials.ps1 -PrivateMode # 实验 b
```

注意：`tools/lab/*.ps1` 带 UTF-8 BOM —— Windows PowerShell 5.1 会把不带 BOM 的 UTF-8 当 GBK 读，中文注释会"吃掉"下一行代码（实测踩过）。
