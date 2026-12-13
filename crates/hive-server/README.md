# hive-server

Hive 的前台。只在本机提供 HTTP 和 WebSocket，公网 TLS 交给 Caddy。
前台有道路管理权限，**没有**根、设备或发布签名私钥。签发工牌的是 A，不是这项服务。

## 初始化和运行

以下是 Linux 上的示例，假设已准备好独立的 `hive-server` 用户、仅该用户可读写的
`/var/lib/hive-server` 目录和程序。`HIVE_ROOT_PUBLIC` 是已有的 `ed25519:` **公钥**，
不要填写私钥或助记词。开发构建用 `cargo build -p hive-server`。

```sh
DATA=/var/lib/hive-server
CONFIG="$DATA/hive-server.toml"
hive-server init --data-dir "$DATA" --public-url https://hive.example.com --root-pubkey "$HIVE_ROOT_PUBLIC"
hive-server check --config "$CONFIG"
hive-server serve --config "$CONFIG"
```

`init` 创建配置和 `hive.db`，拒绝覆盖其中任意一个。先编辑配置再启动，尤其是
`road.peers` 和 `road.cli_bin`。现有根签名的 A 可以直接握手。先让 S 的管家拿到
主网配置并启动 EasyTier，再注册需要过路卡的设备。前台只通过 `hive-et` 调用 CLI，
不会替管家启动、重启或安装 EasyTier。只运行一个 `serve` 实例。

- 设备端使用 `/api/v1`。把自托管的网页构建产物放进 `web.web_root`，首页是
  `index.html`，资源链接使用相对路径。入口是 `/_p/<entry_token>/`，浏览器 API
  在同一前缀下的 `ui/v1/`，不能从域名根目录调用。不要记录请求路径、查询串、Cookie 或请求体。
- `deploy/caddy/Caddyfile` 读取 `HIVE_DOMAIN`（仅域名），使用 Caddy 自动 HTTPS、
  原生 WebSocket 代理，并覆盖 `X-Forwarded-For`。域名须指向 VPS，证书验证需能从公网到达。
  前台根据最后一段转发地址做限流，只允许可信的本机代理访问此端口。
- `deploy/systemd/hive-server.service` 使用 `/usr/local/bin/hive-server`、
  `/var/lib/hive-server`，可选环境文件 `/etc/hive-server.env`。数据目录改变时也要改
  `ReadWritePaths`、工作目录和启动参数。不要让 Web 根目录包含配置、备份或数据库。

## 配置参考

启动时读取 TOML，改动后需要重启。可选项不用时省略。

| 字段 | 含义或默认值 |
| --- | --- |
| `listen` | `127.0.0.1:8080`，只接受回环地址 |
| `public_url` | HTTPS 站点地址，也是浏览器 Origin 校验依据 |
| `root_pubkey` | 根公钥，`ed25519:` 格式 |
| `data_dir` | 数据目录，初始化时转成绝对路径 |
| `update_pubkey` | 可选的独立发布公钥；没有它不启动更新计划 |
| `web.entry_token` | 初始化随机生成的 32 位字母数字入口，不是登录凭证 |
| `web.web_root` | 默认 `<data_dir>/web`，只放静态资产 |
| `road.cli_bin` | `/usr/local/bin/easytier-cli`，Windows 需要改成实际的可执行文件路径 |
| `road.rpc_portal` / `road.instance` | `127.0.0.1:15888` / `main` |
| `road.main_subnet` | `10.88.0.0/24`，首个主机地址留给 S；不要直接改已有网络的网段 |
| `road.member_listeners` | `["tcp://0.0.0.0:11010", "udp://0.0.0.0:11010"]` |
| `road.vps_listeners` | 上述两项加 `wss://0.0.0.0:11012` |
| `road.peers` | 默认空数组，每项 `{ uri = "...", public_key = "..." }`，公钥可选。所有主网设备共用 |
| `telegram.bot_token_env` / `telegram.chat_id` | 可选整组；前者是环境变量名，后者用字符串。只推送告警标题，不提供操作按钮 |

## 备份与检查

```sh
hive-server backup --config "$CONFIG" --out "$DATA/manual-backup.db"
hive-server check --config "$CONFIG"
```

`VACUUM INTO` 可以在服务运行时用，手工输出路径必须不存在。后台在启动及每小时检查
当天的 UTC 备份，保留最新 14 份 `<data_dir>/backups/hive-YYYYMMDD.db`。
数据库和备份含道路密钥、过路卡及登录校验数据，未做整库加密；Unix 文件按 `0600` 创建，
Windows 需另设专用目录 ACL。备份不要放进仓库，也不要和 Web 静态文件混放。
`check` 检查 SQLite 完整性、审计序号、哈希链和末尾记录，成功返回 0，失败返回 1。
这能发现误改和缺行，不能防止持有整库写权限的人重算整条链和末尾记录。

## 实现范围

- 邀请、待签队列、工牌续签、在线名册、主网地址和过路卡续期；新卡应用或满一小时后注销旧卡。
  首次握手核验通过的主网管家也会登记并领取配置，包括根直接任命的 A。名册带工牌里的文件加密公钥。
- 设备挑战握手、连接替换、离线信箱、签名答复、申请抄送、授权可见性；吊销、暂缓、放行和根签名恢复。
  目标本地批准后，前台收到对应的签名授权时同步更新待办。
- 设备和 C 转交心跳、状态灯、24 小时原始指标和 30 天五分钟平均值、自动兜底和精确专线白名单。
- 浏览器首次绑定、P-256 挑战和 Argon2id PIN、封禁/解封、12 小时会话、看板查询、SSE 和签名信件。
- 最近 500 条通知、可选 Telegram、双签名检查和按心跳分批更新。审计记录业务操作，不写入 PIN、命令参数、文件内容或原始签名请求；指标和临时挑战不逐条进审计。

## 设备 WebSocket

- 文件只走 JSON 的 `body_b64`（标准 Base64，带填充）。`files.put` 随 `send` → `deliver`，
  `files.get` 随 `reply` → `deliver_reply`。前台按解码后的字节数限 50 MiB，设备间传的是
  密封包，不是原文件。浏览器仍用 multipart 上传、附件下载；前台与管家之间转交的是明文的
  Base64，公网必须走 TLS。上传校验签名中的大小、哈希和零偏移；下载核对签名答复中的大小或哈希。
  文件内容不入库；设备上传断线后可在有效期内补投，确认、吊销或过期即释放，前台重启后需重新发送。
  浏览器只等在线目标，最多 30 秒，不支持断点续传。
- `ui_query` 只接收 `/ui/v1/` 下的看板 GET 路径，可带查询串。登录、事件流、发信、上传、
  下载路径返回 404。`ui_subscribe` 开关实时推送。浏览器和桌面共用查询及事件逻辑，按实际查看者
  计算能力、待办和计数，不能靠请求参数改身份。
- `to: "*"` 目前只允许 A 签名的一键断开或恢复，排除自己、已吊销设备、浏览器和 C。
  前台写审计、通知主人，返回一次 `desk_reply`：`delivered` 是交给在线连接的数量，
  `queued` 是等待重连的数量，不代表实际执行成功。各设备的签名回信只用于确认，不回传给 A。

**边界**：不包含网页前端、签发工具、客户端、更新安装或本机回滚；没有自动换主网密钥的入口、
备份异地加密上传或 Telegram 保证送达。真实管家的本机看板代理、大文件上限、根解封及 C 更新
见 `NOTES-for-review.md`。尚未与真实 EasyTier、Caddy、systemd 或 Telegram 联调。

## 离线验证

```sh
cargo fmt -p hive-server -- --check
cargo test -p hive-server
cargo test -p hive-server --test e2e_agent
cargo clippy -p hive-server --all-targets -- -D warnings
```

测试使用临时 SQLite、`MockRoadAdmin`、真实签名、进程内 HTTP 路由和本机随机端口 WebSocket，
不依赖真实组网。覆盖：

1. 注册、重连重发、错误证明和伪造链；握手拒绝、C 隔离及专线白名单。
2. 离线投递、过期清理、文件大小边界、签名答复和广播计数；吊销、第四次暂缓、X 放行和根恢复。
3. 桌面只读路由、订阅、能力和待办隔离；C 心跳双重核验；发布签名与试点门槛。
4. 隐藏入口及响应头；浏览器审批、签名上传下载、3/5 封禁与 A 解封；根复签及重放拒绝。
5. 兜底计时与退避；凭证交接；指标汇总与清理；备份、重复初始化、篡改和删尾检测。
6. `tests/e2e_agent.rs` 在同一个进程启动前台和两个真实管家。测试根任命 A，A 自动签发 B；
   关闭两端道路后查询状态和进程、密封文件往返、验证未授权执行被拒、申请和批准后执行
   `echo hi`，最后吊销 B 并验证无法再发信。状态目录、测试钥匙和端口均临时生成。
