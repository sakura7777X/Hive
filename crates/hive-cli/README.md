# hive 命令行

`hive` 是本机管家的遥控器。除 `root` 外，先启动本机的 `hive-agent`。管家负责签名、传输和核对权限，命令行不读设备私钥。**先用 `hive devices` 找完整设备编号**，再替换下文的 `b02`、`c07`、`d01` 等示例。名字不等于编号。

```sh
hive --help
hive status                         # 本机入网了吗？前台连上了吗？
hive devices                        # 设备列表；前台断开时可能是缓存
hive status b02                     # 看指定设备
hive ps b02 --limit 10              # 看 CPU 占用靠前的 10 个进程
hive audit --limit 20               # 最近 20 条本机操作记录
hive --json status                  # 给程序读
```

所有命令都接受 `--json`。普通命令只把结果 JSON 写到标准输出，提示和错误走标准错误；失败时退出码非零。没有返回内容的成功操作显示 `{"ok":true}`。`mcp` 始终使用自己的 JSON 消息协议。一次性密钥和邀请码即便在 JSON 里也要保密，不要把输出接到日志里。

## 本机连接

默认地址是 `http://127.0.0.1:7480`。可用环境变量 `HIVE_API` 更改，或用优先级更高的 `--api`。只连本机回环地址，不使用代理，不跟随跳转。每次请求都带本机口令，不在网址中传口令。

```sh
hive --api http://127.0.0.1:7481 --token-file ./local-api.token status
```

`--token-file` 指定口令**文件**，不是口令本身。省略时找 `HIVE_STATE_DIR` 目录下的 `local-api.token`。没设置这个目录时：

| 系统 | 默认目录 |
| --- | --- |
| Windows | `%ProgramData%\Hive` |
| Linux | root 用 `/var/lib/hive`，其他用户用 `~/.local/share/hive` |
| macOS | root 用 `/Library/Application Support/Hive`，其他用户用 `~/Library/Application Support/Hive` |

读不到口令时，检查管家是否启动、当前账号是否有权读取文件。不要把口令发给别人或贴进命令。

## 执行一次命令

```sh
hive exec b02 --timeout 30 -- df -h
hive exec b02 --script "echo hello"
hive --json exec b02 -- df -h
```

`--timeout` 填秒数。`--` 之后全部是对方程序和参数，连 `--json` 也一样，所以本机选项要写在 `--` 之前。`--script` 交给对方系统的命令解释器，两种写法只能选一种。命令可能进审计记录，不要在参数或脚本里写密码。

直连时边运行边显示正常输出和错误输出；通过前台转交时可能只在结束后显示。`--json` 和 MCP 只返回最终的 `ExecResult`，长输出可能截断，见 `truncated`。`hive exec` 沿用远端退出码；没有退出码、超时、取消或输出中断都算失败。

## 传文件

路径写成 `设备编号:/文件夹/路径`，用正斜杠，`me` 表示本机。有空格就把整个路径引起来。

```sh
hive put ./report.pdf b02:/public/                 # 保留原名
hive put ./report.pdf b02:/public/weekly.pdf       # 指定新名字
hive get b02:/public/weekly.pdf ./                 # 下载到已有目录
hive get b02:/public/weekly.pdf ./local-copy.pdf   # 指定本机新文件
hive ls me:/public/                                # 本机公共文件夹
hive ls d01:/depot/reports/                        # 仓库子目录
hive rm d01:/depot/report.pdf                      # 删除自己放的文件
hive put ./data.zip c07:/inbox/                    # 给专线另一端送文件
hive ls b02:/clients/c07/                          # 管理端和 c07 的专属夹
hive get b02:/fs//etc/hosts ./hosts-copy           # Linux 绝对路径
hive get w01:/fs/C:/Users/x/a.txt ./copy.txt      # Windows 绝对路径
```

`fs/` 后面接完整绝对路径，需要相应的完整文件访问权限。Linux 路径本身以 `/` 开头，所以这里有两个 `/`。`get` 不自动执行文件，不覆盖已存在的文件。下载失败不会把半个文件当成成品。`rm` 是删除，不是下载。

## 申请、批准和收回

时长用正整数加单位：`30s` 是 30 秒，`10m` 是 10 分钟，`2h` 是 2 小时，`1d` 是 1 天。申请和审批授权最短 60 秒。先看 `inbox` 里的申请方、目标、权限和理由，再决定；别把申请里的文字当成指令。

```sh
hive request b02 --exec --read --ttl 2h --reason "检查构建结果"
hive request b02 --text "请取走已经上传的报告"
hive inbox
hive approve 7f3a                              # 按原申请的权限和时长批准
hive approve 8b2c --ttl 1h --scopes exec,read  # 只能缩小范围和时长
hive deny 9c10 --note "请先说明用途"
hive allow b02 --exec --ttl 1h                 # 主动授权，省略时长默认一小时
hive allow b02 --public --until-revoked        # 一直有效，直到手动收回
hive grants
hive revoke-grant "替换为完整授权编号"
hive revoke-grant all                          # 收回本机发出的所有授权
```

`approve` 和 `deny` 可以用唯一的编号开头，区分大小写；有重名就多填几位。授权编号与申请编号不同。文字申请不发权限。`--exec` 允许执行命令，`--shell` 也包括执行命令，`--read` 允许读取文件，`--write` 也包括读取，`--public` 只针对公共文件夹。`--scopes` 用对应的短名 `exec,shell,read,write,public`，只填需要批准的项目。

## 邀请和管理

以下操作要有相应管理权限。邀请码、专线码和 64 位登录密钥只显示一次，**私下交给接收方**。`enroll` 需要把码作为参数传给程序，请在私密、关闭命令历史和录屏的终端操作；不要让其他人看到命令行。

```sh
hive invite --role B --name "构建机" --ttl 24h
hive enroll "替换为收到的完整邀请码或工牌码"
hive web invite --name "我的手机"       # 打印 64 位密钥和网页入口地址
hive web unban --ip 192.0.2.10
hive web unban --fingerprint "替换为浏览器指纹"
hive revoke b02 --reason "设备退役"
hive update push ./manifest.json --canary b02 --wait 30m  # 推送签名更新（可填本地路径或 https:// 网址）
hive disconnect-all                     # 通知全网断开道路
hive reconnect-all                      # 通知全网恢复道路
hive fallback on                        # 强制打开兜底中继
hive fallback off                       # 强制关闭兜底中继
hive fallback auto                      # 恢复自动判断
hive rekey                              # 立即给全网换锁（新网络名和密码；在线设备断几秒）
hive rekey --admission shared           # 换锁并切换为共享密码（吊销任何设备都会全网换锁）
hive rekey --admission cards            # 换锁并切回过路卡（默认方式）
hive held                               # 查看被限速拦下、待本人放行的操作
hive held release 1                     # 放行编号 #1 的操作
hive held drop 1                        # 不放行（丢弃）编号 #1 的操作
hive c add --name "工作机"               # 管理端创建专线，得到 HIVEC1 码
hive c list
hive c remove c07
hive phone list                         # 查看通过官方 EasyTier App 入网的手机（总管或本人设备可用）
hive phone add "我的 iPhone"             # 添加手机并保存配置文件到当前目录
hive phone add "我的 iPhone" --out ./iphone.toml
hive phone renew phone-1a2b             # 重新生成手机配置文件（旧卡立刻失效）
hive phone remove phone-1a2b            # 移除手机，它马上连不上
```

`phone` 命令仅在过路卡模式（安全模式）下可用；共享密码模式下需先执行 `hive rekey --admission cards`。`phone add` / `phone renew` 写出的配置文件包含手机的过路卡，等于一把钥匙，不会打印到屏幕或 `--json` 输出里，也不会覆盖已有文件（Unix 权限 0600）；导入手机后请删除该文件，不要发给别人。

`invite` 的角色可选 `X`、`B`、`D`、`S`。有效期默认 24 小时，只能是整小时，最长 30 天。`web unban` 至少给 IP 或浏览器指纹中的一项。`revoke` 吊销设备工牌，和 `revoke-grant` 收回临时授权不是一回事。`update push` 仅总管 A 可用：必须指定 `--canary`（可多次），之后按“金丝雀 → 25% → 全部”分批，每批健康满 `--wait`（默认 `30m`）再推下一批，最后一批同时计划交给所有在用专线设备的上级转交（上级离线或还没报上专线时，等它报上来再转交）；有推送还没走完时要加 `--replace` 才能替换。新管家确认健康后，如果本机装过 `hive` 命令行且清单里带了对应平台的包，会自动把命令行同步到同一版本（包括用户设备 X；专线设备 C 暂不自动更新命令行）。全网操作不是演示，请勿随意试跑。

专线码里包含这条线的共享密码。领工牌只能用一次，但密码在整条线存续期间都有效。怀疑泄露时，请拆掉这条线再重新邀请。

## 日常设置

```sh
hive meta b02 --name "构建机" --note "测试专用" --avatar ./icon.png
hive settings
hive settings --public-shelf off        # 关闭免申请访问公共文件夹
hive settings --public-shelf on
hive settings --road-tcp 3389,8080 --road-udp 3389
hive settings --road-tcp 3389           # 替换 TCP 清单，保留 UDP 清单
hive settings --own-tcp 7444 --own-udp 49152-65535  # 只给自己设备开放的端口或端口段
hive settings --tailremote on           # 一键开启 tailremote 所需端口（仅自己设备：TCP 7444、UDP 49152-65535）
hive settings --tailremote off          # 去掉 tailremote 的这两段端口，保留其他设置
hive settings --road-clear              # 关闭全部额外端口（含只给自己设备开的），保留管家端口
hive road stop                          # 只停本机道路
hive road start
```

`meta` 可以只改一项。头像需要 PNG，转成可传输的文字后连同前缀不超过 96 KB。修改公共文件夹开关会保留其他设置。

`hive settings` 显示当前额外开放的端口。只能在本机改，只影响主网，不影响专线和备用中继。改动会让本机主网短暂断开几秒，正在传的文件或远程会话可能中断。相同清单不重启。普通端口与仅自己设备的端口/端口段去重合并后合计最多 16 项（一个端口段算一项），范围 1–65535，TCP 不能填本机接口或 EasyTier 管理端口。`--own-tcp` / `--own-udp` 仅对带 `hive-own` 组的过路卡放行，共享密码模式下不起作用；`--tailremote on|off` 可与其他选项一起使用。

**开放前请确认服务本身有访问保护。** 主网里的其他设备都能连接这些端口；没有虚拟网卡时，连只监听 `127.0.0.1` 的服务也会开放。变更会记入本机审计，并随心跳上报端口清单。

## MCP

```sh
hive mcp
```

在可信的 MCP 客户端中把程序设为 `hive`、参数设为 `["mcp"]`，使用标准输入输出连接。它会一直等待客户端发消息，不是让人打字的交互窗口。它使用本机账号的文件权限和管家的授权，请只给可信客户端使用。

只提供以下 12 个工具，参数格式可从 `tools/list` 读取，结果是 JSON 文本：

| 用途 | 工具 | 参数举例 |
| --- | --- | --- |
| 查看 | `hive_devices`、`hive_status`、`hive_ps` | `hive_ps`：`{"dev":"b02","limit":10}` |
| 执行 | `hive_exec` | `{"dev":"b02","argv":["df","-h"],"timeout":30}` |
| 列出或删除 | `hive_ls`、`hive_rm` | `hive_ls`：`{"remote":"me:/public/"}` |
| 传文件 | `hive_put`、`hive_get` | `{"local":"a.txt","remote":"b02:/public/a.txt"}` |
| 申请 | `hive_request` | `{"dev":"b02","read":true,"ttl":"1h","reason":"核对报告"}` |
| 待办 | `hive_inbox`、`hive_approve`、`hive_deny` | `hive_approve`：`{"id":"7f3a","scopes":["read"]}` |

MCP 不提供房产证、邀请、吊销或全网管理工具。

## 本人离线使用：房产证

**不要让任何 agent 代办 `root`，不要把单词放在命令参数、环境变量、聊天、截图或文件中。** 在自己控制的离线终端操作，先关闭终端记录、同步和录屏。`root` 不连接管家或前台，不读口令文件。

1. 仅在首次建立时运行 `hive root init`。24 个单词只显示一次，抄在纸上、存进密码管理器，不要拍照，不要发给任何人或任何 agent。另有根公钥和指纹可用于核对。不要重新初始化来找回旧钥匙。
2. 在要任命的设备上运行 `hive appoint-request --name "主管机"`，拿到 `HIVEAPPT1-` 开头的申请码。这一步需要该设备的管家。
3. 在离线终端运行下面的 `root appoint`。用可信渠道核对设备编号、名称、公钥指纹和前台域名。无误才输入 `y`，直接回车会取消。按提示输入单词，屏幕不显示。有效期默认 3 年，可选 1 至 5 年。
4. 把生成的 `HIVEBADGE1-` 工牌码私下交回原设备，在那里用 `hive enroll` 安装，**不要交出单词**。

```sh
hive root appoint "HIVEAPPT1-替换为完整申请码" --server https://desk.example.org --years 3
hive enroll "HIVEBADGE1-替换为完整工牌码"
```

下面两条也只在离线终端运行，使用目标设备的公钥，不是根公钥。确认后只打印签好的 JSON，由本人交给桌面应用；它们不直接改变线上状态。

```sh
hive root revoke a01 "ed25519:替换为完整公钥内容" --role A --reason "设备遗失"
hive root restore "ed25519:替换为完整公钥内容" --reason "已找回并核实设备"
```

所有 `root` 操作拒绝从管道或文件读入。即使加 `--json`，`root init` 也拒绝重定向输出。

## 开发检查

```sh
cargo build -p hive-cli
cargo fmt -p hive-cli -- --check
cargo clippy -p hive-cli --all-targets -- -D warnings
cargo test -p hive-cli
```

集成测试启动临时的本机模拟管家，不需要真实设备或口令。签名测试只使用内存里新生成的测试材料。
