# 合并前复查

没有改 `hive-proto`、`hive-crypto`、`hive-et` 或工作区依赖表。没有引入工作区以外的
直接依赖。`rusqlite` 额外启用了 `fallible_uint`，以便将协议中的无符号数安全转换到 SQLite。
`rustls` 0.23 的 ring 默认提供器已有弃用提示，按任务要求仍用 ring，仅在安装该提供器的语句上允许此提示。

## 需要和客户端确认的协议约定

1. **浏览器文件**：`ServerFrame::Deliver` 和 `DeviceFrame::Reply` 没有携带文件字节的字段。
   保留原 JSON。上传紧跟 `Deliver` 发送一条 WebSocket 二进制消息，前 8 字节是大端
   `relay_id`，余下为文件；下载由设备先发同样的二进制消息，再发签名 `Reply`，
   成功时 `result.sha256` 必须覆盖文件。上传校验 `PutParams.size`、`sha256`、
   `offset == 0` 和 `Envelope.body_sha256`。临时投递使用最高位为 1 的 `u64`，
   不进入持久信箱。建议在共享协议中正式定义二进制帧、顺序及大小上限。
2. **根解封**：根不是合法的 `DeviceId`，设备接口表仅列 A。普通 A 仍发
   `web.unban(WebUnbanParams)`。根恢复路径用原生 X 管家发往 `server` 的同一动作，
   `params` 为根签名的 `Signed<Envelope>`；内层 `params` 为 `WebUnbanParams`，
   其余版本、编号、发件人、收件人、动作、时间必须与外层一致。不能用普通 X 签名、
   浏览器身份或复用旧根签名替代。建议为离线根恢复定义独立签名类型和正式客户端入口。
3. **转发与审批**：`open_letter` 没有跳过收件人校验的模式，所以转交时以实际目标
   `Me::Device` 打开；设备仍须重新核验并执行策略。`request.submit`、`request.decide`、
   `grant.deliver` 接受直接的签名对象，或 `request`、`approval`、`grant` 单字段包装。
   前台不知道未经过它的授权、撤回或设备本地公共夹开关，界面能力不是授权依据。
4. **分批更新**：清单哈希取 `Signed<ReleaseManifest>::payload_bytes()`。显式 C 目标经
   已报专线的 B 转发，百分比只从剩余主网设备按 ID 取整向上。现有 `Rollout` 帧只携带
   完整签名计划和清单，没有本次阶段号、具体收件人或 C 转交确认。建议补齐这些字段；
   目前 B 需要依据计划自行识别其 C。前台以新版本心跳持续在线为健康依据，不代替本机自检。
5. **边界和运维**：设备信箱每个收件人最多 200 封有效信件；离线发件人的答复没有独立
   持久队列。前台只接收签过名的恢复，不能让已撤销设备自行重连解封。先通过其他有效设备
   代交恢复。入口由 TOML 随机路径保护，不能代替登录；部署时不要开启含 URL 的访问日志。
   单机离线测试没有验证真实道路、实际客户端、代理和 Linux 服务配置，合并前需复查权限与网络。

## 检查结果

Rust 1.100.1 下，格式检查、15 项测试和 `hive-server` 本身的严格 Clippy（`--no-deps`）通过。
原样运行 `cargo clippy -p hive-server --all-targets -- -D warnings` 会在本地依赖中失败：
`hive-crypto/src/letter.rs:59,219`、`hive-et/src/config.rs:210` 和
`hive-et/src/status.rs:62` 各有一处 `clippy::collapsible_if`。请由对应模块维护者合并这些嵌套
条件，再跑完整命令；本分支未放宽依赖的检查规则。
