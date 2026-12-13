# 合并前复查

只改前台；`hive-agent` 仅加入开发依赖，`Cargo.lock` 对应增加一行。没有改管家、协议、
加密、道路模块或工作区依赖表。`tests/e2e_agent.rs` 通过正式启动入口和管家公开接口完成
任命、邀请、发信、密封文件往返、授权前拒绝、批准后执行和吊销，无需修改其他模块。

## 真实管家仍需处理

1. **本机看板代理丢前缀（实测）**：A 连上前台后，用临时本机身份经
   `hive_agent::local_api::router` GET `/ui/v1/summary` 返回 404；直接用
   `a.desk.ui_query("/ui/v1/summary")` 返回 200。`local_api.rs` 的 `router` 用
   `.nest("/ui/v1", ui)`，Axum 进入内层时去掉前缀，`desk_proxy` 却用 `req.uri()`。
   建议管家用 `OriginalUri` 的 `path_and_query()`。前台不能接受无前缀的路径；
   端到端测试直接使用 `DeskLink`，不代表桌面 HTTP 代理已通过。
2. **大文件（代码核对，未实测最大文件全链路）**：`desk.rs` 使用 `connect_async`，
   tungstenite 0.30 默认接收上限为单帧 16 MiB、单消息 64 MiB。50 MiB 标准 Base64
   已约 66.7 MiB，另有 JSON 开销。建议管家用 `connect_async_with_config` 对齐两项限制。
   此外 `ops.rs` 和 `dispatch.rs` 按明文大小预检，但设备间 `body_b64` 解码后是
   `SealedFile` JSON（内部密文又经过编码），可能超过前台 50 MiB 硬上限。建议在密封序列化
   后再次预检。浏览器下载收到的签名结果目前只有 `size`，前台校验长度，若带 `sha256`
   也会核验；仅有大小不能独立证明内容未改动。
3. **订阅生命周期**：`local_api.rs::events` 打开时发送 `UiSubscribe { on: true }`，
   未见最后一个本机订阅结束时发送 `off` 或重连时重新订阅。前台按连接处理开关。

## 保留约定和边界

1. **根解封**：根不是合法的 `DeviceId`，设备接口表仅列 A。普通 A 仍发
   `web.unban(WebUnbanParams)`。根恢复路径用原生 X 管家发往 `server` 的同一动作，
   `params` 为根签名的 `Signed<Envelope>`；内层 `params` 为 `WebUnbanParams`，
   其余版本、编号、发件人、收件人、动作、时间必须与外层一致。不能用普通 X 签名、
   浏览器身份或复用旧根签名替代。建议为离线根恢复定义独立签名类型和正式客户端入口。
2. **转发与审批**：设备仍须重新核验并执行策略。前台可以从经手的签名授权同步对应审批，
   但不知道未经过它的本机决定、授权、撤回或公共夹开关，界面能力不是授权依据。
3. **分批更新**：清单哈希取 `Signed<ReleaseManifest>::payload_bytes()`。显式 C 目标经
   已报专线的 B 转发，百分比只从剩余主网设备按 ID 取整向上。现有 `Rollout` 帧只携带
   完整签名计划和清单，没有本次阶段号、具体收件人或 C 转交确认。建议补齐这些字段；
   目前 B 需要依据计划自行识别其 C。前台以新版本心跳持续在线为健康依据，不代替本机自检。
4. **边界和运维**：设备信箱每个收件人最多 200 封有效信件；离线发件人的答复没有独立
   持久队列。前台只接收签过名的恢复，不能让已撤销设备自行重连解封。先通过其他有效设备
   代交恢复。入口由 TOML 随机路径保护，不能代替登录；部署时不要开启含 URL 的访问日志。
   本机测试没有验证真实道路、代理和 Linux 服务配置，合并前需复查权限与网络。

## 检查结果

Windows 本机：`cargo test -p hive-server` 通过 20 项单元测试和 1 项真实管家端到端测试。
`cargo clippy -p hive-server --all-targets -- -D warnings` 通过，Cargo 另提示工作区的
`rmcp` 尚未使用。已运行 `cargo fmt --all`，未保留其对 `hive-agent/src/local_api.rs`
的缩进调整；`cargo fmt -p hive-server -- --check` 通过。
