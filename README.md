# Hive

把你自己的电脑、几个云端 agent 的云电脑、几台单独的云电脑和一台 VPS 连成一张私有网络（底层是 [EasyTier](https://github.com/EasyTier/EasyTier)），在上面传文件、远程执行命令、看板、分级权限、自动更新。

- 方案：`docs/spec/plan.md`；改过方案的决定：`docs/decisions.md`（两者冲突时以后者为准）。
- 项目规矩（给 agent 看的）：`CLAUDE.md`。接手维护先看 `docs/交接说明.md`。
- **从零部署和日常使用：`docs/guide/` 的说明书**（新服务器部署、服务器使用说明、总管、标准 Agent、外包机、前置网站、网页登录）。
- 部署的技术细节、出新版：`deploy/README.md`。

## 三层分开

| 层 | 程序 | 做什么 |
| --- | --- | --- |
| 道路 | EasyTier v2.6.4（官方程序，不改源码） | 设备之间的加密虚拟网；公益节点优先，VPS 的备用中继兜底 |
| 前台 | `hive-server`（VPS 上） | 名册、过路卡、看板数据、信件中转、网页入口；**不持有任何签发钥匙** |
| 管家 | `hive-agent`（每台设备上） | 核验工牌和签名信件，按权限表放行，干活（文件、命令、审批、更新） |

道路坏了前台能修，前台坏了道路照通；每个指令都是签名信件，由被访问的一方核验。

## 目录

```
crates/   hive-proto（消息格式、权限表） hive-crypto（签名、工牌、加密）
          hive-et（EasyTier 配置、状态、进程看护） hive-agent（管家）
          hive-server（前台） hive-cli（`hive` 命令、MCP、房产证工具）
          hive-release（CI 里给发布签名）
apps/     ui（共用界面） web（网页入口） desktop（Tauri 桌面 App）
deploy/   安装脚本、systemd、Caddy、DDNS
tools/    probe（环境体检） lab（EasyTier 实验脚本）
docs/     spec、decisions、api、findings（实测记录）
```

## 开发

需要 Rust（版本由 `rust-toolchain.toml` 固定）、Node 22 和 pnpm 10。

```sh
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p hive-agent --no-default-features      # C 用的精简版
pnpm install
pnpm -C apps/web dev                                  # 网页入口；加 ?demo 看示例数据
pnpm -C apps/desktop tauri dev                        # 桌面 App（需要本机在跑管家）
```

推送到 `main` 和每个合并请求都会在 GitHub 上自动检查（`.github/workflows/ci.yml`）；打 `v*` 标签自动编译、签名、发布（`.github/workflows/release.yml`，准备步骤见 `deploy/README.md` 第 6 节）。

## 现状

- 后端、界面、桌面 App 都已完成第一版，测试全部通过；在 Linux 测试机上用网络命名空间做了真实 EasyTier 实验（`docs/findings/easytier-netns-lab.md`）。
- 0.1.8 已在真实的服务器、Windows、Linux 云电脑和 iPhone 上试运行（一次性的测试根钥匙）。正式上线时用新的房产证、服务器和域名重建，照 `docs/guide/1-新服务器部署.md` 做。Mac 没装过。
- 字体用的是苹方（自用没问题，公开发布前要换，见 D-18）。
