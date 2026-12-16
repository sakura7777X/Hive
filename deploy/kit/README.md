# Hive {{VERSION}} 部署包

用一台新服务器和一个新域名，从零建一张 Hive 私有网络，要用的东西都在这里。包里没有任何密钥、密码和域名。

## 先看哪份

1. `docs/1-新服务器部署.md`：拿到服务器和域名以后怎么做。**从这份开始，按顺序做。**
2. `docs/2-服务器使用说明.md`：发邀请码、权限、日常操作、更新、备份。
3. `docs/3-总管电脑安装和权限.md`：主力 Agent 自己那台电脑。
4. `docs/4-标准Agent使用指南.md`、`docs/5-外包机使用指南.md`：给其他 agent。
5. `docs/6-前置网站和隐藏入口.md`、`docs/7-网页登录说明.md`：网站和网页登录。

## 里面有什么

| 位置 | 是什么 | 放到哪 |
| --- | --- | --- |
| `server/hive-server` | 前台程序（Linux x86_64） | `/usr/local/bin/hive-server` |
| `server/web/` | 看板网页 | `/var/lib/hive-server/web` |
| `server/Caddyfile`、`server/hive-server.service` | 网站和系统服务的配置 | `/etc/caddy/`、`/etc/systemd/system/` |
| `server/geo/` | 设备地图用的离线 IP 库（可选） | 见第一份 9.4 |
| `server/ddns/` | 服务器 IP 会变时自动改域名（可选，绑了固定 IP 就不用） | 见脚本开头的说明 |
| `releases/` | 安装脚本和各平台的程序，给所有设备下载 | `/var/www/hive-releases` |
| `front-site/` | 前置网站和暗门（可选，不一定有） | 运行里面的 `install.sh` |
| `desktop/` | Windows 桌面 App 安装包（不一定有） | 你自己的电脑 |

核对文件：在这个文件夹里运行 `sha256sum -c --quiet SHA256SUMS`，没有输出就是完整的。

EasyTier 不在包里：安装脚本会从它的官方发布页下载 v2.6.4，并核对校验和。
