# EasyTier v2.6.4 命令行帮助原文（Windows x86_64）

- 来源：官方发布包 `easytier-windows-x86_64-v2.6.4.zip`（GitHub Release v2.6.4，SHA-256 `27af91e270e554709b048bd32327fefd2dfce5062ae1e8701af7550c6f525f84`），由 `tools/lab/get-easytier.ps1` 下载并核对。
- 版本：`easytier-core 2.6.4-8428a89d`，`easytier-cli 2.6.4-8428a89d`。
- 采集方式：在 Git Bash 里直接运行 `easytier-core.exe --help`、`easytier-cli.exe <子命令...> --help`，原样保存（下面的代码块未做任何修改）。
- 注意：帮助文字的语言跟随操作系统区域设置（源码 `sys_locale::get_locale()`），这台机器是中文 Windows，所以 `easytier-core --help` 的说明是中文；设置 `LANG`/`LC_ALL` 在 Windows 上不起作用。参数名、取值、环境变量名与语言无关，可以照抄。
- 本文件只放原文；哪些参数和官方文档对不上、实测结果是什么，见 `easytier-lab.md`。

## 一眼要看的几处（对 hive-et 有影响）

- `easytier-core --help` 里**没有** `--disable-relay-data`：`disable_relay_data` 只能写在配置文件 `[flags]` 里（源码 `FlagsInConfig`），运行中修改只有 RPC `PatchConfig` 能做，`easytier-cli` 没有对应命令。
- `--socks5 <端口>` 在源码里写死成 `socks5://0.0.0.0:<端口>`（所有网卡）；要只给本机用，必须改用配置文件键 `socks5_proxy = "socks5://127.0.0.1:<端口>"`。
- 不写 `-l/--listeners` 也不写 `--no-listener` 时，默认监听 `11010`（即 0.0.0.0 上的 tcp/udp 11010、ws 11011、wss 11012 等）。
- `credential generate` 的有效期参数叫 `--ttl`（秒，必填）；`--reusable` 默认 `true`（同一张凭证可被多台设备同时使用）。
- 每个参数都有对应环境变量（`[env: ET_...]`），例如 `ET_NETWORK_SECRET`、`ET_CREDENTIAL`；密钥用环境变量传，比写在命令行里少暴露一层。

## easytier-core --help

```text
A full meshed p2p VPN, connecting all your devices in one network with one command.

Usage: easytier-core.exe [OPTIONS]

Options:
  -w, --config-server <CONFIG_SERVER>
          配置服务器地址。允许格式：
          完整URL：--config-server udp://127.0.0.1:22020/admin，udp可以根据配置服务器替换为
          tcp，ws，wss(配置服务器ws被代理为wss时)
          仅用户名：--config-server admin，将使用官方的服务器
           [env: ET_CONFIG_SERVER=]
      --machine-id <MACHINE_ID>
          Web 配置服务器通过 machine id
          来识别机器，用于断线重连后的配置恢复，需要保证唯一且固定不变。默认从本地持久化状态读取；首次启动时可能基于系统信息迁移或生成，之后保持固定不变。
           [env: ET_MACHINE_ID=]
  -c, --config-file <CONFIG_FILE>...
          配置文件路径，注意：命令行中的配置的选项会覆盖配置文件中的选项 [env: ET_CONFIG_FILE=]
      --config-dir <CONFIG_DIR>
          加载目录中的所有 .toml 文件以启动网络实例，并将下发的配置保存在此目录中。 [env:
          ET_CONFIG_DIR=]
      --network-name <NETWORK_NAME>
          用于标识此VPN网络的网络名称 [env: ET_NETWORK_NAME=]
      --network-secret <NETWORK_SECRET>
          网络密钥，用于验证此节点属于VPN网络 [env: ET_NETWORK_SECRET=]
  -i, --ipv4 <IPV4>
          此VPN节点的IPv4地址，如果为空，则此节点将仅转发数据包，不会创建TUN设备 [env: ET_IPV4=]
      --ipv6 <IPV6>
          此VPN节点的IPv6地址，可与IPv4一起使用以进行双栈操作 [env: ET_IPV6=]
      --ipv6-public-addr-provider [<IPV6_PUBLIC_ADDR_PROVIDER>]
          将此节点的公网 IPv6 子网共享给其他节点，使它们也能获得公网 IPv6 地址（仅 Linux 支持）
          [env: ET_IPV6_PUBLIC_ADDR_PROVIDER=] [possible values: true, false]
      --ipv6-public-addr-auto [<IPV6_PUBLIC_ADDR_AUTO>]
          自动从共享了 IPv6 子网的对等节点获取一个公网 IPv6 地址 [env: ET_IPV6_PUBLIC_ADDR_AUTO=]
          [possible values: true, false]
      --ipv6-public-addr-prefix <IPV6_PUBLIC_ADDR_PREFIX>
          手动指定要共享的公网 IPv6 子网，不自动从系统路由检测 [env: ET_IPV6_PUBLIC_ADDR_PREFIX=]
  -d, --dhcp [<DHCP>]
          由Easytier自动确定并设置IP地址，默认从10.0.0.1开始。警告：在使用DHCP时，如果网络中出现IP冲突，IP将自动更改。
          [env: ET_DHCP=] [possible values: true, false]
  -p, --peers [<PEERS>...]
          最初要连接的对等节点 [env: ET_PEERS=]
  -e, --external-node <EXTERNAL_NODE>
          使用公共共享节点来发现对等节点 [env: ET_EXTERNAL_NODE=]
  -n, --proxy-networks <PROXY_NETWORKS>
          将本地网络导出到VPN中的其他对等节点，例如：10.0.0.0/24。
          还支持将代理网络映射到其他CIDR，例如：10.0.0.0/24->192.168.0.0/24
          其他对等节点可以通过 IP 192.168.0.1 来访问 10.0.0.1
           [env: ET_PROXY_NETWORKS=]
  -l, --listeners [<LISTENERS>...]
          监听器用于接受连接，允许以下格式：
          端口号：<11010>，意味着tcp/udp将在11010端口监听，ws/wss将在11010和11011端口监听，wg将在11011端口监听。
          url：<tcp://0.0.0.0:11010>，其中tcp可以是tcp、udp、ring、wg、ws、wss、quic、faketcp协议。
          协议和端口对：<proto:port>，例如wg:11011，表示使用WireGuard协议在11011端口监听。URL 和
          协议端口对 可以多次出现。
           [env: ET_LISTENERS=]
      --mapped-listeners [<MAPPED_LISTENERS>...]
          手动指定监听器的公网地址，其他节点可以使用该地址连接到本节点。例如：tcp://123.123.123.123:11223，可以指定多个。
          [env: ET_MAPPED_LISTENERS=]
      --no-listener
          不监听任何端口，只连接到对等节点 [env: ET_NO_LISTENER=]
      --hostname <HOSTNAME>
          用于标识此设备的主机名 [env: ET_HOSTNAME=]
  -m, --instance-name <INSTANCE_NAME>
          实例名称，用于在同一台机器上标识此VPN节点 [env: ET_INSTANCE_NAME=]
      --vpn-portal <VPN_PORTAL>
          定义VPN门户的URL，允许其他VPN客户端连接。示例：wg://0.0.0.0:11010/10.14.14.0/24，表示VPN门户是监听在vpn.example.com:11010的wireguard服务器，VPN客户端在10.14.14.0/24网络中
          [env: ET_VPN_PORTAL=]
      --default-protocol <DEFAULT_PROTOCOL>
          连接到对等节点时使用的默认协议 [env: ET_DEFAULT_PROTOCOL=]
  -u, --disable-encryption [<DISABLE_ENCRYPTION>]
          禁用对等节点通信的加密，默认为false，必须与对等节点相同 [env: ET_DISABLE_ENCRYPTION=]
          [possible values: true, false]
      --encryption-algorithm <ENCRYPTION_ALGORITHM>
          要使用的加密算法，支持：''（默认aes-gcm）、'xor'、'chacha20'、'aes-gcm'、'aes-gcm-256'、'openssl-aes128-gcm'、'openssl-aes256-gcm'、'openssl-chacha20'
          [env: ET_ENCRYPTION_ALGORITHM=] [possible values: xor, aes-gcm, aes-256-gcm, chacha20]
      --multi-thread [<MULTI_THREAD>]
          使用多线程运行时，默认为单线程 [env: ET_MULTI_THREAD=] [possible values: true, false]
      --multi-thread-count <MULTI_THREAD_COUNT>
          使用的线程数，默认为2，仅在多线程模式下有效。取值必须大于2 [env: ET_MULTI_THREAD_COUNT=]
      --disable-ipv6 [<DISABLE_IPV6>]
          不使用IPv6 [env: ET_DISABLE_IPV6=] [possible values: true, false]
      --dev-name <DEV_NAME>
          可选的TUN接口名称 [env: ET_DEV_NAME=]
      --mtu <MTU>
          TUN设备的MTU，默认为非加密时为1380，加密时为1360 [env: ET_MTU=]
      --latency-first [<LATENCY_FIRST>]
          延迟优先模式，将尝试使用最低延迟路径转发流量，默认使用最短路径 [env: ET_LATENCY_FIRST=]
          [possible values: true, false]
      --exit-nodes [<EXIT_NODES>...]
          转发所有流量的出口节点，虚拟IPv4地址，优先级由列表顺序决定 [env: ET_EXIT_NODES=]
      --enable-exit-node [<ENABLE_EXIT_NODE>]
          允许此节点成为出口节点 [env: ET_ENABLE_EXIT_NODE=] [possible values: true, false]
      --proxy-forward-by-system [<PROXY_FORWARD_BY_SYSTEM>]
          通过系统内核转发子网代理数据包，禁用内置NAT [env: ET_PROXY_FORWARD_BY_SYSTEM=] [possible
          values: true, false]
      --no-tun [<NO_TUN>]
          不创建TUN设备，可以使用子网代理访问节点 [env: ET_NO_TUN=] [possible values: true, false]
      --use-smoltcp [<USE_SMOLTCP>]
          为子网代理和 KCP 代理启用smoltcp堆栈 [env: ET_USE_SMOLTCP=] [possible values: true, false]
      --manual-routes [<MANUAL_ROUTES>...]
          手动分配路由CIDR，将禁用子网代理和从对等节点传播的wireguard路由。例如：192.168.0.0/16
          [env: ET_MANUAL_ROUTES=]
      --relay-network-whitelist [<RELAY_NETWORK_WHITELIST>...]
          仅转发白名单网络的流量，支持通配符字符串。多个网络名称间可以使用英文空格间隔。
          如果本地网络（使用 network_name
          分配）不在白名单中，如果没有其他路由路径可用，流量仍然可以转发。
          如果该参数为空，则禁用转发。默认允许所有网络。
          例如：'*'（所有网络），'def*'（以def为前缀的网络），'net1 net2'（只允许net1和net2）"
           [env: ET_RELAY_NETWORK_WHITELIST=]
      --p2p-only [<P2P_ONLY>]
          仅与已经建立P2P连接的对等节点通信 [env: ET_P2P_ONLY=] [possible values: true, false]
      --lazy-p2p [<LAZY_P2P>]
          仅在实际流量需要某个对等节点时才尝试建立P2P；被标记为 need-p2p 的节点仍会主动建立连接
          [env: ET_LAZY_P2P=] [possible values: true, false]
      --disable-p2p [<DISABLE_P2P>]
          禁用普通自动P2P；仍会与标记为 need-p2p
          的节点建立P2P连接，其他节点不应主动与当前节点建立P2P [env: ET_DISABLE_P2P=] [possible
          values: true, false]
      --disable-udp-hole-punching [<DISABLE_UDP_HOLE_PUNCHING>]
          禁用UDP打洞功能 [env: ET_DISABLE_UDP_HOLE_PUNCHING=] [possible values: true, false]
      --disable-tcp-hole-punching [<DISABLE_TCP_HOLE_PUNCHING>]
          禁用TCP打洞功能 [env: ET_DISABLE_TCP_HOLE_PUNCHING=] [possible values: true, false]
      --disable-sym-hole-punching [<DISABLE_SYM_HOLE_PUNCHING>]
          如果为true，则禁用基于生日攻击的对称NAT (NAT4) UDP 打洞功能，该打洞方式可能会被运营商封锁
          [env: ET_DISABLE_SYM_HOLE_PUNCHING=] [possible values: true, false]
      --disable-upnp [<DISABLE_UPNP>]
          禁用符合条件监听器的运行时 UPnP/NAT-PMP 端口映射；自动端口映射默认开启 [env:
          ET_DISABLE_UPNP=] [possible values: true, false]
      --enable-udp-broadcast-relay [<ENABLE_UDP_BROADCAST_RELAY>]
          仅 Windows：捕获物理网卡上的本机 UDP 广播包并转发给 EasyTier
          对等节点，帮助局域网游戏发现房间。需要管理员权限。 [env: ET_ENABLE_UDP_BROADCAST_RELAY=]
          [possible values: true, false]
      --relay-all-peer-rpc [<RELAY_ALL_PEER_RPC>]
          转发所有对等节点的RPC数据包，即使对等节点不在转发网络白名单中。这可以帮助白名单外网络中的对等节点建立P2P连接。
          [env: ET_RELAY_ALL_PEER_RPC=] [possible values: true, false]
      --need-p2p [<NEED_P2P>]
          声明即使其他节点启用了 lazy-p2p，也应主动与当前节点建立P2P连接 [env: ET_NEED_P2P=]
          [possible values: true, false]
      --socks5 <SOCKS5>
          启用 socks5 服务器，允许 socks5 客户端访问虚拟网络. 格式: <端口>，例如：1080 [env:
          ET_SOCKS5=]
      --compression <COMPRESSION>
          要使用的压缩算法，支持 none、zstd。默认为 none [env: ET_COMPRESSION=]
      --bind-device <BIND_DEVICE>
          将连接器的套接字绑定到物理设备以避免路由问题。比如子网代理网段与某节点的网段冲突，绑定物理设备后可以与该节点正常通信。
          [env: ET_BIND_DEVICE=] [possible values: true, false]
      --enable-kcp-proxy [<ENABLE_KCP_PROXY>]
          使用 KCP 代理 TCP 流，提高在 UDP 丢包网络上的延迟和吞吐量。 [env: ET_ENABLE_KCP_PROXY=]
          [possible values: true, false]
      --disable-kcp-input [<DISABLE_KCP_INPUT>]
          不允许其他节点使用 KCP 代理 TCP 流到此节点。开启 KCP 代理的节点访问此节点时，依然使用原始
          TCP 连接。 [env: ET_DISABLE_KCP_INPUT=] [possible values: true, false]
      --enable-quic-proxy [<ENABLE_QUIC_PROXY>]
          使用 QUIC 代理 TCP 流，提高在 UDP 丢包网络上的延迟和吞吐量。 [env: ET_ENABLE_QUIC_PROXY=]
          [possible values: true, false]
      --disable-quic-input [<DISABLE_QUIC_INPUT>]
          不允许其他节点使用 QUIC 代理 TCP 流到此节点。开启 QUIC
          代理的节点访问此节点时，依然使用原始 TCP 连接。 [env: ET_DISABLE_QUIC_INPUT=] [possible
          values: true, false]
      --port-forward <PORT_FORWARD>...
          将本地端口转发到虚拟网络中的远程端口。例如：udp://0.0.0.0:12345/10.126.126.1:23456，表示将本地UDP端口12345转发到虚拟网络中的10.126.126.1:23456。可以指定多个。
          [env: ET_PORT_FORWARD=]
      --accept-dns <ACCEPT_DNS>
          如果为true，则启用魔法DNS。使用魔法DNS，您可以使用域名访问其他节点，例如：<hostname>.et.net。魔法DNS将修改您的系统DNS设置，请谨慎启用。
          [env: ET_ACCEPT_DNS=] [possible values: true, false]
      --tld-dns-zone <TLD_DNS_ZONE>
          指定魔法DNS的顶级域名区域。如果未提供，默认使用dns_server模块中的值（et.net.）。仅在accept_dns为true时使用。
          [env: ET_TLD_DNS_ZONE=]
      --private-mode <PRIVATE_MODE>
          如果为true，则仅允许两类 foreign network 接入：本节点能验证其使用相同 network secret
          的节点，或已通过 foreign network 管理节点传播而被信任的 credential 节点；否则 secret
          不同或缺失时会被拒绝。 [env: ET_PRIVATE_MODE=] [possible values: true, false]
      --foreign-relay-bps-limit <FOREIGN_RELAY_BPS_LIMIT>
          作为共享节点时，限制非本地网络的流量转发速率，默认无限制，单位 BPS （字节每秒） [env:
          ET_FOREIGN_RELAY_BPS_LIMIT=]
      --instance-recv-bps-limit <INSTANCE_RECV_BPS_LIMIT>
          限制当前网络实例整体入站流量的总接收速率，默认无限制，单位 BPS （字节每秒） [env:
          ET_INSTANCE_RECV_BPS_LIMIT=]
      --tcp-whitelist [<TCP_WHITELIST>...]
          TCP 端口白名单。支持单个端口（80）和范围（8000-9000）
      --udp-whitelist [<UDP_WHITELIST>...]
          UDP 端口白名单。支持单个端口（53）和范围（5000-6000）
      --disable-relay-kcp [<DISABLE_RELAY_KCP>]
          如果为true，则禁止节点转发 KCP 数据包，防止过度消耗流量。默认值为false [env:
          ET_DISABLE_RELAY_KCP=] [possible values: true, false]
      --disable-relay-quic [<DISABLE_RELAY_QUIC>]
          如果为true，则禁止节点转发 QUIC 数据包，防止过度消耗流量。默认值为false [env:
          ET_DISABLE_RELAY_QUIC=] [possible values: true, false]
      --enable-relay-foreign-network-kcp [<ENABLE_RELAY_FOREIGN_NETWORK_KCP>]
          如果为true，则作为共享节点时也可以转发其他网络的 KCP 数据包。默认值为false（不转发） [env:
          ET_ENABLE_RELAY_FOREIGN_NETWORK_KCP=] [possible values: true, false]
      --enable-relay-foreign-network-quic [<ENABLE_RELAY_FOREIGN_NETWORK_QUIC>]
          如果为true，则作为共享节点时也可以转发其他网络的 QUIC 数据包。默认值为false（不转发）
          [env: ET_ENABLE_RELAY_FOREIGN_NETWORK_QUIC=] [possible values: true, false]
      --stun-servers [<STUN_SERVERS>...]
          覆盖内置的默认 STUN server 列表；如果设置了但是为空，则不使用 STUN
          servers；如果没设置，则使用默认 STUN server 列表 [env: ET_STUN_SERVERS=]
      --stun-servers-v6 [<STUN_SERVERS_V6>...]
          覆盖内置的默认 IPv6 STUN server 列表；如果设置了但是为空，则不使用 IPv6 STUN
          servers；如果没设置，则使用默认 IPv6 STUN server 列表 [env: ET_STUN_SERVERS_V6=]
      --secure-mode [<SECURE_MODE>]
          如果为true，则启用安全模式。默认值为false [env: ET_SECURE_MODE=] [possible values: true,
          false]
      --local-private-key <LOCAL_PRIVATE_KEY>
          安全模式下的本地私钥。如果未提供，则会随机生成一个密钥 [env: ET_LOCAL_PRIVATE_KEY=]
      --local-public-key <LOCAL_PUBLIC_KEY>
          安全模式下的本地公钥。如果未提供，则会随机生成一个密钥，或者使用本地私钥派生公钥 [env:
          ET_LOCAL_PUBLIC_KEY=]
      --credential <CREDENTIAL>
          凭据密钥（base64编码的私钥），用于作为临时节点加入网络，无需 network_secret [env:
          ET_CREDENTIAL=]
      --credential-file <CREDENTIAL_FILE>
          凭据存储文件路径，用于在管理节点重启后保留已生成的凭据 [env: ET_CREDENTIAL_FILE=]
      --console-log-level <CONSOLE_LOG_LEVEL>
          控制台日志级别 [env: ET_CONSOLE_LOG_LEVEL=]
      --file-log-level <FILE_LOG_LEVEL>
          文件日志级别 [env: ET_FILE_LOG_LEVEL=]
      --file-log-dir <FILE_LOG_DIR>
          存储日志文件的目录 [env: ET_FILE_LOG_DIR=]
      --file-log-size <FILE_LOG_SIZE>
          单个文件日志大小，单位 MB，默认值为 100MB [env: ET_FILE_LOG_SIZE=]
      --file-log-count <FILE_LOG_COUNT>
          最大文件日志数量，默认值为 10 [env: ET_FILE_LOG_COUNT=]
  -r, --rpc-portal <RPC_PORTAL>
          用于管理的RPC门户地址。0表示随机端口，12345表示在localhost的12345上监听，0.0.0.0:12345表示在所有接口的12345上监听。默认是0，首先尝试15888
          [env: ET_RPC_PORTAL=]
      --rpc-portal-whitelist <RPC_PORTAL_WHITELIST>
          RPC门户白名单，仅允许这些地址访问RPC门户，例如：127.0.0.1/32,127.0.0.0/8,::1/128 [env:
          ET_RPC_PORTAL_WHITELIST=]
      --gen-autocomplete <GEN_AUTOCOMPLETE>
          生成 shell 补全脚本 [possible values: bash, elvish, fish, powershell, zsh, nu]
      --check-config
          检查配置文件的有效性并退出
      --daemon
          以守护进程模式运行
      --disable-env-parsing
          禁用配置文件中的环境变量解析
  -h, --help
          Print help
  -V, --version
          Print version
```

## easytier-cli --help

```text
A full meshed p2p VPN, connecting all your devices in one network with one command.

Usage: easytier-cli.exe [OPTIONS] <COMMAND>

Commands:
  peer              show peers info
  connector         manage connectors
  mapped-listener   manage mapped listeners
  stun              do stun test
  route             show route info
  peer-center       show global peers info
  vpn-portal        show vpn portal (wireguard) info
  node              inspect self easytier-core status
  service           manage easytier-core as a system service
  proxy             show tcp/kcp proxy status
  acl               show ACL rules statistics
  port-forward      manage port forwarding
  whitelist         manage TCP/UDP whitelist
  stats             show statistics information
  logger            manage logger configuration
  credential        manage temporary credentials
  gen-autocomplete  生成 shell 补全脚本
  help              Print this message or the help of the given subcommand(s)

Options:
  -p, --rpc-portal <RPC_PORTAL>  easytier-core rpc portal address [default: 127.0.0.1:15888]
  -v, --verbose                  verbose output
  -o, --output <OUTPUT_FORMAT>   output format [default: table] [possible values: table, json]
      --no-trunc                 disable column truncation
  -i, --instance-id <ID>         the instance id
  -n, --instance-name <NAME>     the instance name
  -h, --help                     Print help
  -V, --version                  Print version
```

## easytier-cli peer --help

```text
show peers info

Usage: easytier-cli.exe peer [COMMAND]

Commands:
  list                 List connected peers
  ipv6                 Show public IPv6 address information
  list-foreign         List foreign networks discovered by this instance
  list-global-foreign  List global foreign networks from the peer center
  help                 Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli peer list --help

```text
List connected peers

Usage: easytier-cli.exe peer list

Options:
  -h, --help  Print help
```

## easytier-cli peer ipv6 --help

```text
Show public IPv6 address information

Usage: easytier-cli.exe peer ipv6

Options:
  -h, --help  Print help
```

## easytier-cli peer list-foreign --help

```text
List foreign networks discovered by this instance

Usage: easytier-cli.exe peer list-foreign [OPTIONS]

Options:
      --trusted-keys  include trusted keys for each foreign network
  -h, --help          Print help
```

## easytier-cli peer list-global-foreign --help

```text
List global foreign networks from the peer center

Usage: easytier-cli.exe peer list-global-foreign

Options:
  -h, --help  Print help
```

## easytier-cli connector --help

```text
manage connectors

Usage: easytier-cli.exe connector [OPTIONS] [COMMAND]

Commands:
  add     Add a connector
  remove  Remove a connector
  list    List connectors
  help    Print this message or the help of the given subcommand(s)

Options:
  -i, --ipv4 <IPV4>    filter connectors by virtual IPv4 address
  -p, --peers <PEERS>  filter connectors by peer URL
  -h, --help           Print help
```

## easytier-cli connector add --help

```text
Add a connector

Usage: easytier-cli.exe connector add <URL>

Arguments:
  <URL>  connector url, e.g., tcp://1.2.3.4:11010

Options:
  -h, --help  Print help
```

## easytier-cli connector remove --help

```text
Remove a connector

Usage: easytier-cli.exe connector remove <URL>

Arguments:
  <URL>  connector url, e.g., tcp://1.2.3.4:11010

Options:
  -h, --help  Print help
```

## easytier-cli connector list --help

```text
List connectors

Usage: easytier-cli.exe connector list

Options:
  -h, --help  Print help
```

## easytier-cli mapped-listener --help

```text
manage mapped listeners

Usage: easytier-cli.exe mapped-listener [COMMAND]

Commands:
  add     Add Mapped Listerner
  remove  Remove Mapped Listener
  list    List Existing Mapped Listener
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli mapped-listener add --help

```text
Add Mapped Listerner

Usage: easytier-cli.exe mapped-listener add <URL>

Arguments:
  <URL>  

Options:
  -h, --help  Print help
```

## easytier-cli mapped-listener remove --help

```text
Remove Mapped Listener

Usage: easytier-cli.exe mapped-listener remove <URL>

Arguments:
  <URL>  

Options:
  -h, --help  Print help
```

## easytier-cli mapped-listener list --help

```text
List Existing Mapped Listener

Usage: easytier-cli.exe mapped-listener list

Options:
  -h, --help  Print help
```

## easytier-cli stun --help

```text
do stun test

Usage: easytier-cli.exe stun

Options:
  -h, --help  Print help
```

## easytier-cli route --help

```text
show route info

Usage: easytier-cli.exe route [COMMAND]

Commands:
  list  List routes propagated by peers
  dump  Dump routes in CIDR format
  help  Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli route list --help

```text
List routes propagated by peers

Usage: easytier-cli.exe route list

Options:
  -h, --help  Print help
```

## easytier-cli route dump --help

```text
Dump routes in CIDR format

Usage: easytier-cli.exe route dump

Options:
  -h, --help  Print help
```

## easytier-cli peer-center --help

```text
show global peers info

Usage: easytier-cli.exe peer-center

Options:
  -h, --help  Print help
```

## easytier-cli vpn-portal --help

```text
show vpn portal (wireguard) info

Usage: easytier-cli.exe vpn-portal

Options:
  -h, --help  Print help
```

## easytier-cli node --help

```text
inspect self easytier-core status

Usage: easytier-cli.exe node [COMMAND]

Commands:
  info    show node info
  config  show node config
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli node info --help

```text
show node info

Usage: easytier-cli.exe node info

Options:
  -h, --help  Print help
```

## easytier-cli node config --help

```text
show node config

Usage: easytier-cli.exe node config

Options:
  -h, --help  Print help
```

## easytier-cli service --help

```text
manage easytier-core as a system service

Usage: easytier-cli.exe service [OPTIONS] <COMMAND>

Commands:
  install    register easytier-core as a system service
  uninstall  unregister easytier-core system service
  status     check easytier-core system service status
  start      start easytier-core system service
  stop       stop easytier-core system service
  help       Print this message or the help of the given subcommand(s)

Options:
  -n, --name <NAME>  service name [default: easytier]
  -h, --help         Print help
```

## easytier-cli service install --help

```text
register easytier-core as a system service

Usage: easytier-cli.exe service install [OPTIONS] [CORE_ARGS]...

Arguments:
  [CORE_ARGS]...  args to pass to easytier-core

Options:
      --description <DESCRIPTION>
          service description [default: "A full meshed p2p VPN, connecting all your devices in one
          network with one command."]
      --display-name <DISPLAY_NAME>
          display name shown by the service manager
      --disable-autostart <DISABLE_AUTOSTART>
          whether to disable starting the service automatically on boot (true/false) [possible
          values: true, false]
      --disable-restart-on-failure <DISABLE_RESTART_ON_FAILURE>
          whether to disable automatic restart when the service fails (true/false) [possible values:
          true, false]
      --core-path <CORE_PATH>
          path to easytier-core binary
      --service-work-dir <SERVICE_WORK_DIR>
          working directory for the easytier-core service
  -h, --help
          Print help
```

## easytier-cli service uninstall --help

```text
unregister easytier-core system service

Usage: easytier-cli.exe service uninstall

Options:
  -h, --help  Print help
```

## easytier-cli service status --help

```text
check easytier-core system service status

Usage: easytier-cli.exe service status

Options:
  -h, --help  Print help
```

## easytier-cli service start --help

```text
start easytier-core system service

Usage: easytier-cli.exe service start

Options:
  -h, --help  Print help
```

## easytier-cli service stop --help

```text
stop easytier-core system service

Usage: easytier-cli.exe service stop

Options:
  -h, --help  Print help
```

## easytier-cli proxy --help

```text
show tcp/kcp proxy status

Usage: easytier-cli.exe proxy

Options:
  -h, --help  Print help
```

## easytier-cli acl --help

```text
show ACL rules statistics

Usage: easytier-cli.exe acl [COMMAND]

Commands:
  stats  Show ACL rule hit statistics
  help   Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli acl stats --help

```text
Show ACL rule hit statistics

Usage: easytier-cli.exe acl stats

Options:
  -h, --help  Print help
```

## easytier-cli port-forward --help

```text
manage port forwarding

Usage: easytier-cli.exe port-forward [COMMAND]

Commands:
  add     Add port forward rule
  remove  Remove port forward rule
  list    List port forward rules
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli port-forward add --help

```text
Add port forward rule

Usage: easytier-cli.exe port-forward add <PROTOCOL> <BIND_ADDR> <DST_ADDR>

Arguments:
  <PROTOCOL>   Protocol (tcp/udp)
  <BIND_ADDR>  Local bind address (e.g., 0.0.0.0:8080)
  <DST_ADDR>   Destination address (e.g., 10.1.1.1:80)

Options:
  -h, --help  Print help
```

## easytier-cli port-forward remove --help

```text
Remove port forward rule

Usage: easytier-cli.exe port-forward remove <PROTOCOL> <BIND_ADDR> [DST_ADDR]

Arguments:
  <PROTOCOL>   Protocol (tcp/udp)
  <BIND_ADDR>  Local bind address (e.g., 0.0.0.0:8080)
  [DST_ADDR]   Optional Destination address (e.g., 10.1.1.1:80)

Options:
  -h, --help  Print help
```

## easytier-cli port-forward list --help

```text
List port forward rules

Usage: easytier-cli.exe port-forward list

Options:
  -h, --help  Print help
```

## easytier-cli whitelist --help

```text
manage TCP/UDP whitelist

Usage: easytier-cli.exe whitelist [COMMAND]

Commands:
  set-tcp    Set TCP port whitelist
  set-udp    Set UDP port whitelist
  clear-tcp  Clear TCP whitelist
  clear-udp  Clear UDP whitelist
  show       Show current whitelist configuration
  help       Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli whitelist set-tcp --help

```text
Set TCP port whitelist

Usage: easytier-cli.exe whitelist set-tcp <PORTS>

Arguments:
  <PORTS>  TCP ports (e.g., 80,443,8000-9000)

Options:
  -h, --help  Print help
```

## easytier-cli whitelist set-udp --help

```text
Set UDP port whitelist

Usage: easytier-cli.exe whitelist set-udp <PORTS>

Arguments:
  <PORTS>  UDP ports (e.g., 53,5000-6000)

Options:
  -h, --help  Print help
```

## easytier-cli whitelist clear-tcp --help

```text
Clear TCP whitelist

Usage: easytier-cli.exe whitelist clear-tcp

Options:
  -h, --help  Print help
```

## easytier-cli whitelist clear-udp --help

```text
Clear UDP whitelist

Usage: easytier-cli.exe whitelist clear-udp

Options:
  -h, --help  Print help
```

## easytier-cli whitelist show --help

```text
Show current whitelist configuration

Usage: easytier-cli.exe whitelist show

Options:
  -h, --help  Print help
```

## easytier-cli stats --help

```text
show statistics information

Usage: easytier-cli.exe stats [COMMAND]

Commands:
  show        Show general statistics
  prometheus  Show statistics in Prometheus format
  help        Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli stats show --help

```text
Show general statistics

Usage: easytier-cli.exe stats show

Options:
  -h, --help  Print help
```

## easytier-cli stats prometheus --help

```text
Show statistics in Prometheus format

Usage: easytier-cli.exe stats prometheus

Options:
  -h, --help  Print help
```

## easytier-cli logger --help

```text
manage logger configuration

Usage: easytier-cli.exe logger [COMMAND]

Commands:
  get   Get current logger configuration
  set   Set logger level
  help  Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli logger get --help

```text
Get current logger configuration

Usage: easytier-cli.exe logger get

Options:
  -h, --help  Print help
```

## easytier-cli logger set --help

```text
Set logger level

Usage: easytier-cli.exe logger set <LEVEL>

Arguments:
  <LEVEL>  Log level (disabled, error, warning, info, debug, trace)

Options:
  -h, --help  Print help
```

## easytier-cli credential --help

```text
manage temporary credentials

Usage: easytier-cli.exe credential <COMMAND>

Commands:
  generate  Generate a new temporary credential
  revoke    Revoke a credential by its ID
  list      List all active credentials
  help      Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

## easytier-cli credential generate --help

```text
Generate a new temporary credential

Usage: easytier-cli.exe credential generate [OPTIONS] --ttl <TTL>

Options:
      --ttl <TTL>
          TTL in seconds (required)
      --credential-id <CREDENTIAL_ID>
          custom credential ID, return existing credential if already generated
      --groups <GROUPS>
          ACL groups (comma-separated)
      --allow-relay
          allow relay through this credential node
      --allowed-proxy-cidrs <ALLOWED_PROXY_CIDRS>
          allowed proxy CIDRs (comma-separated)
      --reusable <REUSABLE>
          whether this credential may be reused by multiple peers concurrently [default: true]
          [possible values: true, false]
  -h, --help
          Print help
```

## easytier-cli credential revoke --help

```text
Revoke a credential by its ID

Usage: easytier-cli.exe credential revoke <CREDENTIAL_ID>

Arguments:
  <CREDENTIAL_ID>  credential ID (UUID)

Options:
  -h, --help  Print help
```

## easytier-cli credential list --help

```text
List all active credentials

Usage: easytier-cli.exe credential list

Options:
  -h, --help  Print help
```

## easytier-cli gen-autocomplete --help

```text
生成 shell 补全脚本

Usage: easytier-cli.exe gen-autocomplete <SHELL>

Arguments:
  <SHELL>  [possible values: bash, elvish, fish, powershell, zsh, nu]

Options:
  -h, --help  Print help
```

