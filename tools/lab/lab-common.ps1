# Hive 第 0 阶段实验：公共函数（被各个 exp-*.ps1 用点号引入：. "$PSScriptRoot\lab-common.ps1"）
#
# 安全约定（所有实验都遵守）：
#   - 只用无 TUN 模式（no_tun = true），不建虚拟网卡、不装驱动、不注册服务。
#   - 所有监听（EasyTier 监听器、RPC 门户、SOCKS5、测试用 HTTP）只绑 127.0.0.1。
#     注意：v2.6.4 的命令行参数 --socks5 <端口> 会绑 0.0.0.0，所以这里一律用 TOML 的 socks5_proxy 写死 127.0.0.1。
#     注意：不写监听器时 easytier-core 默认监听 0.0.0.0:11010，所以这里每个节点都显式写 listeners。
#   - 关掉 UPnP/NAT-PMP 端口映射、UDP/TCP 打洞和 STUN，避免向路由器或公网发请求。
#   - 网络名、网络密钥都在运行时随机生成，只写进 .run/（已被 .gitignore 排除），实验结束默认删除。
#   - 只按 PID 停止本脚本自己启动的进程。
Set-StrictMode -Version 1
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$OutputEncoding = [Text.Encoding]::UTF8

$script:LabRoot = $PSScriptRoot
$script:EtVersion = 'v2.6.4'
$script:EtDir = Join-Path $script:LabRoot ".bin\$($script:EtVersion)\easytier-windows-x86_64"
$script:EtCore = Join-Path $script:EtDir 'easytier-core.exe'
$script:EtCli = Join-Path $script:EtDir 'easytier-cli.exe'
$script:LabNodes = New-Object System.Collections.ArrayList
$script:LabHelpers = New-Object System.Collections.ArrayList
$script:LabT0 = Get-Date

function Assert-LabBinaries {
    if (-not (Test-Path $script:EtCore)) { throw "找不到 $($script:EtCore)，先运行 tools\lab\get-easytier.ps1" }
}

function Write-Lab([string]$Msg) {
    $t = ((Get-Date) - $script:LabT0).TotalSeconds
    Write-Host ("[{0,7:N1}s] {1}" -f $t, $Msg)
}

# 随机串：只用字母数字（避开 $ 等字符——EasyTier 会对配置文件做 ${VAR} 环境变量展开）
function New-LabRandom {
    param([int]$Length = 24, [string]$Alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789')
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $bytes = New-Object byte[] $Length
    $rng.GetBytes($bytes)
    -join ($bytes | ForEach-Object { $Alphabet[[int]$_ % $Alphabet.Length] })
}

function New-LabNetName { 'lab-' + (New-LabRandom -Length 10 -Alphabet 'abcdefghijkmnopqrstuvwxyz23456789') }

function New-LabRunDir([string]$Experiment) {
    $ts = Get-Date -Format 'yyyyMMdd-HHmmss'
    $d = Join-Path $script:LabRoot ".run\$Experiment-$ts"
    New-Item -ItemType Directory -Force -Path $d | Out-Null
    return $d
}

function Write-Utf8NoBom([string]$Path, [string]$Text) {
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding $false))
}

function ConvertTo-TomlString([string]$s) { '"' + ($s -replace '\\', '\\' -replace '"', '\"') + '"' }

# 生成一个节点的 TOML（v2.6.4 的键名，见 docs/findings/easytier-lab.md 末尾的表）
#   -NetworkSecret      管理节点用；成员节点不填（改用 -Credential，走命令行/环境变量）
#   -SecretFromEnv      把密钥写成 ${变量名} 占位符，真正的值由环境变量传入（密钥不落盘）
#   -Peers              @('tcp://127.0.0.1:47011', ...) 或 @(@{uri='...'; peer_public_key='...'})
#   -ListenPort 0       表示不监听（listeners = []）
function New-EtToml {
    param(
        [Parameter(Mandatory)] [string]$NetworkName,
        [string]$NetworkSecret,
        [string]$SecretFromEnv,
        [string]$Ipv4,
        [string]$Hostname,
        [string]$InstanceName,
        [int]$ListenPort = 0,
        [object[]]$Peers = @(),
        [switch]$SecureMode,
        [string]$LocalPrivateKey,
        [string]$CredentialFile,
        [int]$Socks5Port = 0,
        [hashtable]$Flags = @{},
        [string[]]$TcpWhitelist = @(),
        [string[]]$UdpWhitelist = @()
    )
    $sb = New-Object System.Text.StringBuilder
    if ($InstanceName) { [void]$sb.AppendLine("instance_name = $(ConvertTo-TomlString $InstanceName)") }
    if ($Hostname) { [void]$sb.AppendLine("hostname = $(ConvertTo-TomlString $Hostname)") }
    if ($Ipv4) { [void]$sb.AppendLine("ipv4 = $(ConvertTo-TomlString $Ipv4)") }
    [void]$sb.AppendLine('dhcp = false')
    if ($ListenPort -gt 0) {
        [void]$sb.AppendLine("listeners = [""tcp://127.0.0.1:$ListenPort""]")
    } else {
        [void]$sb.AppendLine('listeners = []')
    }
    if ($Socks5Port -gt 0) { [void]$sb.AppendLine("socks5_proxy = ""socks5://127.0.0.1:$Socks5Port""") }
    if ($CredentialFile) { [void]$sb.AppendLine("credential_file = $(ConvertTo-TomlString $CredentialFile)") }
    if ($TcpWhitelist.Count -gt 0) { [void]$sb.AppendLine('tcp_whitelist = [' + (($TcpWhitelist | ForEach-Object { ConvertTo-TomlString $_ }) -join ', ') + ']') }
    if ($UdpWhitelist.Count -gt 0) { [void]$sb.AppendLine('udp_whitelist = [' + (($UdpWhitelist | ForEach-Object { ConvertTo-TomlString $_ }) -join ', ') + ']') }
    # 不向公网 STUN 服务器发请求（同机实验不需要）
    [void]$sb.AppendLine('stun_servers = []')
    [void]$sb.AppendLine('stun_servers_v6 = []')
    [void]$sb.AppendLine('')
    [void]$sb.AppendLine('[network_identity]')
    [void]$sb.AppendLine("network_name = $(ConvertTo-TomlString $NetworkName)")
    if ($SecretFromEnv) {
        [void]$sb.AppendLine("network_secret = ""`${$SecretFromEnv}""")
    } elseif ($NetworkSecret) {
        [void]$sb.AppendLine("network_secret = $(ConvertTo-TomlString $NetworkSecret)")
    }
    [void]$sb.AppendLine('')
    if ($SecureMode) {
        [void]$sb.AppendLine('[secure_mode]')
        [void]$sb.AppendLine('enabled = true')
        if ($LocalPrivateKey) { [void]$sb.AppendLine("local_private_key = $(ConvertTo-TomlString $LocalPrivateKey)") }
        [void]$sb.AppendLine('')
    }
    foreach ($p in $Peers) {
        [void]$sb.AppendLine('[[peer]]')
        if ($p -is [hashtable]) {
            [void]$sb.AppendLine("uri = $(ConvertTo-TomlString $p.uri)")
            if ($p.ContainsKey('peer_public_key') -and $p.peer_public_key) {
                [void]$sb.AppendLine("peer_public_key = $(ConvertTo-TomlString $p.peer_public_key)")
            }
        } else {
            [void]$sb.AppendLine("uri = $(ConvertTo-TomlString ([string]$p))")
        }
        [void]$sb.AppendLine('')
    }
    # 实验默认的安全开关；调用方的 -Flags 可以覆盖
    # bind_device=false：默认 true 时连接器会把套接字绑到物理网卡地址，Windows 上去连 127.0.0.1 的对端会报 10049（AddrNotAvailable）
    $f = [ordered]@{
        no_tun = $true
        bind_device = $false
        disable_upnp = $true
        disable_udp_hole_punching = $true
        disable_tcp_hole_punching = $true
        disable_sym_hole_punching = $true
    }
    foreach ($k in $Flags.Keys) { $f[$k] = $Flags[$k] }
    [void]$sb.AppendLine('[flags]')
    foreach ($k in $f.Keys) {
        $v = $f[$k]
        if ($v -is [bool]) { $vs = $v.ToString().ToLower() }
        elseif ($v -is [int] -or $v -is [long]) { $vs = "$v" }
        else { $vs = ConvertTo-TomlString ([string]$v) }
        [void]$sb.AppendLine("$k = $vs")
    }
    return $sb.ToString()
}

# 启动一个 easytier-core 子进程
#   -Toml        配置内容（写到 <RunDir>\<Name>.toml），或 -ConfigDir 指向一个目录
#   -Env         只对这个子进程生效的环境变量（例如 ET_CREDENTIAL），用完立刻从本进程删掉
#   -ExtraArgs   额外命令行参数
function Start-EtNode {
    param(
        [Parameter(Mandatory)] [string]$Name,
        [Parameter(Mandatory)] [string]$RunDir,
        [Parameter(Mandatory)] [int]$RpcPort,
        [string]$Toml,
        [string]$ConfigDir,
        [hashtable]$Env = @{},
        [string[]]$ExtraArgs = @(),
        [string]$LogLevel = 'info'
    )
    Assert-LabBinaries
    $args2 = New-Object System.Collections.ArrayList
    if ($ConfigDir) {
        [void]$args2.AddRange(@('--config-dir', $ConfigDir))
    } else {
        $cfgPath = Join-Path $RunDir "$Name.toml"
        Write-Utf8NoBom $cfgPath $Toml
        [void]$args2.AddRange(@('-c', $cfgPath))
    }
    [void]$args2.AddRange(@('-r', "127.0.0.1:$RpcPort", '--rpc-portal-whitelist', '127.0.0.1/32', '--console-log-level', $LogLevel))
    foreach ($a in $ExtraArgs) { [void]$args2.Add($a) }
    $out = Join-Path $RunDir "$Name.out.log"
    $err = Join-Path $RunDir "$Name.err.log"
    $saved = @{}
    foreach ($k in $Env.Keys) {
        $saved[$k] = [Environment]::GetEnvironmentVariable($k, 'Process')
        [Environment]::SetEnvironmentVariable($k, [string]$Env[$k], 'Process')
    }
    try {
        $p = Start-Process -FilePath $script:EtCore -ArgumentList $args2.ToArray() -RedirectStandardOutput $out `
            -RedirectStandardError $err -NoNewWindow -PassThru -WorkingDirectory $RunDir
    } finally {
        foreach ($k in $Env.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
    }
    $node = [pscustomobject]@{ Name = $Name; Pid = $p.Id; Process = $p; RpcPort = $RpcPort; Out = $out; Err = $err; RunDir = $RunDir }
    [void]$script:LabNodes.Add($node)
    Write-Lab "started $Name pid=$($p.Id) rpc=127.0.0.1:$RpcPort"
    return $node
}

function Stop-EtNode($Node) {
    if ($null -eq $Node) { return }
    $p = Get-Process -Id $Node.Pid -ErrorAction SilentlyContinue
    if ($p -and $p.Path -eq $script:EtCore) {
        Stop-Process -Id $Node.Pid -Force -Confirm:$false
        try { $p.WaitForExit(5000) | Out-Null } catch {}
        Write-Lab "stopped $($Node.Name) pid=$($Node.Pid)"
    }
}

function Stop-AllLabProcesses {
    foreach ($n in @($script:LabNodes)) { Stop-EtNode $n }
    foreach ($h in @($script:LabHelpers)) {
        $p = Get-Process -Id $h.Id -ErrorAction SilentlyContinue
        if ($p) { Stop-Process -Id $h.Id -Force -Confirm:$false; Write-Lab "stopped helper pid=$($h.Id)" }
    }
}

# 调 easytier-cli；-Json 时返回解析后的对象
function Invoke-EtCli {
    param([Parameter(Mandatory)] $Node, [Parameter(Mandatory)] [string[]]$CliArgs, [switch]$Json, [switch]$Raw)
    $a = @('-p', "127.0.0.1:$($Node.RpcPort)")
    if ($Json) { $a += @('-o', 'json') }
    $a += $CliArgs
    # Windows PowerShell 5.1：原生程序写 stderr 时，在 ErrorActionPreference=Stop 下会被当成异常，这里临时放宽
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try { $text = (& $script:EtCli @a 2>&1 | ForEach-Object { "$_" }) -join "`n" } finally { $ErrorActionPreference = $old }
    if ($Json) {
        try { return ($text | ConvertFrom-Json) } catch { if ($Raw) { return $text }; return $null }
    }
    return $text
}

function Wait-Until {
    param([Parameter(Mandatory)] [scriptblock]$Condition, [int]$TimeoutSec = 30, [double]$IntervalSec = 0.5)
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSec) {
        $ok = $false
        try { $ok = [bool](& $Condition) } catch { $ok = $false }
        if ($ok) { return [math]::Round($sw.Elapsed.TotalSeconds, 1) }
        Start-Sleep -Milliseconds ([int]($IntervalSec * 1000))
    }
    return -1
}

# 某节点的 peer 列表里是否出现了某个虚拟 IP（route 表里能到 = 至少控制面通了）
function Get-EtRoutes($Node) { $r = Invoke-EtCli -Node $Node -CliArgs @('route', 'list') -Json; if ($null -eq $r) { return @() }; return @($r) }
function Get-EtPeers($Node) { $r = Invoke-EtCli -Node $Node -CliArgs @('peer', 'list') -Json; if ($null -eq $r) { return @() }; return @($r) }

# 注意：route list 的 ipv4 字段带前缀长度（"10.77.1.2/24"），peer list 的 ipv4 不带（"10.77.1.2"）
function Test-EtRouteTo($Node, [string]$Ip) {
    foreach ($r in (Get-EtRoutes $Node)) { if ($r.ipv4 -eq $Ip -or $r.ipv4 -like "$Ip/*") { return $true } }
    return $false
}

# 测试用 HTTP 服务：python -m http.server，只绑 127.0.0.1；目录里放一个 token.txt
function Start-LabHttp {
    param([Parameter(Mandatory)] [int]$Port, [Parameter(Mandatory)] [string]$RunDir, [string]$Token = 'hello')
    $dir = Join-Path $RunDir "http-$Port"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    Write-Utf8NoBom (Join-Path $dir 'token.txt') $Token
    $p = Start-Process -FilePath 'python' -ArgumentList @('-I', '-m', 'http.server', "$Port", '--bind', '127.0.0.1', '--directory', $dir) `
        -RedirectStandardOutput (Join-Path $RunDir "http-$Port.out.log") -RedirectStandardError (Join-Path $RunDir "http-$Port.err.log") `
        -NoNewWindow -PassThru
    [void]$script:LabHelpers.Add($p)
    Write-Lab "started http.server 127.0.0.1:$Port pid=$($p.Id)"
    return $p
}

# 经某个节点的 SOCKS5（127.0.0.1:SocksPort）去取 http://<Ip>:<Port>/token.txt；成功返回内容，失败返回 $null
function Invoke-ViaSocks {
    param([int]$SocksPort, [string]$Ip, [int]$Port, [int]$TimeoutSec = 6)
    $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
    try {
        $o = & curl.exe -s -m $TimeoutSec --socks5 "127.0.0.1:$SocksPort" "http://$($Ip):$Port/token.txt" 2>$null
        $code = $LASTEXITCODE
    } finally { $ErrorActionPreference = $old }
    if ($code -eq 0 -and $o) { return ($o | Out-String).Trim() }
    return $null
}

# 列出某个进程在本机打开的监听端点（用于确认没有绑到 127.0.0.1 以外的地址）
function Get-LabBindings([int]$ProcessId) {
    $t = Get-NetTCPConnection -OwningProcess $ProcessId -State Listen -ErrorAction SilentlyContinue | ForEach-Object { "tcp $($_.LocalAddress):$($_.LocalPort)" }
    $u = Get-NetUDPEndpoint -OwningProcess $ProcessId -ErrorAction SilentlyContinue | ForEach-Object { "udp $($_.LocalAddress):$($_.LocalPort)" }
    return @($t) + @($u)
}

function Assert-LoopbackOnly($Node) {
    $b = Get-LabBindings $Node.Pid
    $bad = @($b | Where-Object { $_ -notmatch ' 127\.0\.0\.1:' -and $_ -notmatch ' ::1:' })
    if ($bad.Count -gt 0) {
        Write-Lab "WARNING $($Node.Name) has non-loopback bindings: $($bad -join ', ')"
    }
    return $bad
}

# 把 JSON/文本里的敏感值替换掉再打印
function Hide-Secrets([string]$Text, [string[]]$Secrets) {
    foreach ($s in $Secrets) { if ($s) { $Text = $Text.Replace($s, '<REDACTED>') } }
    return $Text
}

function Remove-LabRunDir([string]$RunDir) {
    if ($RunDir -and (Test-Path $RunDir) -and ($RunDir -like (Join-Path $script:LabRoot '.run\*'))) {
        Remove-Item -Recurse -Force -Path $RunDir
        Write-Lab "removed $RunDir"
    }
}
