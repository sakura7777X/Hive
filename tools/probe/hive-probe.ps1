# Hive 环境体检（Windows）v1 —— 只读检查：不安装、不改系统，只在用户目录留一个小记号文件
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File hive-probe.ps1
param(
    [int]$TimeoutSec = 4,
    [string]$RelayHost = '225284.xyz'
)

$ProgressPreference = 'SilentlyContinue'
$ErrorActionPreference = 'Continue'

function Say {
    param([string]$Key, [string]$Value)
    Write-Output ("{0}: {1}" -f $Key, $Value)
}

Write-Output ("== hive-probe {0} ==" -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'))

$hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { try { [System.Net.Dns]::GetHostName() } catch { 'unknown' } }
Say 'host' $hostName

$os = try { Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop } catch { $null }
$cs = try { Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop } catch { $null }
$bios = try { Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop } catch { $null }

$arch = if ($env:PROCESSOR_ARCHITECTURE) {
    $env:PROCESSOR_ARCHITECTURE
} elseif ([Environment]::Is64BitOperatingSystem) {
    'AMD64'
} else {
    'x86'
}
if ($os) {
    Say 'os' ("{0} {1} | {2}" -f $os.Caption.Trim(), $os.Version, $arch)
} else {
    Say 'os' ("{0} | {1}" -f [Environment]::OSVersion.VersionString, $arch)
}

# 运行环境：虚拟机 / 容器 / 沙盒
$virt = 'unknown'
$hwSig = if ($cs -or $bios) {
    ("{0} {1} {2} {3} {4}" -f $cs.Manufacturer, $cs.Model, $bios.Manufacturer, $bios.SMBIOSBIOSVersion, $bios.SerialNumber)
} else {
    ''
}
if ($env:USERNAME -eq 'WDAGUtilityAccount') {
    $virt = 'windows-sandbox'
} elseif ((Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Container') -or (Get-Service -Name 'cexecsvc' -ErrorAction SilentlyContinue)) {
    $virt = 'container'
} elseif ($hwSig -match 'VMware') {
    $virt = 'vmware'
} elseif ($hwSig -match 'VirtualBox|innotek|VBOX') {
    $virt = 'virtualbox'
} elseif ($hwSig -match 'QEMU') {
    $virt = 'qemu'
} elseif ($hwSig -match '\bKVM\b') {
    $virt = 'kvm'
} elseif ($hwSig -match 'Bochs') {
    $virt = 'bochs'
} elseif ($hwSig -match '\bXen\b') {
    $virt = 'xen'
} elseif ($hwSig -match 'Parallels') {
    $virt = 'parallels'
} elseif ($cs -and $cs.Manufacturer -match 'Microsoft' -and $cs.Model -match 'Virtual Machine') {
    $virt = 'hyper-v'
} elseif ($hwSig -match 'Amazon EC2') {
    $virt = 'aws'
} elseif ($hwSig -match 'Google Compute Engine') {
    $virt = 'gcp'
} elseif ($hwSig -match 'Alibaba') {
    $virt = 'alibaba'
} elseif ($hwSig -match 'OpenStack') {
    $virt = 'openstack'
} elseif ($hwSig -match 'Virtuozzo|OpenVZ') {
    $virt = 'virtuozzo'
} elseif ($hwSig -match 'Proxmox') {
    $virt = 'proxmox'
} elseif ($cs) {
    if ($cs.HypervisorPresent) {
        $virt = 'none (hypervisor/WSL2 enabled)'
    } else {
        $virt = 'none'
    }
}
Say 'virt' $virt

# 服务管理器（类似 Linux 的 systemd）
$scmOk = $false
try {
    $svc = Get-Service -Name 'RpcSs' -ErrorAction Stop
    $scmOk = ($null -ne $svc)
} catch {}
if ($virt -eq 'windows-sandbox') {
    Say 'service_mgr' 'scm   (Windows Sandbox 重启后不保留服务)'
} elseif ($scmOk) {
    Say 'service_mgr' 'scm   (可用 Windows 服务)'
} else {
    Say 'service_mgr' 'unavailable'
}

# 权限与 Wintun/TUN 能力
$isAdmin = $false
$inAdminGroup = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    $isAdmin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin -and $id.Groups) {
        $inAdminGroup = ($id.Groups | ForEach-Object { $_.Value }) -contains 'S-1-5-32-544'
    }
} catch {}
if ($isAdmin) {
    Say 'admin' 'yes   (已提权管理员)'
} elseif ($inAdminGroup) {
    Say 'admin' 'no   (属于 Administrators 组，但未以管理员身份运行)'
} else {
    Say 'admin' 'no   (普通用户)'
}

$wintunDriver = $false
try {
    $drv = Get-CimInstance -ClassName Win32_SystemDriver -Filter "Name='wintun'" -ErrorAction SilentlyContinue
    if ($drv) { $wintunDriver = $true }
} catch {}
if (-not $wintunDriver) {
    $sysRoot = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    if (Test-Path -LiteralPath (Join-Path $sysRoot 'System32\drivers\wintun.sys')) {
        $wintunDriver = $true
    } elseif (Get-ChildItem -Path (Join-Path $sysRoot 'System32\DriverStore\FileRepository') -Filter 'wintun*' -ErrorAction SilentlyContinue) {
        $wintunDriver = $true
    }
}
if ($wintunDriver -and $isAdmin) {
    Say 'wintun' 'driver present, admin=yes   (可用 TUN 模式)'
} elseif ($isAdmin) {
    Say 'wintun' 'driver not installed, admin=yes   (首次运行 EasyTier 时可自动加载 wintun)'
} elseif ($wintunDriver) {
    Say 'wintun' 'driver present, admin=no   (需管理员权限建网卡，否则只能用 EasyTier 无 TUN 模式)'
} else {
    Say 'wintun' 'missing, admin=no   (无管理员权限无法加载 wintun，只能用 EasyTier 无 TUN 模式)'
}

# 资源与“会不会被重置”
$cores = [Environment]::ProcessorCount
$memGb = $null
if ($cs -and $cs.TotalPhysicalMemory) {
    $memGb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1)
} elseif ($os -and $os.TotalVisibleMemorySize) {
    $memGb = [math]::Round(($os.TotalVisibleMemorySize * 1KB) / 1GB, 1)
}
$memStr = if ($null -ne $memGb) { "{0:0.0} GB" -f $memGb } else { 'unknown' }
Say 'cpu_mem' ("{0} cores / {1}" -f $cores, $memStr)

$homeDir = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
try {
    $root = [System.IO.Path]::GetPathRoot($homeDir)
    $drive = New-Object System.IO.DriveInfo($root)
    $freeGb = [math]::Round($drive.AvailableFreeSpace / 1GB, 1)
    $totalGb = [math]::Round($drive.TotalSize / 1GB, 1)
    Say 'disk_home' ("{0:0.0} GB free / {1:0.0} GB ({2})" -f $freeGb, $totalGb, $drive.Name.TrimEnd('\'))
} catch {
    Say 'disk_home' 'unknown'
}

if ($os -and $os.LastBootUpTime) {
    $up = (Get-Date) - $os.LastBootUpTime
    if ($up.Days -gt 0) {
        Say 'uptime' ("{0}d {1}h {2}m" -f $up.Days, $up.Hours, $up.Minutes)
    } else {
        Say 'uptime' ("{0}h {1}m" -f $up.Hours, $up.Minutes)
    }
} else {
    Say 'uptime' 'unknown'
}

$mark = Join-Path $homeDir '.hive-probe-mark'
if (Test-Path -LiteralPath $mark) {
    $prev = try { (Get-Content -LiteralPath $mark -TotalCount 1 -ErrorAction Stop).Trim() } catch { 'unknown' }
    Say 'reset_check' ("mark from {0} still here   (没被重置)" -f $prev)
} else {
    try {
        $nowUtc = [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        [System.IO.File]::WriteAllText($mark, $nowUtc + "`n", (New-Object System.Text.UTF8Encoding($false)))
        Say 'reset_check' 'first run, mark written   (隔一天再跑一次)'
    } catch {
        Say 'reset_check' 'failed to write mark'
    }
}

# 代理（环境变量 + WinINET + WinHTTP，用户名密码打码）
function Mask-ProxyValue {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }
    $parts = $Value -split ';' | ForEach-Object {
        $p = $_.Trim()
        $p = $p -replace '(^|://|=)[^/;=\s]+@', '${1}***@'
        $p = $p -replace '\?.*$', '?***'
        $p
    }
    return ($parts -join ';')
}

$proxies = @()
try {
    Get-ChildItem Env: | Where-Object { $_.Name -match '^(https?|all)_proxy$' -and $_.Value } | Sort-Object Name | ForEach-Object {
        $proxies += ("{0}={1}" -f $_.Name, (Mask-ProxyValue $_.Value))
    }
} catch {}
try {
    $inet = Get-ItemProperty -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
    if ($inet.ProxyEnable -eq 1 -and $inet.ProxyServer) {
        $proxies += ("wininet={0}" -f (Mask-ProxyValue ([string]$inet.ProxyServer)))
    }
    if ($inet.AutoConfigURL) {
        $proxies += ("pac={0}" -f (Mask-ProxyValue ([string]$inet.AutoConfigURL)))
    }
} catch {}
try {
    $wh = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -Name 'WinHttpSettings' -ErrorAction Stop).WinHttpSettings
    if ($wh -is [byte[]] -and $wh.Length -ge 16 -and (($wh[8] -band 0x02) -ne 0)) {
        $whLen = [BitConverter]::ToInt32($wh, 12)
        if ($whLen -gt 0 -and (16 + $whLen) -le $wh.Length) {
            $whStr = [System.Text.Encoding]::ASCII.GetString($wh, 16, $whLen).Trim()
            if ($whStr) {
                $proxies += ("winhttp={0}" -f (Mask-ProxyValue $whStr))
            }
        }
    }
} catch {}
Say 'proxy' $(if ($proxies.Count -gt 0) { $proxies -join ' ' } else { 'none' })

# 出站 HTTPS、公网 IP、时间误差
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {}

$dateHdr = $null
try {
    $resp = Invoke-WebRequest -UseBasicParsing -TimeoutSec $TimeoutSec -Uri 'https://www.cloudflare.com/cdn-cgi/trace' -ErrorAction Stop
    Say 'https_out' 'ok'
    $body = if ($resp.Content -is [byte[]]) {
        [System.Text.Encoding]::UTF8.GetString($resp.Content)
    } else {
        [string]$resp.Content
    }
    $pubIp = ''
    $pubLoc = ''
    foreach ($line in ($body -split "`r?`n")) {
        if ($line -like 'ip=*') { $pubIp = $line.Substring(3).Trim() }
        elseif ($line -like 'loc=*') { $pubLoc = $line.Substring(4).Trim() }
    }
    if ($pubIp -or $pubLoc) {
        Say 'public_ip' ("{0} @ {1}" -f $pubIp, $pubLoc)
    }
    $dateHdr = @($resp.Headers['Date'])[0]
} catch {
    Say 'https_out' 'FAIL'
}

if (-not $dateHdr) {
    try {
        $headResp = Invoke-WebRequest -UseBasicParsing -Method Head -TimeoutSec $TimeoutSec -Uri 'https://www.cloudflare.com' -ErrorAction Stop
        $dateHdr = @($headResp.Headers['Date'])[0]
    } catch {}
}
if ($dateHdr) {
    try {
        $srvUtc = [DateTimeOffset]::Parse($dateHdr, [Globalization.CultureInfo]::InvariantCulture).UtcDateTime
        $skew = [int][math]::Round(([DateTime]::UtcNow - $srvUtc).TotalSeconds)
        if ([math]::Abs($skew) -gt 30) {
            Say 'clock_skew' ("{0} s   (误差偏大，可能影响 TLS 与认证)" -f $skew)
        } else {
            Say 'clock_skew' ("{0} s" -f $skew)
        }
    } catch {}
}

# 出站 TCP：公益节点 11010、通用 443（带严格超时）
function Test-TcpPort {
    param(
        [string]$TargetHost,
        [int]$Port,
        [int]$TimeoutMs
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $addrs = $null
    try {
        $dnsTask = [System.Net.Dns]::GetHostAddressesAsync($TargetHost)
        if (-not $dnsTask.Wait($TimeoutMs)) {
            return 'FAIL (DNS timeout)'
        }
        $addrs = $dnsTask.Result
    } catch {
        return 'FAIL (DNS)'
    }
    if (-not $addrs -or $addrs.Count -eq 0) {
        return 'FAIL (DNS)'
    }
    $ordered = @($addrs | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }) +
               @($addrs | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 })
    $lastErr = 'FAIL'
    foreach ($addr in $ordered) {
        $remain = [int]($TimeoutMs - $sw.ElapsedMilliseconds)
        if ($remain -le 100) {
            $lastErr = 'FAIL (timeout)'
            break
        }
        $tcp = $null
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient($addr.AddressFamily)
            $ar = $tcp.BeginConnect($addr, $Port, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne($remain, $false)) {
                $tcp.EndConnect($ar)
                return 'ok'
            } else {
                $lastErr = 'FAIL (timeout)'
            }
        } catch {
            $lastErr = 'FAIL'
        } finally {
            if ($tcp) { try { $tcp.Close() } catch {} }
        }
    }
    return $lastErr
}

Say 'tcp_11010' ("{0}   ({1})" -f (Test-TcpPort -TargetHost $RelayHost -Port 11010 -TimeoutMs ($TimeoutSec * 1000)), $RelayHost)
Say 'tcp_443' ("{0}   (github.com)" -f (Test-TcpPort -TargetHost 'github.com' -Port 443 -TimeoutMs ($TimeoutSec * 1000)))

# UDP 与 NAT 类型（纯 .NET STUN，同一本地端口问两台 STUN 服务器）
$stunTimeoutMs = [math]::Min([math]::Max($TimeoutSec, 1), 3) * 1000
$stunServers = @(
    @{ Host = 'stun.l.google.com'; Port = 19302 },
    @{ Host = 'stun.cloudflare.com'; Port = 3478 }
)
$stunSeen = @()
$udp = $null
$rng = $null
try {
    $udp = New-Object System.Net.Sockets.UdpClient(0, [System.Net.Sockets.AddressFamily]::InterNetwork)
    try { [void]$udp.Client.IOControl(-1744830452, [byte[]]@(0), $null) } catch {}
    $udp.Client.SendTimeout = $stunTimeoutMs
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()

    foreach ($srv in $stunServers) {
        try {
            $dnsTask = [System.Net.Dns]::GetHostAddressesAsync($srv.Host)
            if (-not $dnsTask.Wait($stunTimeoutMs)) { continue }
            $ipv4 = $dnsTask.Result | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1
            if (-not $ipv4) { continue }

            $tx = New-Object byte[] 12
            $rng.GetBytes($tx)
            $req = [byte[]]@(0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42) + $tx
            $ep = New-Object System.Net.IPEndPoint($ipv4, $srv.Port)
            [void]$udp.Send($req, $req.Length, $ep)

            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            while ($sw.ElapsedMilliseconds -lt $stunTimeoutMs) {
                $remain = [int]($stunTimeoutMs - $sw.ElapsedMilliseconds)
                if ($remain -le 0) { break }
                $udp.Client.ReceiveTimeout = $remain
                $remote = New-Object System.Net.IPEndPoint([System.Net.IPAddress]::Any, 0)
                $data = $udp.Receive([ref]$remote)
                if ($data.Length -lt 20) { continue }
                if ($data[0] -ne 0x01 -or $data[1] -ne 0x01) { continue }
                if ($data[4] -ne 0x21 -or $data[5] -ne 0x12 -or $data[6] -ne 0xA4 -or $data[7] -ne 0x42) { continue }
                $txMatch = $true
                for ($k = 0; $k -lt 12; $k++) {
                    if ($data[8 + $k] -ne $tx[$k]) { $txMatch = $false; break }
                }
                if (-not $txMatch) { continue }

                $mapped = $null
                $i = 20
                while ($i + 4 -le $data.Length) {
                    $attrType = ([int]$data[$i] -shl 8) -bor [int]$data[$i + 1]
                    $attrLen = ([int]$data[$i + 2] -shl 8) -bor [int]$data[$i + 3]
                    if (($attrType -eq 0x0020 -or $attrType -eq 0x0001) -and $attrLen -ge 8 -and ($i + 4 + $attrLen -le $data.Length)) {
                        if ($data[$i + 5] -eq 0x01) {
                            $p = ([int]$data[$i + 6] -shl 8) -bor [int]$data[$i + 7]
                            $b0 = $data[$i + 8]; $b1 = $data[$i + 9]; $b2 = $data[$i + 10]; $b3 = $data[$i + 11]
                            if ($attrType -eq 0x0020) {
                                $p = $p -bxor 0x2112
                                $b0 = $b0 -bxor 0x21; $b1 = $b1 -bxor 0x12; $b2 = $b2 -bxor 0xA4; $b3 = $b3 -bxor 0x42
                            }
                            $mapped = [pscustomobject]@{
                                Host = $srv.Host
                                Ip   = "$b0.$b1.$b2.$b3"
                                Port = $p
                            }
                            break
                        }
                    }
                    $pad = (4 - ($attrLen % 4)) % 4
                    $i += 4 + $attrLen + $pad
                }
                if ($mapped) {
                    $stunSeen += $mapped
                    break
                }
            }
        } catch {}
    }
} catch {} finally {
    if ($rng) { try { $rng.Dispose() } catch {} }
    if ($udp) { try { $udp.Close() } catch {} }
}

if ($stunSeen.Count -eq 0) {
    Say 'udp_stun' 'FAIL   (UDP 可能被封，只能走 TCP/WSS)'
} else {
    foreach ($item in $stunSeen) {
        Say 'udp_stun' ("{0} sees {1}:{2}" -f $item.Host, $item.Ip, $item.Port)
    }
    if ($stunSeen.Count -ge 2) {
        if ($stunSeen[0].Ip -eq $stunSeen[1].Ip -and $stunSeen[0].Port -eq $stunSeen[1].Port) {
            Say 'nat' 'cone   (端口一致，容易 P2P 直连)'
        } else {
            Say 'nat' 'symmetric   (端口不同，直连难，多半要走中继)'
        }
    } else {
        Say 'nat' 'unknown   (仅收到 1 台 STUN 回复，无法判断 NAT 类型)'
    }
}

# Windows 安全状态（Defender 与防火墙，只读）
$defenderStatus = $null
if (Get-Command -Name 'Get-MpComputerStatus' -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($null -ne $mp -and $null -ne $mp.RealTimeProtectionEnabled) {
            $defenderStatus = if ($mp.RealTimeProtectionEnabled) { 'on' } else { 'off' }
        }
    } catch {}
}
if (-not $defenderStatus) {
    $wdSvc = try { Get-Service -Name 'WinDefend' -ErrorAction Stop } catch { $null }
    $avNames = @()
    try {
        $avNames = @(Get-CimInstance -Namespace 'root/SecurityCenter2' -ClassName 'AntiVirusProduct' -ErrorAction Stop |
            Where-Object { $_.displayName } |
            ForEach-Object { $_.displayName.Trim() } |
            Select-Object -Unique)
    } catch {}
    if ($wdSvc -and $wdSvc.Status -ne 'Running') {
        $defenderStatus = ("off   (WinDefend 服务状态: {0})" -f $wdSvc.Status)
    } elseif ($avNames.Count -gt 0) {
        $defenderStatus = ("unavailable   (检测到其他安全软件: {0})" -f ($avNames -join ', '))
    } elseif (-not $wdSvc) {
        $defenderStatus = 'unavailable   (Defender 未安装或已移除)'
    } else {
        $defenderStatus = 'unknown'
    }
}
Say 'defender_realtime' $defenderStatus

try {
    $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop)
    if ($fwProfiles.Count -gt 0) {
        $hasOutBlock = $false
        $fwParts = foreach ($fp in $fwProfiles) {
            $state = if ($fp.Enabled) { 'on' } else { 'off' }
            if ($fp.Enabled -and $fp.DefaultOutboundAction -eq 'Block') {
                $hasOutBlock = $true
                "{0}={1}(out:BLOCK)" -f $fp.Name, $state
            } else {
                "{0}={1}" -f $fp.Name, $state
            }
        }
        $fwNote = if ($hasOutBlock) { '出站默认拦截，需放行规则' } else { '出站默认放行' }
        Say 'firewall' ("{0}   ({1})" -f ($fwParts -join ' '), $fwNote)
    } else {
        Say 'firewall' 'unknown'
    }
} catch {
    Say 'firewall' 'unknown'
}

Write-Output '== done =='
