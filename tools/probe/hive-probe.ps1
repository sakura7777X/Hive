# Hive 环境体检（Windows）v1 —— 只读检查：不安装、不改系统，只在用户目录留一个小记号文件
# 用法：powershell -NoProfile -ExecutionPolicy Bypass -File hive-probe.ps1
param(
    [int]$TimeoutSec = 4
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

# 权限
$isAdmin = try {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {
    $false
}
Say 'admin' "$isAdmin"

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

# 代理与网络（后续提交完善）
$ErrorActionPreference = 'SilentlyContinue'
Say 'proxy' "$((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings').ProxyServer)"
Say 'tcp_11010' "$((Test-NetConnection public.easytier.cn -Port 11010 -WarningAction SilentlyContinue).TcpTestSucceeded)"
Say 'tcp_443' "$((Test-NetConnection github.com -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded)"
$trace = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 'https://www.cloudflare.com/cdn-cgi/trace').Content
Say 'public_ip' "$((($trace -split "`n") | Where-Object { $_ -match '^(ip|loc)=' }) -join ' ')"
Say 'defender_realtime' "$((Get-MpComputerStatus).RealTimeProtectionEnabled)"

Write-Output '== done =='
