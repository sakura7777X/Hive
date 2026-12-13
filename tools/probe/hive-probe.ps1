# Hive 环境体检（Windows）v1 —— 只读检查；在 PowerShell 里运行
$ErrorActionPreference = 'SilentlyContinue'
$os = Get-CimInstance Win32_OperatingSystem
"os: $($os.Caption) $($os.Version)"
"admin: $(([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))"
"cpu_mem: $([Environment]::ProcessorCount) cores / $([math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)) GB"
"uptime: $((Get-Date) - $os.LastBootUpTime)"
"proxy: $((Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings').ProxyServer)"
"tcp_11010: $((Test-NetConnection public.easytier.cn -Port 11010 -WarningAction SilentlyContinue).TcpTestSucceeded)"
"tcp_443: $((Test-NetConnection github.com -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded)"
$trace = (Invoke-WebRequest -UseBasicParsing -TimeoutSec 5 'https://www.cloudflare.com/cdn-cgi/trace').Content
"public_ip: $((($trace -split "`n") | Where-Object { $_ -match '^(ip|loc)=' }) -join ' ')"
"defender_realtime: $((Get-MpComputerStatus).RealTimeProtectionEnabled)"
