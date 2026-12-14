# Shared-secret (plain mode) validations on EasyTier v2.6.4, all on loopback
# (results: docs/findings/shared-secret-lab.md; needs python and tools\lab\get-easytier.ps1).
#   V1  network_secret = "${ENV}" placeholder expands in plain mode (TOML member meets a CLI member
#       that has the literal secret; a wrong-secret node with the same name stays out); data flows
#       through the "public" node P (members have no listener, no p2p).
#   V2  two plain-secret networks in one --config-dir process both work, and recover after P restarts.
#   V3  networks with different names on the same P do not see each other; a wrong-secret node that
#       reaches P FIRST with a network name: can the real members still meet through P?
# Secrets are random per run and never printed.
$ErrorActionPreference = "Stop"
$root = Join-Path $PSScriptRoot "..\.bin\v2.6.4\easytier-windows-x86_64"
$core = Join-Path $root "easytier-core.exe"; $cli = Join-Path $root "easytier-cli.exe"
$work = Join-Path $env:TEMP "hive-shared-lab"; Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $work | Out-Null
$py = (Get-Command python).Source; $helpers = Join-Path $PSScriptRoot "helpers.py"
function New-Rand([int]$n) { -join ((48..57) + (65..90) + (97..122) | Get-Random -Count $n | ForEach-Object { [char]$_ }) }
$procs = New-Object System.Collections.ArrayList
function Start-Core([string[]]$a) { $p = Start-Process -FilePath $core -ArgumentList $a -PassThru -WindowStyle Hidden; [void]$procs.Add($p); $p }
function J([int]$rpc, [string]$inst, [string[]]$what) {
  $a = @("-p", "127.0.0.1:$rpc", "-o", "json"); if ($inst) { $a += @("-n", $inst) }
  try { $j = & $cli @a @what 2>$null | Out-String; if ($j.Trim()) { return @($j | ConvertFrom-Json) } } catch {}
  @()
}
function Hosts([int]$rpc, [string]$inst) { @(J $rpc $inst @("route", "list") | ForEach-Object { $_.hostname }) }
function Wait-Host([int]$rpc, [string]$inst, [string]$h, [int]$secs) {
  $t0 = Get-Date
  while (((Get-Date) - $t0).TotalSeconds -lt $secs) { if ((Hosts $rpc $inst) -contains $h) { return [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }; Start-Sleep -Milliseconds 500 }
  -1
}
function Get-Data([int]$socks, [string]$ip) { (& $py -I $helpers get $socks $ip 47680 2>&1 | Out-String).Trim() }
function Toml([string]$inst, [string]$hostn, [string]$ip, [string]$net, [string]$envKey, [int]$socks) {
  @"
instance_name = "$inst"
hostname = "$hostn"
ipv4 = "$ip"
dhcp = false
listeners = []
socks5_proxy = "socks5://127.0.0.1:$socks"
tcp_whitelist = ["47680"]
udp_whitelist = ["9"]

[network_identity]
network_name = "$net"
network_secret = "`${$envKey}"

[[peer]]
uri = "tcp://127.0.0.1:47610"

[flags]
no_tun = true
private_mode = true
disable_upnp = true
disable_p2p = true
bind_device = false
"@
}
# A plain CLI member: literal secret on the command line, no listener, no p2p.
function Member([string]$net, [string]$sec, [string]$ip, [string]$hostn, [int]$rpc) {
  Start-Core @("--network-name", $net, "--network-secret", $sec, "-i", $ip, "--hostname", $hostn,
    "-p", "tcp://127.0.0.1:47610", "-r", "127.0.0.1:$rpc", "--rpc-portal-whitelist", "127.0.0.1/32",
    "--no-tun", "--no-listener", "--disable-p2p", "true", "--private-mode", "true", "--tcp-whitelist", "47680",
    "--bind-device", "false", "--disable-upnp", "--console-log-level", "error")
}
function Start-P { Start-Core @("--network-name", ("pub" + (New-Rand 8)), "--network-secret", (New-Rand 20), "-l", "tcp://127.0.0.1:47610",
    "-r", "127.0.0.1:47600", "--rpc-portal-whitelist", "127.0.0.1/32", "--hostname", "P", "--no-tun",
    "--bind-device", "false", "--disable-upnp", "--console-log-level", "error") }
$out = [ordered]@{}
$sender = Start-Process -FilePath $py -ArgumentList @("-I", $helpers, "sender", "47680") -PassThru -WindowStyle Hidden
try {
  $P = Start-P; Start-Sleep 2

  # ---- V1
  $n1 = "hive" + (New-Rand 10); $s1 = New-Rand 32
  New-Item -ItemType Directory -Force "$work\a1" | Out-Null
  Set-Content -Encoding ascii "$work\a1\main.toml" (Toml "main" "a1" "10.88.0.1/24" $n1 "HIVE_ET_SECRET_MAIN" 47621)
  $env:HIVE_ET_SECRET_MAIN = $s1
  Start-Core @("-c", "$work\a1\main.toml", "-r", "127.0.0.1:47601", "--rpc-portal-whitelist", "127.0.0.1/32", "--console-log-level", "error") | Out-Null
  Remove-Item Env:HIVE_ET_SECRET_MAIN
  Member $n1 $s1 "10.88.0.2/24" "a2" 47602 | Out-Null
  $out.V1_a1_sees_a2_secs = Wait-Host 47601 "" "a2" 30
  $out.V1_data_bytes_a1_to_a2 = Get-Data 47621 "10.88.0.2"
  Member $n1 (New-Rand 32) "10.88.0.3/24" "a3wrong" 47603 | Out-Null
  Start-Sleep 12
  $out.V1_wrong_secret_seen_by_a1 = (Hosts 47601 "") -contains "a3wrong"
  $out.V1_a3_sees = (Hosts 47603 "") -join ","
  $out.V1_a1_still_sees_a2 = (Hosts 47601 "") -contains "a2"

  # ---- V2: one process, two plain networks
  $n3 = "hive" + (New-Rand 10); $s3 = New-Rand 32; $n4 = "line" + (New-Rand 10); $s4 = New-Rand 32
  New-Item -ItemType Directory -Force "$work\m\conf.d" | Out-Null
  Set-Content -Encoding ascii "$work\m\conf.d\main.toml" (Toml "main" "m" "10.88.0.10/24" $n3 "HIVE_ET_SECRET_MAIN" 47631)
  Set-Content -Encoding ascii "$work\m\conf.d\cline-x.toml" (Toml "cline-x" "m" "10.89.1.1/29" $n4 "HIVE_ET_SECRET_CLINE_X" 47632)
  $env:HIVE_ET_SECRET_MAIN = $s3; $env:HIVE_ET_SECRET_CLINE_X = $s4
  Start-Core @("--config-dir", "$work\m\conf.d", "-r", "127.0.0.1:47611", "--rpc-portal-whitelist", "127.0.0.1/32", "--console-log-level", "error") | Out-Null
  Remove-Item Env:HIVE_ET_SECRET_MAIN; Remove-Item Env:HIVE_ET_SECRET_CLINE_X
  Member $n3 $s3 "10.88.0.11/24" "d3" 47612 | Out-Null
  Member $n4 $s4 "10.89.1.2/29" "d4" 47613 | Out-Null
  $out.V2_main_sees_d3_secs = Wait-Host 47611 "main" "d3" 30
  $out.V2_line_sees_d4_secs = Wait-Host 47611 "cline-x" "d4" 30
  $out.V2_main_data = Get-Data 47631 "10.88.0.11"
  $out.V2_line_data = Get-Data 47632 "10.89.1.2"
  $out.V2_main_sees_line_peer = (Hosts 47611 "main") -contains "d4"

  # ---- V3a: different names on one P stay apart
  $out.V3_a1_sees_other_networks = ((Hosts 47601 "") | Where-Object { $_ -in @("m", "d3", "d4") }) -join ","

  # ---- V2b: P restarts; do both networks of the multi-network process (and V1) come back?
  Stop-Process -Id $P.Id -Force; Start-Sleep 5
  $P = Start-P
  $t0 = Get-Date
  $out.V2b_main_back_secs = -1; $out.V2b_line_back_secs = -1; $out.V1b_back_secs = -1
  while (((Get-Date) - $t0).TotalSeconds -lt 120) {
    Start-Sleep 2; $s = [math]::Round(((Get-Date) - $t0).TotalSeconds, 0)
    if ($out.V2b_main_back_secs -lt 0 -and (Get-Data 47631 "10.88.0.11") -eq "262144") { $out.V2b_main_back_secs = $s }
    if ($out.V2b_line_back_secs -lt 0 -and (Get-Data 47632 "10.89.1.2") -eq "262144") { $out.V2b_line_back_secs = $s }
    if ($out.V1b_back_secs -lt 0 -and (Get-Data 47621 "10.88.0.2") -eq "262144") { $out.V1b_back_secs = $s }
    if ($out.V2b_main_back_secs -ge 0 -and $out.V2b_line_back_secs -ge 0 -and $out.V1b_back_secs -ge 0) { break }
  }

  # ---- V3b: a wrong-secret node reaches P first with a network name
  $n5 = "hive" + (New-Rand 10); $s5 = New-Rand 32
  Member $n5 (New-Rand 32) "10.88.0.30/24" "squat" 47624 | Out-Null
  Start-Sleep 6
  Member $n5 $s5 "10.88.0.31/24" "e1" 47622 | Out-Null
  Member $n5 $s5 "10.88.0.32/24" "e2" 47623 | Out-Null
  $out.V3b_e1_sees_e2_secs = Wait-Host 47622 "" "e2" 40
  $out.V3b_e1_peers = (@(J 47622 "" @("peer", "list") | ForEach-Object { $_.hostname }) -join ",")
  $out.V3b_squat_peers = (@(J 47624 "" @("peer", "list") | ForEach-Object { $_.hostname }) -join ",")
}
finally {
  $procs | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
  Stop-Process -Id $sender.Id -Force -ErrorAction SilentlyContinue
  Remove-Item Env:HIVE_ET_SECRET_MAIN -ErrorAction SilentlyContinue; Remove-Item Env:HIVE_ET_SECRET_CLINE_X -ErrorAction SilentlyContinue
}
$out.GetEnumerator() | ForEach-Object { "{0} = {1}" -f $_.Key, $_.Value }
