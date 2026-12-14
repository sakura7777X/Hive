# Which community EasyTier relays work for Hive? (docs/findings/community-relays.md)
#
# Hive members join in secure mode, and a relay that does not speak secure mode refuses
# them. For each relay this starts two throwaway nodes of a random network (random name and
# secret, nothing of yours), each connected ONLY to that relay with direct paths disabled,
# and reports whether they find each other through it. Nothing is left running afterwards.
#
#   powershell -ExecutionPolicy Bypass -File tools\lab\probe-relays.ps1 -Relays tcp://a:11010,wss://b:443
#
# Needs the pinned EasyTier build in tools\lab\.bin (get-easytier.ps1 downloads and checks it).
param(
  [Parameter(Mandatory = $true)][string[]]$Relays,
  [int]$TimeoutSecs = 30
)
$ErrorActionPreference = "Stop"
$bin = Join-Path $PSScriptRoot ".bin\v2.6.4\easytier-windows-x86_64"
$core = Join-Path $bin "easytier-core.exe"
$cli = Join-Path $bin "easytier-cli.exe"
if (-not (Test-Path $core)) { throw "Run tools\lab\get-easytier.ps1 first." }

function New-Random([int]$n) { -join ((48..57) + (97..122) | Get-Random -Count $n | ForEach-Object { [char]$_ }) }

$results = @()
foreach ($relay in $Relays) {
  $name = "probe-" + (New-Random 10)
  $secret = New-Random 24
  $nodes = @(@{ h = "probe-a"; ip = "10.233.7.1/24"; r = 47401 }, @{ h = "probe-b"; ip = "10.233.7.2/24"; r = 47402 })
  $procs = @()
  try {
    foreach ($n in $nodes) {
      $args = @("--network-name", $name, "--network-secret", $secret, "-p", $relay, "--no-tun", "--no-listener",
        "-r", "127.0.0.1:$($n.r)", "--rpc-portal-whitelist", "127.0.0.1/32", "--console-log-level", "error",
        "--disable-upnp", "--hostname", $n.h, "-i", $n.ip, "--secure-mode", "true",
        "--disable-p2p", "true", "--disable-udp-hole-punching", "true")
      $procs += Start-Process -FilePath $core -ArgumentList $args -PassThru -WindowStyle Hidden
    }
    $joined = $false; $found = $false; $via = ""; $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt $TimeoutSecs) {
      Start-Sleep -Milliseconds 800
      try {
        $peers = & $cli -p "127.0.0.1:47401" -o json peer list 2>$null | ConvertFrom-Json
        if ($peers | Where-Object { $_.hostname -like "PublicServer_*" -and $_.cost -eq "p2p" }) { $joined = $true }
        $b = & $cli -p "127.0.0.1:47401" -o json route list 2>$null | ConvertFrom-Json | Where-Object { $_.hostname -eq "probe-b" }
        if ($b) { $found = $true; $via = $b.next_hop_hostname; break }
      } catch {}
    }
    $results += [pscustomobject]@{
      relay = $relay; accepts_secure_mode = $joined; members_meet = $found
      seconds = [math]::Round(((Get-Date) - $t0).TotalSeconds, 1); relay_name = $via
    }
  }
  finally {
    $procs | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 300
  }
}
$results | Format-Table -AutoSize | Out-String -Width 200
