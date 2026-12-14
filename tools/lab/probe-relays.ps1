# Which community EasyTier relays work for Hive, and do they really carry data?
# (results: docs/findings/community-relays.md)
#
# Everything runs on throwaway networks (random name and secret, nothing of yours) and nothing
# is left running afterwards. For each relay:
#   1. join   - one node in secure mode and one in plain (shared-secret) mode: does it take us in?
#               A relay that has not switched secure mode on refuses secure-mode members, and
#               Hive members are secure-mode members.
#   2. data   - two nodes that can ONLY meet through that relay (no listener, no p2p, no hole
#               punching). Node A forwards 127.0.0.1:47481 to B's virtual IP; B (no TUN) hands the
#               connection to a small local sender that streams 2 MB. If bytes arrive, the relay
#               relays data (not just "introduces" peers). Secure mode when the relay accepts it,
#               plain mode otherwise.
#
#   powershell -ExecutionPolicy Bypass -File tools\lab\probe-relays.ps1 -Relays tcp://a:11010,wss://b:443
#
# Speeds depend on where this computer is: run it from the network the devices will use.
# Needs the pinned EasyTier build in tools\lab\.bin (get-easytier.ps1 downloads and checks it).
param(
  [Parameter(Mandatory = $true)][string[]]$Relays,
  [int]$TimeoutSecs = 25,
  [switch]$SkipData
)
$ErrorActionPreference = "Stop"
$Relays = @($Relays | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$bin = Join-Path $PSScriptRoot ".bin\v2.6.4\easytier-windows-x86_64"
$core = Join-Path $bin "easytier-core.exe"
$cli = Join-Path $bin "easytier-cli.exe"
if (-not (Test-Path $core)) { throw "Run tools\lab\get-easytier.ps1 first." }

function New-Random([int]$n) { -join ((48..57) + (97..122) | Get-Random -Count $n | ForEach-Object { [char]$_ }) }
function Get-Json([int]$rpc, [string[]]$what) {
  try { $j = & $cli -p "127.0.0.1:$rpc" -o json @what 2>$null | Out-String; if ($j.Trim()) { return ($j | ConvertFrom-Json) } } catch {}
  return @()
}
function Get-Relay([int]$rpc) {
  @(Get-Json $rpc @("peer", "list") | Where-Object { $_.hostname -like "PublicServer_*" -and $_.cost -eq "p2p" }) | Select-Object -First 1
}
$base = @("--no-tun", "--no-listener", "--rpc-portal-whitelist", "127.0.0.1/32", "--console-log-level", "error", "--disable-upnp")

# ---- 1. join, all relays at once, secure then plain ----
$rows = [ordered]@{}
foreach ($r in $Relays) { $rows[$r] = [ordered]@{ relay = $r; name = ""; version = ""; secure = $false; plain = $false; data = "-" } }
foreach ($secure in @($true, $false)) {
  $runs = @(); $i = 0
  try {
    foreach ($r in $Relays) {
      $rpc = 47500 + $i; $i++
      $a = @("--network-name", ("probe-" + (New-Random 10)), "--network-secret", (New-Random 24), "-p", $r,
        "-r", "127.0.0.1:$rpc", "--hostname", "probe") + $base
      if ($secure) { $a += @("--secure-mode", "true") }
      $runs += [pscustomobject]@{ relay = $r; rpc = $rpc; ok = $false
        proc = (Start-Process -FilePath $core -ArgumentList $a -PassThru -WindowStyle Hidden) }
    }
    $t0 = Get-Date
    while (((Get-Date) - $t0).TotalSeconds -lt $TimeoutSecs -and @($runs | Where-Object { -not $_.ok }).Count -gt 0) {
      Start-Sleep -Milliseconds 700
      foreach ($run in @($runs | Where-Object { -not $_.ok })) {
        $p = Get-Relay $run.rpc
        if ($p) {
          $run.ok = $true
          $row = $rows[$run.relay]
          if ($secure) { $row.secure = $true } else { $row.plain = $true }
          $row.name = $p.hostname -replace "^PublicServer_", ""; $row.version = $p.version
        }
      }
    }
  }
  finally { $runs | ForEach-Object { Stop-Process -Id $_.proc.Id -Force -ErrorAction SilentlyContinue } }
  Start-Sleep -Milliseconds 800
}

# ---- 2. data, one relay at a time ----
if (-not $SkipData) {
  # Local sender: every connection to 127.0.0.1:47480 gets 2 MB of random bytes. The listener is
  # owned here so that stopping it ends the sender's loop.
  $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 47480); $listener.Start()
  $sender = [powershell]::Create().AddScript({
      param($l)
      $buf = New-Object byte[] (2MB); (New-Object Random).NextBytes($buf)
      while ($true) {
        try { $c = $l.AcceptTcpClient() } catch { break }
        try { $s = $c.GetStream(); $s.Write($buf, 0, $buf.Length); $s.Flush() } catch {} finally { $c.Close() }
      }
    }).AddArgument($listener)
  $handle = $sender.BeginInvoke()
  try {
    foreach ($row in @($rows.Values | Where-Object { $_.secure -or $_.plain })) {
      $common = @("--network-name", ("probe-" + (New-Random 10)), "--network-secret", (New-Random 24), "-p", $row.relay,
        "--disable-p2p", "true", "--disable-udp-hole-punching", "true", "--disable-tcp-hole-punching", "true") + $base
      if ($row.secure) { $common += @("--secure-mode", "true") }
      $pa = Start-Process -FilePath $core -PassThru -WindowStyle Hidden -ArgumentList ($common + @("-r", "127.0.0.1:47401",
          "--hostname", "probe-a", "-i", "10.233.7.1/24", "--port-forward", "tcp://127.0.0.1:47481/10.233.7.2:47480"))
      $pb = Start-Process -FilePath $core -PassThru -WindowStyle Hidden -ArgumentList ($common + @("-r", "127.0.0.1:47402",
          "--hostname", "probe-b", "-i", "10.233.7.2/24", "--tcp-whitelist", "47480"))
      $row.data = "no"
      try {
        $t0 = Get-Date; $met = $false
        while (-not $met -and ((Get-Date) - $t0).TotalSeconds -lt $TimeoutSecs) {
          Start-Sleep -Milliseconds 700
          $met = [bool](@(Get-Json 47401 @("route", "list") | Where-Object { $_.hostname -eq "probe-b" }).Count)
        }
        if (-not $met) { $row.data = "peers never met" }
        $tries = 0
        while ($met -and $tries -lt 4) {
          $tries++
          $c = [System.Net.Sockets.TcpClient]::new()
          try {
            $c.Connect("127.0.0.1", 47481); $s = $c.GetStream(); $s.ReadTimeout = 8000
            $buf = New-Object byte[] 65536; $total = 0; $first = $null; $sw = [Diagnostics.Stopwatch]::StartNew()
            while ($sw.Elapsed.TotalSeconds -lt 25) {
              try { $n = $s.Read($buf, 0, $buf.Length) } catch { break }
              if ($n -le 0) { break }
              if ($null -eq $first) { $first = $sw.ElapsedMilliseconds }
              $total += $n
            }
            if ($total -gt 0) {
              $kbs = [math]::Round($total / 1KB / [math]::Max(0.001, $sw.Elapsed.TotalSeconds))
              $row.data = "{0:N1} MB, {1} KB/s, first byte {2} ms{3}" -f ($total / 1MB), $kbs, $first, $(if ($total -lt 2MB) { " (stopped at 25 s)" } else { "" })
              break
            }
          }
          catch {}
          finally { $c.Close() }
          Start-Sleep -Seconds 2
        }
      }
      finally {
        Stop-Process -Id $pa.Id -Force -ErrorAction SilentlyContinue
        Stop-Process -Id $pb.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
      }
    }
  }
  finally {
    $listener.Stop()
    if ($handle.AsyncWaitHandle.WaitOne(5000)) { $sender.Dispose() }
  }
}

$rows.Values | ForEach-Object { [pscustomobject]$_ } | Format-Table -AutoSize | Out-String -Width 240
