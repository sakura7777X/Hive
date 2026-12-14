# Mixed-mode and squatting checks on EasyTier v2.6.4, all on loopback (results:
# docs/findings/shared-secret-lab.md). Question: can the VPS nodes stay in secure mode while members
# use plain shared-secret mode, and what does a wrong-secret node with our network name do?
#   M2  S2-like node (secret + secure mode, relays data, whitelist = main + lines) as the only path:
#       (a) two PLAIN members of the main network, no listener, no p2p: does data flow?
#       (b) a PLAIN private line (foreign network on S2): does data flow?
#       (c) a SECURE private line (secret holder + credential member) through the same S2: data?
#   M2 control: the same as (a) with the relay node in plain mode.
#   M3  plain network on a plain public node that restarts: members come back; with a wrong-secret node
#       of the same name around, who gets back onto the node first?
#   M4  secure network on a secure public node: a wrong-secret node with the same name got there first.
# (An earlier M1 - secure S1 introducing plain members - was dropped: started from a TOML file with
#  --secure-mode it had no key pair, so it proved nothing; M2a answers the same question.)
# Secrets random per run, never printed.
$ErrorActionPreference = "Stop"
$root = Join-Path $PSScriptRoot "..\.bin\v2.6.4\easytier-windows-x86_64"
$core = Join-Path $root "easytier-core.exe"; $cli = Join-Path $root "easytier-cli.exe"
$py = (Get-Command python).Source; $helpers = Join-Path $PSScriptRoot "helpers.py"
function New-Rand([int]$n) { -join ((48..57) + (65..90) + (97..122) | Get-Random -Count $n | ForEach-Object { [char]$_ }) }
$procs = New-Object System.Collections.ArrayList
function Start-Core([string[]]$a) { $p = Start-Process -FilePath $core -ArgumentList $a -PassThru -WindowStyle Hidden; [void]$procs.Add($p); $p }
function J([int]$rpc, [string[]]$what) {
  try { $j = & $cli -p "127.0.0.1:$rpc" -o json @what 2>$null | Out-String; if ($j.Trim()) { return @($j | ConvertFrom-Json) } } catch {}
  @()
}
function Hosts([int]$rpc) { @(J $rpc @("route", "list") | ForEach-Object { $_.hostname }) }
function Wait-Host([int]$rpc, [string]$h, [int]$secs) {
  $t0 = Get-Date
  while (((Get-Date) - $t0).TotalSeconds -lt $secs) { if ((Hosts $rpc) -contains $h) { return [math]::Round(((Get-Date) - $t0).TotalSeconds, 1) }; Start-Sleep -Milliseconds 500 }
  -1
}
function Get-Data([int]$socks, [string]$ip) {
  for ($i = 0; $i -lt 3; $i++) { $r = (& $py -I $helpers get $socks $ip 47680 2>&1 | Out-String).Trim(); if ($r -eq "262144") { return $r }; Start-Sleep 3 }
  $r
}
$common = @("--rpc-portal-whitelist", "127.0.0.1/32", "--no-tun", "--bind-device", "false", "--disable-upnp", "--console-log-level", "error")
# Plain member. $listen = "" for none.
function Plain([string]$net, [string]$sec, [string]$ip, [string]$h, [int]$rpc, [string]$peer, [string]$listen, [bool]$p2p, [int]$socks) {
  $a = @("--network-name", $net, "--network-secret", $sec, "-i", $ip, "--hostname", $h, "-p", $peer, "-r", "127.0.0.1:$rpc",
    "--private-mode", "true", "--tcp-whitelist", "47680", "--socks5", "$socks") + $common
  if ($listen) { $a += @("-l", $listen) } else { $a += @("--no-listener") }
  if (-not $p2p) { $a += @("--disable-p2p", "true") }
  Start-Core $a
}
$out = [ordered]@{}
$sender = Start-Process -FilePath $py -ArgumentList @("-I", $helpers, "sender", "47680") -PassThru -WindowStyle Hidden
try {
  # ---- M2: secure S2-like relay, plain/secure clients with no other path
  $n2 = "hv" + (New-Rand 10); $s2 = New-Rand 32; $line = "hv" + (New-Rand 10); $ls = New-Rand 32; $sline = "hv" + (New-Rand 10); $ss = New-Rand 32
  Start-Core (@("--network-name", $n2, "--network-secret", $s2, "--secure-mode", "true", "--hostname", "S2", "-l", "tcp://127.0.0.1:47750",
      "-r", "127.0.0.1:47740", "--relay-network-whitelist", $n2, $line, $sline, "--relay-all-peer-rpc", "true") + $common) | Out-Null
  Start-Sleep 2
  Plain $n2 $s2 "10.88.1.2/24" "r1" 47741 "tcp://127.0.0.1:47750" "" $false 47731 | Out-Null
  Plain $n2 $s2 "10.88.1.3/24" "r2" 47742 "tcp://127.0.0.1:47750" "" $false 47732 | Out-Null
  $out.M2a_r1_sees_r2_secs = Wait-Host 47741 "r2" 40
  $out.M2a_data = Get-Data 47731 "10.88.1.3"
  $out.M2a_r1_peers = (@(J 47741 @("peer", "list") | ForEach-Object { "$($_.hostname):$($_.cost)" }) -join ",")
  Plain $line $ls "10.89.1.1/29" "lb" 47743 "tcp://127.0.0.1:47750" "" $false 47733 | Out-Null
  Plain $line $ls "10.89.1.2/29" "lc" 47744 "tcp://127.0.0.1:47750" "" $false 47734 | Out-Null
  $out.M2b_lb_sees_lc_secs = Wait-Host 47743 "lc" 40
  $out.M2b_data = Get-Data 47733 "10.89.1.2"
  # secure line: secret holder (secure) + credential member
  Start-Core (@("--network-name", $sline, "--network-secret", $ss, "--secure-mode", "true", "-i", "10.89.2.1/29", "--hostname", "sb",
      "-p", "tcp://127.0.0.1:47750", "-r", "127.0.0.1:47745", "--no-listener", "--disable-p2p", "true", "--private-mode", "true",
      "--tcp-whitelist", "47680", "--socks5", "47735") + $common) | Out-Null
  Start-Sleep 4
  $cred = (& $cli -p "127.0.0.1:47745" -o json credential generate --ttl 3600 2>$null | Out-String | ConvertFrom-Json)
  $credSecret = $cred.credential_secret
  $env:ET_CREDENTIAL = $credSecret
  Start-Core (@("--network-name", $sline, "-i", "10.89.2.2/29", "--hostname", "sc", "-p", "tcp://127.0.0.1:47750", "-r", "127.0.0.1:47746",
      "--no-listener", "--disable-p2p", "true", "--private-mode", "true", "--tcp-whitelist", "47680", "--socks5", "47736") + $common) | Out-Null
  Remove-Item Env:ET_CREDENTIAL
  $out.M2c_credential_issued = [bool]$credSecret
  $out.M2c_sb_sees_sc_secs = Wait-Host 47745 "sc" 40
  $out.M2c_data = Get-Data 47735 "10.89.2.2"

  # ---- M2 control: the same as M2a with the relay node in PLAIN mode
  $n0 = "hv" + (New-Rand 10); $s0 = New-Rand 32
  Start-Core (@("--network-name", $n0, "--network-secret", $s0, "--hostname", "S2p", "-l", "tcp://127.0.0.1:47760",
      "-r", "127.0.0.1:47770", "--relay-network-whitelist", $n0, "--relay-all-peer-rpc", "true") + $common) | Out-Null
  Start-Sleep 2
  Plain $n0 $s0 "10.88.5.2/24" "o1" 47771 "tcp://127.0.0.1:47760" "" $false 47761 | Out-Null
  Plain $n0 $s0 "10.88.5.3/24" "o2" 47772 "tcp://127.0.0.1:47760" "" $false 47762 | Out-Null
  $out.M2ctl_o1_sees_o2_secs = Wait-Host 47771 "o2" 40
  $out.M2ctl_data = Get-Data 47761 "10.88.5.3"

  # ---- M3: plain network on a plain P; P restarts. Without a squatter, do members come back?
  #      Then with a wrong-secret node of the same name present, restart P again.
  $pn = "pub" + (New-Rand 8)
  function Start-PlainP { Start-Core (@("--network-name", $pn, "--network-secret", "x$pn", "-l", "tcp://127.0.0.1:47790", "-r", "127.0.0.1:47780", "--hostname", "P") + $common) }
  $P = Start-PlainP; Start-Sleep 2
  $n3 = "hv" + (New-Rand 10); $s3 = New-Rand 32
  Plain $n3 $s3 "10.88.3.2/24" "q1" 47781 "tcp://127.0.0.1:47790" "" $false 47791 | Out-Null
  Plain $n3 $s3 "10.88.3.3/24" "q2" 47782 "tcp://127.0.0.1:47790" "" $false 47792 | Out-Null
  $out.M3_before = Get-Data 47791 "10.88.3.3"
  Stop-Process -Id $P.Id -Force; Start-Sleep 5; $P = Start-PlainP
  $out.M3_back_secs_no_squatter = Wait-Host 47781 "q2" 90
  Plain $n3 (New-Rand 32) "10.88.3.9/24" "q9wrong" 47783 "tcp://127.0.0.1:47790" "" $false 47793 | Out-Null
  Start-Sleep 5
  $out.M3_q1_still_sees_q2 = (Hosts 47781) -contains "q2"
  $ok = 0
  for ($i = 0; $i -lt 3; $i++) {
    Stop-Process -Id $P.Id -Force; Start-Sleep 5; $P = Start-PlainP
    if ((Wait-Host 47781 "q2" 60) -ge 0) { $ok++ }
  }
  $out.M3_back_after_restart_with_squatter = "$ok of 3"
  $out.M3_foreign_on_P = (@(J 47780 @("peer", "list-foreign") | ForEach-Object { $_ | ConvertTo-Json -Compress -Depth 2 }) -join " | ").Length

  # ---- M4: secure network (secret holder + credential member) on a SECURE P; a squatter with the
  #      same name and a random secret reaches P first.
  $pn4 = "pub" + (New-Rand 8)
  Start-Core (@("--network-name", $pn4, "--network-secret", "x$pn4", "--secure-mode", "true", "-l", "tcp://127.0.0.1:47795", "-r", "127.0.0.1:47785", "--hostname", "P4") + $common) | Out-Null
  Start-Sleep 2
  $n4 = "hv" + (New-Rand 10); $s4 = New-Rand 32
  Start-Core (@("--network-name", $n4, "--network-secret", (New-Rand 32), "--secure-mode", "true", "-i", "10.88.4.9/24", "--hostname", "w4",
      "-p", "tcp://127.0.0.1:47795", "-r", "127.0.0.1:47786", "--no-listener", "--disable-p2p", "true") + $common) | Out-Null
  Start-Sleep 5
  Start-Core (@("--network-name", $n4, "--network-secret", $s4, "--secure-mode", "true", "-i", "10.88.4.1/24", "--hostname", "k4",
      "-p", "tcp://127.0.0.1:47795", "-r", "127.0.0.1:47787", "--no-listener", "--disable-p2p", "true", "--private-mode", "true",
      "--tcp-whitelist", "47680", "--socks5", "47797") + $common) | Out-Null
  Start-Sleep 4
  $c4 = (& $cli -p "127.0.0.1:47787" -o json credential generate --ttl 3600 2>$null | Out-String | ConvertFrom-Json).credential_secret
  $env:ET_CREDENTIAL = $c4
  Start-Core (@("--network-name", $n4, "-i", "10.88.4.2/24", "--hostname", "u4", "-p", "tcp://127.0.0.1:47795", "-r", "127.0.0.1:47788",
      "--no-listener", "--disable-p2p", "true", "--private-mode", "true", "--tcp-whitelist", "47680", "--socks5", "47798") + $common) | Out-Null
  Remove-Item Env:ET_CREDENTIAL
  $out.M4_k4_sees_u4_secs = Wait-Host 47787 "u4" 40
  $out.M4_k4_peers = (@(J 47787 @("peer", "list") | ForEach-Object { $_.hostname }) -join ",")
}
finally {
  $procs | ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }
  Stop-Process -Id $sender.Id -Force -ErrorAction SilentlyContinue
  Remove-Item Env:ET_CREDENTIAL -ErrorAction SilentlyContinue
}
$out.GetEnumerator() | ForEach-Object { "{0} = {1}" -f $_.Key, $_.Value }
