# Hive agent installer for Windows (plan §8.1, §14). Run in an elevated PowerShell:
#
#   $env:HIVE_RELEASE_BASE_URL = "https://<where the release files are>"
#   powershell -ExecutionPolicy Bypass -File install.ps1 [-Compact]
#
# What it does, and nothing else:
#   1. downloads hive-agent.exe and hive.exe from HIVE_RELEASE_BASE_URL and checks them
#      against that release's SHA256SUMS;
#   2. downloads the pinned official EasyTier build from GitHub and checks its SHA-256;
#   3. installs them under "C:\Program Files\Hive" and adds that folder to the PATH;
#   4. registers the agent as a Windows service (`hive-agent install`) and starts it.
# It does not add antivirus exclusions (decision D-09: optional and explained, never automatic).
# Join the network afterwards with `hive enroll <invite code>`.
param([switch]$Compact)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$base = $env:HIVE_RELEASE_BASE_URL
if (-not $base) { throw "Set HIVE_RELEASE_BASE_URL to the release location first." }
$base = $base.TrimEnd("/")
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Please run this in PowerShell opened as administrator."
}

$target = "x86_64-pc-windows-msvc"
$agent = if ($Compact) { "hive-agent-compact-$target.exe" } else { "hive-agent-$target.exe" }
$etVersion = "2.6.4"
$etZip = "easytier-windows-x86_64-v$etVersion.zip"
$etSha = "27af91e270e554709b048bd32327fefd2dfce5062ae1e8701af7550c6f525f84"
$prefix = Join-Path $env:ProgramFiles "Hive"
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("hive-install-" + [Guid]::NewGuid())
New-Item -ItemType Directory -Force $tmp | Out-Null

function Get-File($url, $path) {
  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $path
}
function Assert-Hash($path, $want) {
  $got = (Get-FileHash -Algorithm SHA256 $path).Hash.ToLowerInvariant()
  if ($got -ne $want.ToLowerInvariant()) { throw "Checksum mismatch for $(Split-Path -Leaf $path): refusing to install." }
}
function Test-HiveEasyTierPath($processPath, $installPrefix) {
  if ([string]::IsNullOrWhiteSpace($processPath) -or [string]::IsNullOrWhiteSpace($installPrefix)) {
    return $false
  }
  try {
    $normProc = [IO.Path]::GetFullPath($processPath)
    $targets = @(
      [IO.Path]::GetFullPath((Join-Path $installPrefix "easytier\easytier-core.exe")),
      [IO.Path]::GetFullPath((Join-Path $installPrefix "easytier\easytier-cli.exe"))
    )
  }
  catch {
    return $false
  }
  foreach ($t in $targets) {
    if ([string]::Equals($normProc, $t, [StringComparison]::OrdinalIgnoreCase)) {
      return $true
    }
  }
  return $false
}

try {
  Write-Host "Downloading Hive for $target ..."
  Get-File "$base/SHA256SUMS" (Join-Path $tmp "SHA256SUMS")
  $sums = Get-Content (Join-Path $tmp "SHA256SUMS")
  foreach ($f in @($agent, "hive-$target.exe")) {
    Get-File "$base/$f" (Join-Path $tmp $f)
    $line = $sums | Where-Object { ($_ -split "\s+\*?")[1] -eq $f } | Select-Object -First 1
    if (-not $line) { throw "$f is not listed in SHA256SUMS." }
    Assert-Hash (Join-Path $tmp $f) ($line -split "\s+")[0]
  }

  Write-Host "Downloading EasyTier $etVersion (official build) ..."
  Get-File "https://github.com/EasyTier/EasyTier/releases/download/v$etVersion/$etZip" (Join-Path $tmp $etZip)
  Assert-Hash (Join-Path $tmp $etZip) $etSha
  Expand-Archive -Path (Join-Path $tmp $etZip) -DestinationPath (Join-Path $tmp "et") -Force

  Write-Host "Installing into $prefix ..."
  # Installing again (an upgrade or repair by hand): a running agent and its EasyTier keep
  # their program files locked, so stop them before copying.
  $existing = Get-Service -Name "HiveAgent" -ErrorAction SilentlyContinue
  if ($existing -and $existing.Status -ne "Stopped") {
    Write-Host "Stopping the running Hive agent ..."
    Stop-Service -Name "HiveAgent" -Force
    $existing.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
  }
  $etProcs = @(Get-Process -Name "easytier-core", "easytier-cli" -ErrorAction SilentlyContinue | Where-Object { $_ })
  foreach ($p in $etProcs) {
    $pPath = $null
    try { $pPath = $p.Path } catch { $pPath = $null }
    if ([string]::IsNullOrWhiteSpace($pPath)) {
      Write-Host "Skipping $($p.ProcessName) (PID $($p.Id)): could not read executable path."
      continue
    }
    if (Test-HiveEasyTierPath $pPath $prefix) {
      Stop-Process -Id $p.Id -Force
    }
  }
  New-Item -ItemType Directory -Force (Join-Path $prefix "easytier") | Out-Null
  Copy-Item (Join-Path $tmp $agent) (Join-Path $prefix "hive-agent.exe") -Force
  Copy-Item (Join-Path $tmp "hive-$target.exe") (Join-Path $prefix "hive.exe") -Force
  foreach ($b in @("easytier-core.exe", "easytier-cli.exe", "wintun.dll", "Packet.dll")) {
    $src = Get-ChildItem -Recurse -File (Join-Path $tmp "et") -Filter $b | Select-Object -First 1
    if ($src) { Copy-Item $src.FullName (Join-Path $prefix "easytier\$b") -Force }
    elseif ($b -like "easytier-*") { throw "$b missing from the EasyTier archive." }
  }

  $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
  if (($machinePath -split ";") -notcontains $prefix) {
    [Environment]::SetEnvironmentVariable("Path", "$machinePath;$prefix", "Machine")
  }

  & (Join-Path $prefix "hive-agent.exe") install
  if ($LASTEXITCODE -ne 0) { throw "Registering or starting the service did not finish (see the message above)." }
  Write-Host ""
  Write-Host "Done. The Hive agent runs as a Windows service."
  # Running the installer again upgrades: an enrolled device keeps its identity.
  $status = $null
  try { $status = & (Join-Path $prefix "hive.exe") --json status 2>$null | Out-String | ConvertFrom-Json } catch { }
  if ($null -eq $status) {
    Write-Host "Could not read the agent's status yet; check with: hive status"
  } elseif ($status.enrolled -eq $true) {
    Write-Host "This device was already enrolled and keeps its identity; nothing else to do."
  } elseif ($null -ne $status.pending_since) {
    Write-Host "This device is still waiting for its enrollment to be approved; check with: hive status"
  } else {
    Write-Host "Next (new terminal): hive enroll <the invite code you were given>"
  }
}
finally {
  Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}
