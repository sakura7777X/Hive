# 下载锁定版本的官方 EasyTier（Windows x86_64）到 tools/lab/.bin/ ，并核对 SHA-256。
# 只下载、解压，不安装驱动、不注册服务、不改系统设置。
# 用法（在 PowerShell 里）：  powershell -ExecutionPolicy Bypass -File tools\lab\get-easytier.ps1
param(
    [string]$Version = 'v2.6.4'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$asset = "easytier-windows-x86_64-$Version.zip"
# v2.6.4 官方发布页（GitHub API 的 assets[].digest）给出的 SHA-256；换版本时脚本会改从 API 读取
$knownSha256 = @{ 'v2.6.4' = '27af91e270e554709b048bd32327fefd2dfce5062ae1e8701af7550c6f525f84' }

$binDir = Join-Path $PSScriptRoot '.bin'
New-Item -ItemType Directory -Force -Path $binDir | Out-Null
$zipPath = Join-Path $binDir $asset

$expected = $knownSha256[$Version]
if (-not $expected) {
    $rel = Invoke-RestMethod -UseBasicParsing -Headers @{ 'User-Agent' = 'generic-client' } `
        "https://api.github.com/repos/EasyTier/EasyTier/releases/tags/$Version"
    $a = $rel.assets | Where-Object { $_.name -eq $asset }
    if (-not $a) { throw "release $Version has no asset $asset" }
    $expected = ($a.digest -replace '^sha256:', '')
}

if (-not (Test-Path $zipPath)) {
    $url = "https://github.com/EasyTier/EasyTier/releases/download/$Version/$asset"
    Write-Host "downloading $url"
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zipPath
}

$actual = (Get-FileHash -Algorithm SHA256 $zipPath).Hash.ToLower()
if ($actual -ne $expected.ToLower()) {
    Remove-Item -Force $zipPath
    throw "SHA-256 mismatch: expected $expected got $actual (zip deleted)"
}
Write-Host "sha256 ok: $actual"

$outDir = Join-Path $binDir $Version
if (-not (Test-Path $outDir)) {
    Expand-Archive -Path $zipPath -DestinationPath $outDir
}
# zip 里通常还有一层目录；找到 easytier-core.exe 所在位置
$core = Get-ChildItem -Recurse -Path $outDir -Filter 'easytier-core.exe' | Select-Object -First 1
if (-not $core) { throw "easytier-core.exe not found under $outDir" }
Write-Host "easytier-core: $($core.FullName)"
& $core.FullName --version
