# 实验 0：冒烟测试 —— 起一个安全模式管理节点，确认它只绑 127.0.0.1，并看看 easytier-cli 的 JSON 输出长什么样
# 用法：powershell -ExecutionPolicy Bypass -File tools\lab\exp-0-smoke.ps1 [-KeepRunDir]
param([switch]$KeepRunDir)
. "$PSScriptRoot\lab-common.ps1"

$run = New-LabRunDir 'exp0'
$net = New-LabNetName
$secret = New-LabRandom 32
try {
    $toml = New-EtToml -NetworkName $net -SecretFromEnv 'LAB_NET_SECRET' -Ipv4 '10.77.0.1/24' -Hostname 'smoke-admin' `
        -InstanceName 'smoke-admin' -ListenPort 47011 -SecureMode -CredentialFile (Join-Path $run 'cred.json') -Socks5Port 47081
    $a = Start-EtNode -Name 'admin' -RunDir $run -RpcPort 47051 -Toml $toml -Env @{ LAB_NET_SECRET = $secret }
    $t = Wait-Until { (Invoke-EtCli -Node $a -CliArgs @('node', 'info') -Json) -ne $null } -TimeoutSec 20
    Write-Lab "rpc ready after ${t}s"
    Start-Sleep -Seconds 2
    Write-Lab ("bindings: " + ((Get-LabBindings $a.Pid) -join ', '))
    $bad = Assert-LoopbackOnly $a
    Write-Lab "non-loopback bindings: $($bad.Count)"
    foreach ($c in @(@('node', 'info'), @('peer', 'list'), @('route', 'list'), @('credential', 'list'))) {
        Write-Lab ("=== easytier-cli -o json " + ($c -join ' '))
        Write-Host (Hide-Secrets (Invoke-EtCli -Node $a -CliArgs $c -Json -Raw | ConvertTo-Json -Depth 10) @($secret))
    }
    Write-Lab '=== easytier-cli node config (text, secrets redacted)'
    Write-Host (Hide-Secrets (Invoke-EtCli -Node $a -CliArgs @('node', 'config')) @($secret))
    Write-Lab ("secret appears in stdout log: " + [bool](Select-String -Path $a.Out -SimpleMatch $secret -Quiet))
} finally {
    Stop-AllLabProcesses
    if (-not $KeepRunDir) { Remove-LabRunDir $run }
}
