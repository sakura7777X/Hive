# 实验 a / b：安全模式 + 过路卡（凭证）入网；加 -PrivateMode 就是实验 b（安全模式和私有模式同时开）
#
# 拓扑（全部在本机，只绑 127.0.0.1，无 TUN）：
#   A  = 管理节点：握网络密钥（通过环境变量传入，不落盘），开安全模式，存凭证库
#   M1 = 成员：只拿 A 签发的凭证（默认选项）入网，只连 A
#   M2 = 成员：只拿凭证（--allow-relay --groups --reusable false）入网，只连 A
#   M3 = 成员：把凭证写在 TOML 的 [secure_mode] local_private_key 里、不用 --credential（验证纯 TOML 能不能表达"凭证节点"）
#   M4 = 第二台设备拿 M2 那张"不可复用"的凭证（验证 --reusable false）
#   F  = 只在 -PrivateMode 时启动：另一个网络（不同网络名和密钥）的节点去连 A，验证私有模式会拒绝它
# 数据面：每个成员开 SOCKS5（127.0.0.1），用 curl 经 SOCKS5 访问别的节点虚拟 IP 上的 HTTP（无 TUN 节点会把它转到本机 127.0.0.1:端口）
#
# 用法：powershell -ExecutionPolicy Bypass -File tools\lab\exp-a-credentials.ps1 [-PrivateMode] [-KeepRunDir]
param([switch]$PrivateMode, [switch]$KeepRunDir)
. "$PSScriptRoot\lab-common.ps1"

if ($PrivateMode) { $exp = 'expb'; $base = 47200; $sub = 2 } else { $exp = 'expa'; $base = 47100; $sub = 1 }
$run = New-LabRunDir $exp
$net = New-LabNetName
$secret = New-LabRandom 32
$secrets = New-Object System.Collections.ArrayList
[void]$secrets.Add($secret)
$flags = @{}
if ($PrivateMode) { $flags['private_mode'] = $true }
$ip = @{ A = "10.77.$sub.1"; M1 = "10.77.$sub.2"; M2 = "10.77.$sub.3"; M3 = "10.77.$sub.4"; M4 = "10.77.$sub.5" }
$aPeer = "tcp://127.0.0.1:$($base + 11)"

function Show-Json($obj) { Hide-Secrets ($obj | ConvertTo-Json -Depth 8 -Compress) $secrets.ToArray() }

try {
    Write-Lab "network=$net privateMode=$PrivateMode"
    # ---- A：管理节点
    $tomlA = New-EtToml -NetworkName $net -SecretFromEnv 'LAB_NET_SECRET' -Ipv4 "$($ip.A)/24" -Hostname 'A-admin' -InstanceName "$exp-A" `
        -ListenPort ($base + 11) -SecureMode -CredentialFile (Join-Path $run 'A-credentials.json') -Socks5Port ($base + 81) -Flags $flags
    $A = Start-EtNode -Name 'A' -RunDir $run -RpcPort ($base + 51) -Toml $tomlA -Env @{ LAB_NET_SECRET = $secret }
    [void](Wait-Until { (Invoke-EtCli -Node $A -CliArgs @('node', 'info') -Json) -ne $null } -TimeoutSec 20)

    # ---- 签发凭证
    $c1 = Invoke-EtCli -Node $A -CliArgs @('credential', 'generate', '--ttl', '3600') -Json
    $c2 = Invoke-EtCli -Node $A -CliArgs @('credential', 'generate', '--ttl', '3600', '--allow-relay', '--groups', 'hive-dev,hive-b', '--reusable', 'false') -Json
    $c3 = Invoke-EtCli -Node $A -CliArgs @('credential', 'generate', '--ttl', '3600', '--credential-id', 'lab-fixed-id') -Json
    $c3again = Invoke-EtCli -Node $A -CliArgs @('credential', 'generate', '--ttl', '3600', '--credential-id', 'lab-fixed-id') -Json
    foreach ($c in @($c1, $c2, $c3)) { [void]$secrets.Add($c.credential_secret) }
    Write-Lab ("RESULT credential_generate_json_c1=" + (Show-Json $c1))
    Write-Lab ("RESULT credential_generate_json_c2=" + (Show-Json $c2))
    Write-Lab ("RESULT credential_id_reuse_same_secret=" + ($c3.credential_secret -eq $c3again.credential_secret) + " same_id=" + ($c3.credential_id -eq $c3again.credential_id))
    Write-Lab ("RESULT credential_list_json=" + (Show-Json (Invoke-EtCli -Node $A -CliArgs @('credential', 'list') -Json)))
    Write-Lab ("RESULT credential_file_exists=" + (Test-Path (Join-Path $run 'A-credentials.json')))

    # ---- 成员 M1、M2（凭证经环境变量 ET_CREDENTIAL 传入 = 命令行 --credential）
    $tomlM1 = New-EtToml -NetworkName $net -Ipv4 "$($ip.M1)/24" -Hostname 'M1-member' -InstanceName "$exp-M1" -ListenPort ($base + 12) `
        -Peers @($aPeer) -SecureMode -Socks5Port ($base + 82) -Flags $flags
    $M1 = Start-EtNode -Name 'M1' -RunDir $run -RpcPort ($base + 52) -Toml $tomlM1 -Env @{ ET_CREDENTIAL = $c1.credential_secret }
    $tomlM2 = New-EtToml -NetworkName $net -Ipv4 "$($ip.M2)/24" -Hostname 'M2-member' -InstanceName "$exp-M2" -ListenPort ($base + 13) `
        -Peers @($aPeer) -SecureMode -Socks5Port ($base + 83) -Flags $flags
    $M2 = Start-EtNode -Name 'M2' -RunDir $run -RpcPort ($base + 53) -Toml $tomlM2 -Env @{ ET_CREDENTIAL = $c2.credential_secret }

    # ---- 测试用 HTTP 服务（"站在"各节点虚拟 IP 后面）
    [void](Start-LabHttp -Port ($base + 90) -RunDir $run -Token 'svc-on-A')
    [void](Start-LabHttp -Port ($base + 91) -RunDir $run -Token 'svc-on-M1')
    [void](Start-LabHttp -Port ($base + 92) -RunDir $run -Token 'svc-on-M2')

    $tA1 = Wait-Until { Test-EtRouteTo $A $ip.M1 } -TimeoutSec 40
    $tA2 = Wait-Until { Test-EtRouteTo $A $ip.M2 } -TimeoutSec 40
    $t12 = Wait-Until { Test-EtRouteTo $M1 $ip.M2 } -TimeoutSec 40
    $t21 = Wait-Until { Test-EtRouteTo $M2 $ip.M1 } -TimeoutSec 40
    Write-Lab "RESULT route_visible_s A->M1=$tA1 A->M2=$tA2 M1->M2=$t12 M2->M1=$t21 (-1 = never)"

    Start-Sleep -Seconds 3
    $matrix = @(
        @('M1', ($base + 82), 'M2', $ip.M2, ($base + 92)),
        @('M2', ($base + 83), 'M1', $ip.M1, ($base + 91)),
        @('M1', ($base + 82), 'A', $ip.A, ($base + 90)),
        @('A', ($base + 81), 'M1', $ip.M1, ($base + 91)),
        @('A', ($base + 81), 'M2', $ip.M2, ($base + 92))
    )
    foreach ($m in $matrix) {
        $r = Invoke-ViaSocks -SocksPort $m[1] -Ip $m[3] -Port $m[4]
        Write-Lab ("RESULT data {0}->{1}({2}:{3}) = {4}" -f $m[0], $m[2], $m[3], $m[4], $r)
    }
    Write-Lab ("RESULT M1_peer_list=" + (Show-Json (Get-EtPeers $M1)))
    Write-Lab ("RESULT M1_route_list=" + (Show-Json (Get-EtRoutes $M1)))
    Write-Lab ("RESULT M1_node_feature_flag=" + (Show-Json (Invoke-EtCli -Node $M1 -CliArgs @('node', 'info') -Json).feature_flag))
    Write-Lab ("RESULT A_credential_list_after_join=" + (Show-Json (Invoke-EtCli -Node $A -CliArgs @('credential', 'list') -Json)))
    Write-Lab ("RESULT M1_credential_list(member)=" + (Invoke-EtCli -Node $M1 -CliArgs @('credential', 'list')).Trim())

    # ---- M3：纯 TOML 写凭证（不用 --credential）
    $tomlM3 = New-EtToml -NetworkName $net -Ipv4 "$($ip.M3)/24" -Hostname 'M3-tomlonly' -InstanceName "$exp-M3" -ListenPort ($base + 14) `
        -Peers @($aPeer) -SecureMode -LocalPrivateKey $c3.credential_secret -Socks5Port ($base + 84) -Flags $flags
    $M3 = Start-EtNode -Name 'M3' -RunDir $run -RpcPort ($base + 54) -Toml $tomlM3
    $t3 = Wait-Until { Test-EtRouteTo $A $ip.M3 } -TimeoutSec 20
    Write-Lab "RESULT toml_only_credential_joined_s=$t3 (-1 = never)"
    Write-Lab ("RESULT M3_feature_flag=" + (Show-Json (Invoke-EtCli -Node $M3 -CliArgs @('node', 'info') -Json).feature_flag))
    if ($t3 -ge 0) { Write-Lab ("RESULT data M3->M1 = " + (Invoke-ViaSocks -SocksPort ($base + 84) -Ip $ip.M1 -Port ($base + 91))) }
    $m3err = Select-String -Path $M3.Err, $M3.Out -Pattern 'auth|reject|fail|error' -SimpleMatch:$false | Select-Object -First 3 | ForEach-Object { $_.Line }
    Write-Lab ("RESULT M3_log_hint=" + (Hide-Secrets (($m3err -join ' | ') -replace '\s+', ' ') $secrets.ToArray()))
    Stop-EtNode $M3

    # ---- M4：拿 M2 那张 --reusable false 的凭证再上一台
    $tomlM4 = New-EtToml -NetworkName $net -Ipv4 "$($ip.M4)/24" -Hostname 'M4-reuse' -InstanceName "$exp-M4" -ListenPort ($base + 15) `
        -Peers @($aPeer) -SecureMode -Socks5Port ($base + 85) -Flags $flags
    $M4 = Start-EtNode -Name 'M4' -RunDir $run -RpcPort ($base + 55) -Toml $tomlM4 -Env @{ ET_CREDENTIAL = $c2.credential_secret }
    $t4 = Wait-Until { Test-EtRouteTo $A $ip.M4 } -TimeoutSec 20
    Start-Sleep -Seconds 5
    Write-Lab "RESULT nonreusable_second_device_joined_s=$t4; M2_still_in_A_routes=$(Test-EtRouteTo $A $ip.M2); M4_in_A_routes=$(Test-EtRouteTo $A $ip.M4)"
    Write-Lab ("RESULT data M1->M2 after M4 = " + (Invoke-ViaSocks -SocksPort ($base + 82) -Ip $ip.M2 -Port ($base + 92)))
    $m4err = Select-String -Path $M4.Err -Pattern 'reus|already|duplicat|in use' | Select-Object -First 3 | ForEach-Object { $_.Line }
    Write-Lab ("RESULT M4_log_hint=" + (Hide-Secrets (($m4err -join ' | ') -replace '\s+', ' ') $secrets.ToArray()))
    Stop-EtNode $M4

    if ($PrivateMode) {
        # ---- F：别的网络（不同网络名 + 密钥）去连开了私有模式的 A
        $fNet = New-LabNetName; $fSecret = New-LabRandom 32; [void]$secrets.Add($fSecret)
        $tomlF = New-EtToml -NetworkName $fNet -NetworkSecret $fSecret -Ipv4 '10.78.0.1/24' -Hostname 'F-foreign' -InstanceName "$exp-F" `
            -ListenPort ($base + 16) -Peers @($aPeer) -SecureMode
        $F = Start-EtNode -Name 'F' -RunDir $run -RpcPort ($base + 56) -Toml $tomlF
        Start-Sleep -Seconds 8
        Write-Lab ("RESULT A_list_foreign_with_F=" + (Hide-Secrets (Invoke-EtCli -Node $A -CliArgs @('peer', 'list-foreign') -Json -Raw | ConvertTo-Json -Depth 6 -Compress) $secrets.ToArray()))
        $ferr = Select-String -Path $A.Err, $F.Err -Pattern 'private mode' | Select-Object -First 2 | ForEach-Object { $_.Line }
        Write-Lab ("RESULT private_mode_reject_log=" + (($ferr -join ' | ') -replace '\s+', ' '))
        Stop-EtNode $F
    }
    Write-Lab ("RESULT secret_in_A_stdout_log=" + [bool](Select-String -Path $A.Out -SimpleMatch $secret -Quiet) + " credential_in_M1_logs=" + [bool](Select-String -Path $M1.Out, $M1.Err -SimpleMatch $c1.credential_secret -Quiet))
} finally {
    Stop-AllLabProcesses
    if (-not $KeepRunDir) { Remove-LabRunDir $run }
}
