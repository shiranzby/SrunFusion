[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [string]$EvidenceDirectory = (Join-Path $PSScriptRoot ('../target/verification/exit-after-connect-' + [DateTimeOffset]::UtcNow.ToOffset([TimeSpan]::FromHours(8)).ToString('yyyyMMdd-HHmmss-fff')))
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$utf8NoBom = [Text.UTF8Encoding]::new($false)
$Executable = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Executable).Path)
$EvidenceDirectory = [IO.Path]::GetFullPath($EvidenceDirectory)
if(Test-Path -LiteralPath $EvidenceDirectory){throw "Evidence directory must be new: $EvidenceDirectory"}
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$candidateHash = (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
$syntheticPassword = 'SyntheticExitAfterConnectOnly!'
$protected = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($syntheticPassword),$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
$passwordHex = ([BitConverter]::ToString($protected)).Replace('-','').ToLowerInvariant()
$results = [Collections.Generic.List[object]]::new()

function New-Fixture([string]$Name,[bool]$Automatic,[bool]$ExitAfterConnect){
    $scenario = Join-Path $EvidenceDirectory $Name
    $appdata = Join-Path $scenario 'appdata'; $temp = Join-Path $scenario 'temp'; $shot = Join-Path $scenario 'shot'
    foreach($p in @((Join-Path $appdata 'SrunFusion'),$temp,$shot)){New-Item -ItemType Directory -Path $p -Force | Out-Null}
    $config = [ordered]@{
        auth=@{username='synthetic-exit@stu.nchu.edu.cn';password_enc=$passwordHex;server='127.0.0.1'}
        app=@{mode='pppoe';remember_password=$true;auto_connect=$Automatic;exit_after_connect=$ExitAfterConnect;silent_start=$true;start_minimized=$false;auto_reconnect=$false;boot=$false;close_to_tray=$true;keep_alive=$false}
        pppoe=@{connection_name='synthetic-no-real-ras'}
        time=@{enabled=$false;apply='none'}
        appearance=@{style='plain';pierce=$false;bg_mode='none';bg_image='';icon='';veil=0;sheet_alpha=1}
        network=@{iface='auto';dns1='';dns2=''}
        wifi=@{ssid='Synthetic SSID';password=''}
    }
    $path=Join-Path $appdata 'SrunFusion/config.json'
    [IO.File]::WriteAllText($path, ($config | ConvertTo-Json -Depth 8), $utf8NoBom)
    return @{name=$Name;dir=$scenario;appdata=$appdata;temp=$temp;shot=$shot;config=$path;automatic=$Automatic;exit_after_connect=$ExitAfterConnect}
}

function Start-Owned([hashtable]$Fixture,[string]$RasResult){
    $info=[Diagnostics.ProcessStartInfo]::new()
    $info.FileName=$Executable; $info.WorkingDirectory=$Fixture.dir
    $info.UseShellExecute=$false; $info.CreateNoWindow=$true
    $info.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
    foreach($key in @($info.EnvironmentVariables.Keys)){if($key.StartsWith('srun_', [StringComparison]::OrdinalIgnoreCase)){$info.EnvironmentVariables.Remove($key)}}
    if(-not $Fixture.automatic){$info.Arguments='--connect'}
    $info.EnvironmentVariables['APPDATA']=$Fixture.appdata; $info.EnvironmentVariables['TEMP']=$Fixture.temp; $info.EnvironmentVariables['TMP']=$Fixture.temp
    $info.EnvironmentVariables['SRUN_TEST_MODE']='1'; $info.EnvironmentVariables['SRUN_SIM_RAS']=$RasResult
    # SRUN_UI_TEST intentionally absent: this test must exercise real process exit.
    $info.EnvironmentVariables['SRUN_DUMP_AFTER']='1200'; $info.EnvironmentVariables['SRUN_SHOT']=$Fixture.shot
    return [Diagnostics.Process]::Start($info)
}

function Stop-Owned([Diagnostics.Process]$Process){
    if($Process.HasExited){return}
    $running=Get-Process -Id $Process.Id -ErrorAction SilentlyContinue
    if($null -eq $running){return}
    if([IO.Path]::GetFullPath($running.Path) -ine $Executable -or $running.StartTime -ne $Process.StartTime){throw "PID identity mismatch: $($Process.Id)"}
    Stop-Process -Id $Process.Id
    if(-not $Process.WaitForExit(10000)){throw "Owned process did not exit: $($Process.Id)"}
}

function Read-State([string]$Path){
    $state=@{}
    foreach($line in Get-Content -LiteralPath $Path){if($line -match '^([^=]+)=(.*)$'){$state[$matches[1]]=$matches[2]}}
    return $state
}

function Test-Case([string]$Name,[bool]$Automatic,[bool]$ExitAfterConnect,[string]$RasResult,[bool]$ExpectedExit){
    $fixture=New-Fixture $Name $Automatic $ExitAfterConnect
    $process=$null
    try {
        $process=Start-Owned $fixture $RasResult
        $statePath=Join-Path $fixture.shot 'after_state.txt'
        if($ExpectedExit){
            if(-not $process.WaitForExit(15000)){throw "$Name did not exit after successful connection"}
            if($process.ExitCode -ne 0){throw "$Name exited with failure code $($process.ExitCode)"}
            $logPath=Join-Path $fixture.temp 'srun_fusion.log'
            $log=Get-Content -LiteralPath $logPath -Raw
            if($log -notmatch '\[连接后退出\].*保持连接'){throw "$Name has no explicit keep-session exit evidence"}
            if($log -match '\[断开\]|下线请求'){throw "$Name unexpectedly attempted a disconnect"}
            $outcome=[ordered]@{process_exited=$true;exit_code=$process.ExitCode;keep_session_exit_log=$true;disconnect_log=$false}
        } else {
            $deadline=[DateTime]::UtcNow.AddSeconds(15)
            while(-not(Test-Path -LiteralPath $statePath)){
                if($process.HasExited){throw "$Name exited unexpectedly (code $($process.ExitCode))"}
                if([DateTime]::UtcNow -gt $deadline){throw "$Name timed out waiting for state"}
                Start-Sleep -Milliseconds 50
            }
            if($process.HasExited){throw "$Name exited after publishing state"}
            $state=Read-State $statePath
            $expectedConnected=($RasResult -eq 'ok').ToString().ToLowerInvariant()
            if($state.connected -ne $expectedConnected -or $state.busy -ne 'false'){throw "$Name has unexpected connection/busy state"}
            if($state.visible -ne 'false'){throw "$Name unexpectedly showed an active UI"}
            if($RasResult -ne 'ok' -and $state.status -notmatch '691|用户名或密码错误'){throw "$Name did not expose the dial failure"}
            $log=Get-Content -LiteralPath (Join-Path $fixture.temp 'srun_fusion.log') -Raw
            if($log -match '\[连接后退出\]'){throw "$Name attempted success-only exit"}
            $outcome=[ordered]@{process_exited=$false;state=$state;state_file=$statePath}
        }
        $cfg=Get-Content -LiteralPath $fixture.config -Raw | ConvertFrom-Json
        if($cfg.app.exit_after_connect -ne $ExitAfterConnect){throw "$Name did not preserve exit-after-connect configuration"}
        $raw=Get-Content -LiteralPath $fixture.config -Raw
        if($raw.Contains($syntheticPassword)){throw "$Name persisted plaintext password"}
        if($raw -notmatch 'synthetic-exit'){throw "$Name did not use the synthetic account"}
        $results.Add([ordered]@{case=$Name;passed=$true;pid=$process.Id;automatic=$Automatic;exit_after_connect=$ExitAfterConnect;ras_simulation=$RasResult;outcome=$outcome})
    } finally {if($null -ne $process){Stop-Owned $process;$process.Dispose()}}
}

try {
    Test-Case 'manual-success-keeps-session-and-exits' $false $true 'ok' $true
    Test-Case 'automatic-success-keeps-session-and-exits' $true $true 'ok' $true
    Test-Case 'manual-failure-stays-open' $false $true 'err:691' $false
    Test-Case 'automatic-failure-stays-open' $true $true 'err:691' $false
    Test-Case 'unchecked-success-stays-open' $false $false 'ok' $false
    if((Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash -ne $candidateHash){throw 'Candidate executable changed during acceptance'}
    $report=[ordered]@{passed=$true;completedUtc=[DateTime]::UtcNow.ToString('o');candidate=$Executable;candidate_sha256=$candidateHash;cases=$results;boundary='Actual independent hidden processes with simulated RAS; no UI_TEST exit interception, real dialing, portal login, DNS, startup-hook or system-time writes.'}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'exit-after-connect.json'), ($report | ConvertTo-Json -Depth 12), $utf8NoBom)
    $report | ConvertTo-Json -Depth 12
} catch {
    $report=[ordered]@{passed=$false;candidate=$Executable;candidate_sha256=$candidateHash;completed_cases=$results;error=$_.Exception.Message}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'exit-after-connect.json'), ($report | ConvertTo-Json -Depth 12), $utf8NoBom)
    throw
}
