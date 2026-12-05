[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [string]$IconPath = (Join-Path $PSScriptRoot '../icon.ico'),
    [string]$EvidenceDirectory = (Join-Path $PSScriptRoot ('../target/verification/startup-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')))
)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$utf8NoBom=[Text.UTF8Encoding]::new($false)
$Executable=[IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Executable).Path)
$IconPath=[IO.Path]::GetFullPath((Resolve-Path -LiteralPath $IconPath).Path)
$EvidenceDirectory=[IO.Path]::GetFullPath($EvidenceDirectory)
if(Test-Path -LiteralPath $EvidenceDirectory){throw "Evidence directory must be new: $EvidenceDirectory"}
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null
$sourceHash=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
$syntheticAccount='synthetic-startup@stu.nchu.edu.cn'
$syntheticPassword='SyntheticStartupSecretOnly!'
$passwordBytes=[Text.Encoding]::UTF8.GetBytes($syntheticPassword)
$encrypted=[Security.Cryptography.ProtectedData]::Protect($passwordBytes,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)
$passwordHex=([BitConverter]::ToString($encrypted)).Replace('-','').ToLowerInvariant()
$results=[Collections.Generic.List[object]]::new()

function New-IsolatedConfig([string]$Name,[bool]$AutoConnect,[bool]$Silent,[bool]$Minimized){
    $dir=Join-Path $EvidenceDirectory $Name
    $appdata=Join-Path $dir 'appdata';$temp=Join-Path $dir 'temp';$shot=Join-Path $dir 'shot'
    foreach($p in @((Join-Path $appdata 'SrunFusion'),$temp,$shot)){New-Item -ItemType Directory -Path $p -Force | Out-Null}
    $cfg=[ordered]@{
        auth=[ordered]@{username=$syntheticAccount;password_enc=$passwordHex;server='127.0.0.1'}
        app=[ordered]@{mode='pppoe';remember_password=$true;auto_connect=$AutoConnect;silent_start=$Silent;start_minimized=$Minimized;auto_reconnect=$false;boot=$false;close_to_tray=$false;keep_alive=$true}
        pppoe=@{connection_name='synthetic-no-real-ras'}
        time=@{enabled=$false}
        wifi=@{ssid='';password=''}
    }
    $configPath=Join-Path $appdata 'SrunFusion/config.json'
    [IO.File]::WriteAllText($configPath, ($cfg | ConvertTo-Json -Depth 12), $utf8NoBom)
    return @{name=$Name;dir=$dir;appdata=$appdata;temp=$temp;shot=$shot;config=$configPath}
}

function Start-IsolatedProcess([hashtable]$Fixture,[string[]]$Arguments=@(),[bool]$CaptureShot=$false){
    $start=[Diagnostics.ProcessStartInfo]::new()
    $start.FileName=$Executable;$start.UseShellExecute=$false;$start.CreateNoWindow=$true
    $start.WorkingDirectory=$Fixture.dir
    foreach($key in @($start.EnvironmentVariables.Keys)){if($key.StartsWith('srun_', [StringComparison]::OrdinalIgnoreCase)){$start.EnvironmentVariables.Remove($key)}}
    if($Arguments.Count){$start.Arguments=($Arguments|ForEach-Object{'"'+($_ -replace '(\\*)"','$1$1\"' -replace '(\\+)$','$1$1')+'"'}) -join ' '}
    $start.EnvironmentVariables['APPDATA']=$Fixture.appdata;$start.EnvironmentVariables['TEMP']=$Fixture.temp;$start.EnvironmentVariables['TMP']=$Fixture.temp
    $start.EnvironmentVariables['SRUN_TEST_MODE']='1';$start.EnvironmentVariables['SRUN_SIM_RAS']='ok'
    if($CaptureShot){$start.EnvironmentVariables['SRUN_DUMP_AFTER']='1000';$start.EnvironmentVariables['SRUN_SHOT']=$Fixture.shot}
    $process=[Diagnostics.Process]::Start($start)
    return $process
}

function Stop-OwnedProcess([Diagnostics.Process]$Process){
    if($Process.HasExited){return}
    $running=Get-Process -Id $Process.Id -ErrorAction SilentlyContinue
    if($null -eq $running){return}
    $actual=[IO.Path]::GetFullPath($running.Path)
    if($actual -ine $Executable -or $running.StartTime -ne $Process.StartTime){throw "Refusing to stop PID $($Process.Id): identity mismatch"}
    Stop-Process -Id $Process.Id
    if(-not $Process.WaitForExit(10000)){throw "Owned process did not exit: $($Process.Id)"}
}

function Read-AfterState([string]$Path){
    $state=@{}
    foreach($line in Get-Content -LiteralPath $Path){if($line -match '^([^=]+)=(.*)$'){$state[$matches[1]]=$matches[2]}}
    return $state
}

function Assert-SyntheticPersistence([hashtable]$Fixture){
    $raw=Get-Content -LiteralPath $Fixture.config -Raw
    if($raw.Contains($syntheticPassword)){throw 'Plaintext synthetic account password was persisted'}
    $cfg=$raw | ConvertFrom-Json
    if($cfg.auth.username -ne $syntheticAccount){throw 'Unexpected non-synthetic account in isolated fixture'}
    if([string]::IsNullOrEmpty($cfg.auth.password_enc)){throw 'Encrypted synthetic password unexpectedly missing'}
    if($cfg.wifi.password -and -not $cfg.wifi.password.StartsWith('dpapi:v1:')){throw 'Plaintext Wi-Fi password in persisted fixture'}
}

function Test-Startup([string]$Name,[bool]$AutoConnect,[bool]$Silent,[bool]$Minimized){
    $fixture=New-IsolatedConfig $Name $AutoConnect $Silent $Minimized
    $process=$null
    try {
        $process=Start-IsolatedProcess $fixture @() $true
        $deadline=[DateTime]::UtcNow.AddSeconds(25)
        $statePath=Join-Path $fixture.shot 'after_state.txt'
        while(-not(Test-Path -LiteralPath $statePath)){
            if($process.HasExited){throw "$Name exited before publishing state (code $($process.ExitCode))"}
            if([DateTime]::UtcNow -gt $deadline){throw "$Name timed out waiting for after_state.txt"}
            Start-Sleep -Milliseconds 100
        }
        $state=Read-AfterState $statePath
        $expectedConnected=$AutoConnect.ToString().ToLowerInvariant()
        $expectedVisible=(-not $Silent).ToString().ToLowerInvariant()
        $expectedIconic=$Minimized.ToString().ToLowerInvariant()
        foreach($expected in @(@('connected',$expectedConnected),@('busy','false'),@('visible',$expectedVisible),@('minimized',$expectedIconic))){
            if($state[$expected[0]] -ne $expected[1]){throw "$Name $($expected[0]): expected $($expected[1]), got $($state[$expected[0]])"}
        }
        Assert-SyntheticPersistence $fixture
        $results.Add([ordered]@{case=$Name;passed=$true;pid=$process.Id;state=$state;state_file=$statePath;synthetic_password_encrypted=$true;transport='actual process / simulated RAS only'})
    } finally {if($null -ne $process){Stop-OwnedProcess $process;$process.Dispose()}}
}

function Test-Cli(){
    $fixture=New-IsolatedConfig 'cli-disabled-sync' $false $true $false
    $process=$null
    try {
        $process=Start-IsolatedProcess $fixture @('--sync-time')
        if(-not $process.WaitForExit(15000)){throw '--sync-time did not exit'}
        if($process.ExitCode -eq 0){throw 'Disabled --sync-time falsely returned success'}
        $log=Get-Content -LiteralPath (Join-Path $fixture.temp 'srun_fusion.log') -Raw
        if($log -notmatch '时间同步未启用'){throw 'Disabled --sync-time did not report disabled state'}
        $results.Add([ordered]@{case='disabled-sync-cli';passed=$true;exit_code=$process.ExitCode;system_clock_written=$false})
    } finally {if($null -ne $process){Stop-OwnedProcess $process;$process.Dispose()}}

    $fixture=New-IsolatedConfig 'cli-icon-export' $false $true $false
    $destination=Join-Path $fixture.dir 'SyntheticExport.exe'
    foreach($attempt in 1..2){
        $process=$null
        try {
            $process=Start-IsolatedProcess $fixture @('--export-icon',$IconPath,$destination)
            if(-not $process.WaitForExit(20000)){throw '--export-icon did not exit'}
            if($attempt -eq 1){
                if($process.ExitCode -ne 0 -or -not(Test-Path -LiteralPath $destination)){throw 'Export did not produce a new exe'}
                $bytes=[IO.File]::ReadAllBytes($destination)
                if($bytes.Length -lt 1024 -or $bytes[0] -ne 77 -or $bytes[1] -ne 90){throw 'Export is not a PE executable'}
                $exportHash=(Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
                $results.Add([ordered]@{case='icon-export-new-copy';passed=$true;exit_code=$process.ExitCode;path=$destination;sha256=$exportHash})
            } else {
                if($process.ExitCode -eq 0){throw 'Export unexpectedly accepted existing destination'}
                if((Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash -ne $exportHash){throw 'Refused export modified existing destination'}
                $results.Add([ordered]@{case='icon-export-refuses-overwrite';passed=$true;exit_code=$process.ExitCode;sha256_unchanged=$true})
            }
        } finally {if($null -ne $process){Stop-OwnedProcess $process;$process.Dispose()}}
    }
}

try {
    Test-Startup 'silent-auto-connect' $true $true $false
    Test-Startup 'silent-manual-connect' $false $true $false
    Test-Startup 'minimized-manual-connect' $false $false $true
    Test-Cli
    if((Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash -ne $sourceHash){throw 'Source executable was modified'}
    $report=[ordered]@{passed=$true;candidate=$Executable;candidate_sha256=$sourceHash;cases=$results;boundary='Actual isolated processes and synthetic DPAPI persistence; RAS success simulated; no real campus authentication, network switching, DNS/clock/autostart writes or foreground activation.'}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'startup-acceptance.json'), ($report | ConvertTo-Json -Depth 12), $utf8NoBom)
    $report | ConvertTo-Json -Depth 12
} catch {
    $report=[ordered]@{passed=$false;candidate=$Executable;candidate_sha256=$sourceHash;completed_cases=$results;error=$_.Exception.Message}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'startup-acceptance.json'), ($report | ConvertTo-Json -Depth 12), $utf8NoBom)
    throw
}
