[CmdletBinding()]
param([Parameter(Mandatory)][string]$Executable,[Parameter(Mandatory)][string]$EvidenceDirectory,[switch]$ShellIntegration,[string]$ResourceBackground='',[switch]$WallpaperText)
$ErrorActionPreference='Stop'
if($ShellIntegration-and $ResourceBackground){throw 'Shell integration and fresh resource measurements require separate runs.'}
if($WallpaperText-and ($ShellIntegration-or $ResourceBackground)){throw 'Wallpaper text verification runs separately from shell and resource scenarios.'}
$Executable=[IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Executable).Path)
$EvidenceDirectory=[IO.Path]::GetFullPath($EvidenceDirectory)
if(Test-Path -LiteralPath $EvidenceDirectory){throw 'Fusion evidence directory must be new'}
New-Item -ItemType Directory -Path $EvidenceDirectory -Force|Out-Null
# The diagnostic logger writes beside the executable. Never run a frozen package in place.
$sourceExecutable=$Executable
$ownedBin=Join-Path ([IO.Path]::GetTempPath()) ('srunfusion-verify-bin-' + [Guid]::NewGuid().ToString('N').Substring(0,8));New-Item -ItemType Directory -Path $ownedBin -Force|Out-Null
$Executable=Join-Path $ownedBin ([IO.Path]::GetFileName($sourceExecutable))
try{
Copy-Item -LiteralPath $sourceExecutable -Destination $Executable
if((Get-FileHash -LiteralPath $Executable).Hash-ne(Get-FileHash -LiteralPath $sourceExecutable).Hash){throw 'Isolated candidate copy differs'}
foreach($theme in @('light','dark')){
    $caseDirectory=Join-Path $EvidenceDirectory $theme
    $profileDirectory=Join-Path $caseDirectory 'appdata'
    $tempDirectory=Join-Path $caseDirectory 'temp'
    $configDirectory=Join-Path $profileDirectory 'SrunFusion'
    New-Item -ItemType Directory -Path $caseDirectory,$tempDirectory,$configDirectory -Force|Out-Null
    $config=@{auth=@{username='';password_enc='';server='127.0.0.1'};app=@{theme=$theme;mode='dhcp';auto_connect=$false;auto_reconnect=$false;boot=$false;silent_start=$true};time=@{enabled=$false};appearance=@{style='plain';bg_mode='none';veil=0;sheet_alpha=1;pierce=$false};vpn=@{server='vpn.nchu.edu.cn';username='';password_enc='';auto_connect=$false}}
    [IO.File]::WriteAllText((Join-Path $configDirectory 'config.json'),($config|ConvertTo-Json -Depth 6),(New-Object System.Text.UTF8Encoding($false)))
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=$Executable;$start.WorkingDirectory=$caseDirectory;$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
    foreach($key in @($start.EnvironmentVariables.Keys)){if($key-like'SRUN_*'){$start.EnvironmentVariables.Remove($key)}}
    $start.EnvironmentVariables['APPDATA']=$profileDirectory;$start.EnvironmentVariables['TEMP']=$tempDirectory;$start.EnvironmentVariables['TMP']=$tempDirectory
    if($WallpaperText){$start.EnvironmentVariables['LOCALAPPDATA']=$profileDirectory}
    $start.EnvironmentVariables['SRUN_TEST_MODE']='1';$start.EnvironmentVariables['SRUN_FUSION_TEST']='1';$start.EnvironmentVariables['SRUN_DUMP']=$caseDirectory
    if($WallpaperText){
        $start.EnvironmentVariables['SRUN_WALLPAPER_TEXT_TEST']='1'
        foreach($phase in @('edit','reload')){
            $phaseDirectory=Join-Path $caseDirectory $phase
            $start.EnvironmentVariables['SRUN_DUMP']=$phaseDirectory
            if($phase-eq'reload'){$start.EnvironmentVariables['SRUN_WALLPAPER_TEXT_RELOAD']='1'}
            $process=[Diagnostics.Process]::Start($start)
            try{
                if(-not $process.WaitForExit(15000)){$process.Kill();throw 'Owned wallpaper verification timed out'}
                $result=Get-Content -LiteralPath (Join-Path $phaseDirectory 'result.txt') -Encoding UTF8 -Raw
                if($process.ExitCode-ne 0-or $result-ne'OK'){throw "$theme $phase wallpaper verification failed: $result"}
                $report=Get-Content -LiteralPath (Join-Path $phaseDirectory 'wallpaper-text-check.json') -Encoding UTF8 -Raw|ConvertFrom-Json
                if(-not $report.passed){throw "$theme $phase wallpaper assertions failed"}
                Write-Output "$theme $phase : $($report.checks.Count) wallpaper checks passed"
            }finally{$process.Dispose()}
        }
        continue
    }
    if($ShellIntegration){$start.EnvironmentVariables['SRUN_TRAY_CHECK']='1'}
    if($ResourceBackground){$start.EnvironmentVariables['SRUN_RESOURCE_BACKGROUND']=[IO.Path]::GetFullPath((Resolve-Path -LiteralPath $ResourceBackground).Path)}
    if(-not $ResourceBackground){
        $abandonDirectory=Join-Path $caseDirectory 'abandoned-process';New-Item -ItemType Directory -Path $abandonDirectory|Out-Null
        $abandonReport=Join-Path $abandonDirectory 'abandoned.json'
        $start.EnvironmentVariables['SRUN_ASSET_ABANDON']='1';$start.EnvironmentVariables['SRUN_DUMP']=$abandonDirectory
        $abandon=[Diagnostics.Process]::Start($start);$abandonStarted=$abandon.StartTime
        try{
            $deadline=[DateTime]::UtcNow.AddSeconds(10)
            while(-not(Test-Path -LiteralPath $abandonReport)){
                if($abandon.HasExited-or[DateTime]::UtcNow-gt$deadline){throw 'Owned image writer did not record its copies'}
                Start-Sleep -Milliseconds 25
            }
        }finally{
            if(-not $abandon.HasExited){
                $owned=Get-Process -Id $abandon.Id -ErrorAction Stop
                if([IO.Path]::GetFullPath($owned.Path)-ine$Executable-or$owned.StartTime-ne$abandonStarted){throw 'Refusing to end an unowned image writer'}
                $abandon.Kill();if(-not $abandon.WaitForExit(5000)){throw 'Owned image writer did not exit'}
            }
            @{pid=$abandon.Id;startTime=$abandonStarted.ToUniversalTime().ToString('o');exitCode=$abandon.ExitCode;executable=$Executable;sha256=(Get-FileHash -LiteralPath $Executable).Hash;scope='Owned isolated writer ended without WM_DESTROY or cleanup; next full process checks recovery.'}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $abandonDirectory 'process.json') -Encoding UTF8
            $abandon.Dispose()
        }
        $abandoned=Get-Content -LiteralPath $abandonReport -Raw -Encoding UTF8|ConvertFrom-Json
        if(@($abandoned.copies|Where-Object {-not(Test-Path -LiteralPath $_)}).Count){throw 'Copies disappeared before restart recovery'}
        $start.EnvironmentVariables.Remove('SRUN_ASSET_ABANDON');$start.EnvironmentVariables['SRUN_DUMP']=$caseDirectory
        $start.EnvironmentVariables['SRUN_ASSET_ABANDON_REPORT']=$abandonReport
    }
    $process=[Diagnostics.Process]::Start($start)
    try{
        if(-not $process.WaitForExit(45000)){$process.Kill();throw 'Owned fusion test timed out'}
        $result=Get-Content -LiteralPath (Join-Path $caseDirectory 'result.txt') -Encoding UTF8 -Raw
        if($process.ExitCode-ne 0-or $result-ne'OK'){throw ($theme+' fusion check failed: '+$result)}
        if($ResourceBackground){
            $report=Get-Content -LiteralPath (Join-Path $caseDirectory 'background-cycles.json') -Encoding UTF8 -Raw|ConvertFrom-Json
            Write-Output ($theme+' : '+$report.cycles+' resource cycles measured')
        }else{
            $checks=Get-Content -LiteralPath (Join-Path $caseDirectory 'checks.json') -Encoding UTF8 -Raw|ConvertFrom-Json
            if(@($checks|Where-Object {-not $_.pass}).Count-ne 0){throw 'Fusion assertions failed'}
            Write-Output ($theme+' : '+$checks.Count+' checks passed')
            $assets=Get-Content -LiteralPath (Join-Path $caseDirectory 'asset-shutdown.json') -Encoding UTF8 -Raw|ConvertFrom-Json
            $reloadDirectory=Join-Path $caseDirectory 'reload'
            $start.EnvironmentVariables['SRUN_ASSET_RELOAD']='1';$start.EnvironmentVariables['SRUN_ASSET_EXPECTED_BG']=$assets.background;$start.EnvironmentVariables['SRUN_ASSET_EXPECTED_ICON']=$assets.icon
            $start.EnvironmentVariables['SRUN_DUMP']=$reloadDirectory
            $reload=[Diagnostics.Process]::Start($start)
            try{
                if(-not $reload.WaitForExit(15000)){$reload.Kill();throw 'Owned asset reload test timed out'}
                $reloadResult=Get-Content -LiteralPath (Join-Path $reloadDirectory 'result.txt') -Encoding UTF8 -Raw
                if($reload.ExitCode-ne 0-or $reloadResult-ne'OK'){throw ($theme+' asset reload failed: '+$reloadResult)}
                Write-Output ($theme+' : saved assets loaded in a new process')
            }finally{$reload.Dispose()}
        }
    }finally{$process.Dispose()}
}
$candidate=Get-Item -LiteralPath $Executable
$manifest=@{executable=$Executable;sourceExecutable=$sourceExecutable;bytes=$candidate.Length;sha256=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash;scope=$(if($ResourceBackground){'Fresh isolated process, native background release/rebuild and per-process memory counters; no full UI screenshot workload.'}elseif($WallpaperText){'Fixed wallpaper ink, Win32 settings interactions, Direct2D pixels and isolated restart.'}else{'Isolated Win32 message integration and current D2D paint. No school login or system proxy writes.'});shellIntegration=[bool]$ShellIntegration}
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'candidate.json'),($manifest|ConvertTo-Json),(New-Object System.Text.UTF8Encoding($false)))
}finally{
    if(Test-Path -LiteralPath $ownedBin){Remove-Item -LiteralPath $ownedBin -Recurse -Force -ErrorAction SilentlyContinue}
}
