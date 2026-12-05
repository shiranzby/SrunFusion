param([Parameter(Mandatory)][string]$Executable,[Parameter(Mandatory)][string]$EvidenceDirectory)
$ErrorActionPreference='Stop'
$utf8NoBom=[Text.UTF8Encoding]::new($false)
$Executable=(Resolve-Path -LiteralPath $Executable).Path
$EvidenceDirectory=[IO.Path]::GetFullPath($EvidenceDirectory)
if(Test-Path -LiteralPath $EvidenceDirectory){throw 'Evidence directory must be new'}
New-Item -ItemType Directory -Path $EvidenceDirectory|Out-Null
$rows=@()
foreach($theme in @('light','dark')){
    $directory=Join-Path $EvidenceDirectory $theme
    $profile=Join-Path $directory 'appdata';$temp=Join-Path $directory 'temp'
    New-Item -ItemType Directory -Path (Join-Path $profile 'SrunFusion'),$temp|Out-Null
    [IO.File]::WriteAllText((Join-Path $profile 'SrunFusion/config.json'),(@{auth=@{username='';password_enc='';server='127.0.0.1'};app=@{theme=$theme;mode='dhcp';auto_connect=$false;auto_reconnect=$false;boot=$false;silent_start=$true};time=@{enabled=$false};appearance=@{style='plain';bg_mode='none'};vpn=@{auto_connect=$false}}|ConvertTo-Json -Depth 6),$utf8NoBom)
    foreach($phase in @('chart','reload')){
        $output=if($phase-eq'chart'){$directory}else{Join-Path $directory 'reload'}
        New-Item -ItemType Directory -Path $output -Force|Out-Null
        $start=[Diagnostics.ProcessStartInfo]::new();$start.FileName=$Executable;$start.WorkingDirectory=$output;$start.UseShellExecute=$false;$start.CreateNoWindow=$true;$start.WindowStyle='Hidden'
        foreach($key in @($start.EnvironmentVariables.Keys)){if($key-like'SRUN_*'){$start.EnvironmentVariables.Remove($key)}}
        foreach($entry in @{APPDATA=$profile;TEMP=$temp;TMP=$temp;SRUN_TEST_MODE='1';SRUN_FUSION_TEST='1';SRUN_CHART_TEST='1';SRUN_DUMP=$output}.GetEnumerator()){$start.EnvironmentVariables[$entry.Key]=$entry.Value}
        if($phase-eq'reload'){$start.EnvironmentVariables['SRUN_CHART_RELOAD']='1'}
        $process=[Diagnostics.Process]::Start($start);$started=$process.StartTime
        try{
            if(-not$process.WaitForExit(30000)){throw 'Owned chart test exceeded 30 seconds'}
            $check=Get-Content -LiteralPath (Join-Path $output 'chart-check.json') -Raw -Encoding UTF8|ConvertFrom-Json
            $rows+=@{theme=$theme;phase=$phase;exitCode=$process.ExitCode;check=$check}
        }finally{
            if(-not$process.HasExited){$owned=Get-Process -Id $process.Id -ErrorAction Stop;if($owned.Path-ine$Executable-or$owned.StartTime-ne$started){throw 'Refusing to end an unowned process'};$process.Kill();$process.WaitForExit(5000)|Out-Null}
            $process.Dispose()
        }
    }
}
$passed=@($rows|Where-Object{$_.exitCode-ne0-or-not$_.check.passed}).Count-eq0
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'summary.json'),(@{passed=$passed;sha256=(Get-FileHash -LiteralPath $Executable).Hash;rows=$rows;scope='Owned isolated application WndProc and new-process reload; no real authentication or network changes'}|ConvertTo-Json -Depth 9),$utf8NoBom)
$rows|ForEach-Object{@{theme=$_.theme;phase=$_.phase;passed=$_.check.passed;checks=$_.check.checks.Count;failures=@($_.check.checks|Where-Object{-not$_.pass})}}|ConvertTo-Json -Depth 6
if(-not$passed){exit 1}
