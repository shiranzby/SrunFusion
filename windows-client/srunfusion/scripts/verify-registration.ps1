[CmdletBinding()]
param([Parameter(Mandatory)][string]$TestExecutable,[Parameter(Mandatory)][string]$EvidenceDirectory,[switch]$TimeoutDrill)
$ErrorActionPreference='Stop'
$TestExecutable=[IO.Path]::GetFullPath((Resolve-Path -LiteralPath $TestExecutable).Path)
if([IO.Path]::GetFileName($TestExecutable)-notlike 'srun_native-*.exe'){throw 'An owned Rust test executable is required'}
$EvidenceDirectory=[IO.Path]::GetFullPath($EvidenceDirectory)
if(Test-Path -LiteralPath $EvidenceDirectory){throw 'Evidence directory must be new'}
New-Item -ItemType Directory -Path $EvidenceDirectory,(Join-Path $EvidenceDirectory 'appdata'),(Join-Path $EvidenceDirectory 'temp')|Out-Null
$info=[Diagnostics.ProcessStartInfo]::new();$info.FileName=$TestExecutable;$info.WorkingDirectory=$EvidenceDirectory
$info.UseShellExecute=$false;$info.CreateNoWindow=$true;$info.WindowStyle=[Diagnostics.ProcessWindowStyle]::Hidden
$info.RedirectStandardOutput=$true;$info.RedirectStandardError=$true
$info.Arguments='time_sync::tests::live_startup_registration_roundtrip --exact --ignored --nocapture --test-threads=1'
foreach($key in @($info.EnvironmentVariables.Keys)){if($key-like 'SRUN_*'){$info.EnvironmentVariables.Remove($key)}}
$info.EnvironmentVariables['APPDATA']=Join-Path $EvidenceDirectory 'appdata';$info.EnvironmentVariables['TEMP']=Join-Path $EvidenceDirectory 'temp';$info.EnvironmentVariables['TMP']=$info.EnvironmentVariables['TEMP']
$info.EnvironmentVariables['SRUN_LIVE_REGISTRATION']='1';$info.EnvironmentVariables['SRUN_REGISTRATION_AUDIT_DIR']=$EvidenceDirectory
if($TimeoutDrill){$info.EnvironmentVariables['SRUN_REGISTRATION_TIMEOUT_DRILL']='1'}
$project=Split-Path -Parent $PSScriptRoot
$sources=@{};foreach($name in @('system_settings.rs','time_sync.rs')){$sources[$name]=(Get-FileHash -LiteralPath (Join-Path $project ('src/'+$name)) -Algorithm SHA256).Hash}
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'candidate.json'),(@{testExecutable=$TestExecutable;sha256=(Get-FileHash -LiteralPath $TestExecutable -Algorithm SHA256).Hash;sourceSha256=$sources;timeoutDrill=[bool]$TimeoutDrill;scope='Real registration functions in a test harness; independent profile and guarded cleanup'}|ConvertTo-Json -Depth 5))
$failure=$null;$timedOut=$false;$cleanup=[ordered]@{passed=$false;writesStarted=$false;runEntries=@();task='not_inspected'}
$process=[Diagnostics.Process]::Start($info);$ownedStart=$process.StartTime
try{
    $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
    if(-not $process.WaitForExit($(if($TimeoutDrill){5000}else{30000}))){$timedOut=$true;throw 'Registration test timed out'}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'stdout.log'),$stdout.GetAwaiter().GetResult())
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'stderr.log'),$stderr.GetAwaiter().GetResult())
    if($process.ExitCode-ne 0){throw ('Registration test failed with exit '+$process.ExitCode)}
    $result=Get-Content -LiteralPath (Join-Path $EvidenceDirectory 'registration-result.json') -Raw -Encoding UTF8|ConvertFrom-Json
    if(-not $result.restored){throw 'Registration test did not confirm restoration'}
}catch{$failure=$_.Exception.Message}finally{
    try{
        if(-not $process.HasExited){
            $running=Get-Process -Id $process.Id -ErrorAction Stop
            if([IO.Path]::GetFullPath($running.Path)-ine $TestExecutable-or $running.StartTime-ne $ownedStart){throw 'Refusing to stop an unowned process'}
            $process.Kill();[void]$process.WaitForExit(5000)
        }
        if($timedOut){
            if(-not $stdout.Wait(5000)-or -not $stderr.Wait(5000)){throw 'Owned test streams did not close after timeout'}
            [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'stdout.log'),$stdout.GetAwaiter().GetResult())
            [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'stderr.log'),$stderr.GetAwaiter().GetResult())
        }
        $planPath=Join-Path $EvidenceDirectory 'registration-plan.json'
        if(Test-Path -LiteralPath $planPath){
            $plan=Get-Content -LiteralPath $planPath -Raw -Encoding UTF8|ConvertFrom-Json
            if($plan.pid-ne $process.Id-or $plan.executable-ine $TestExecutable-or -not $plan.initiallyAbsent){throw 'Registration ownership record mismatch'}
            $cleanup.writesStarted=$true
            $run=[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Run',$true)
            try{
                foreach($entry in @(@('SrunFusion',$plan.autostart),@('SrunFusion-TimeSync',$plan.time))){
                    if($null-ne $run-and $run.GetValueNames()-contains $entry[0]){
                        if($run.GetValueKind($entry[0])-ne [Microsoft.Win32.RegistryValueKind]::String-or $run.GetValue($entry[0],$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)-cne $entry[1]){throw 'A startup entry changed externally; cleanup refused'}
                        $run.DeleteValue($entry[0],$false)
                    }
                    if($null-ne $run-and $run.GetValueNames()-contains $entry[0]){throw 'Startup entry cleanup not confirmed'}
                    $cleanup.runEntries+=@{name=$entry[0];absent=$true}
                }
            }finally{if($null-ne $run){$run.Dispose()}}
            $scheduler=New-Object -ComObject 'Schedule.Service';$scheduler.Connect();$folder=$scheduler.GetFolder('\')
            function Get-OwnedTimeTask {
                try{return $folder.GetTask('SrunFusion-TimeSync')}catch{if($_.Exception.HResult-eq -2147024894){return $null};throw}
            }
            $task=Get-OwnedTimeTask
            if($null-ne $task){
                $actions=$task.Definition.Actions
                if($actions.Count-ne 1){throw 'Task changed externally; cleanup refused'}
                $action=$actions.Item(1)
                if($action.Type-ne 0-or $action.Path.Trim('"')-ine $TestExecutable-or $action.Arguments-ne '--sync-time'){throw 'Task target changed externally; cleanup refused'}
                $folder.DeleteTask('SrunFusion-TimeSync',0)
            }
            if($null-ne (Get-OwnedTimeTask)){throw 'Task cleanup not confirmed'}
            $cleanup.task='absent'
        }else{$cleanup.task='writes_not_started'}
        $cleanup.passed=$true
    }catch{$cleanup.error=$_.Exception.Message}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'cleanup.json'),($cleanup|ConvertTo-Json -Depth 6))
    $process.Dispose()
}
if(-not $cleanup.passed){throw ('Registration cleanup failed: '+$cleanup.error)}
if($TimeoutDrill-and $timedOut-and (Test-Path -LiteralPath (Join-Path $EvidenceDirectory 'timeout-ready'))){
    $result=@{timeoutDrill=$true;timedOut=$true;registeredBeforeTimeout=$true;restored=$cleanup.passed;scope='Owned test process stopped after five seconds; compare-and-remove cleanup only'}
    [IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'timeout-result.json'),($result|ConvertTo-Json))
    $result|ConvertTo-Json;return
}
if($failure){throw $failure}
$result|ConvertTo-Json
