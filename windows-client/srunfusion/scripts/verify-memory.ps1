[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [string]$EvidenceDirectory = (Join-Path $PSScriptRoot ('../target/verification/memory-' + (Get-Date -Format 'yyyyMMdd-HHmmss-fff'))),
    [ValidateRange(0,600)][int]$ObservationSeconds=0
)
$ErrorActionPreference = 'Stop'
$Executable = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $Executable).Path)
$EvidenceDirectory = [IO.Path]::GetFullPath($EvidenceDirectory)
if (Test-Path -LiteralPath $EvidenceDirectory) { throw "Evidence directory must be new: $EvidenceDirectory" }
New-Item -ItemType Directory -Path $EvidenceDirectory | Out-Null

function Write-SyntheticBmp([string]$Path) {
    $w = 512; $h = 512; $bytes = 54 + $w * $h * 3
    $data = [byte[]]::new($bytes)
    $data[0] = 0x42; $data[1] = 0x4d
    [BitConverter]::GetBytes([uint32]$bytes).CopyTo($data, 2)
    [BitConverter]::GetBytes([uint32]54).CopyTo($data, 10)
    [BitConverter]::GetBytes([uint32]40).CopyTo($data, 14)
    [BitConverter]::GetBytes([int32]$w).CopyTo($data, 18)
    [BitConverter]::GetBytes([int32]$h).CopyTo($data, 22)
    [BitConverter]::GetBytes([uint16]1).CopyTo($data, 26)
    [BitConverter]::GetBytes([uint16]24).CopyTo($data, 28)
    for ($i = 54; $i -lt $bytes; $i += 3) { $data[$i] = 180; $data[$i + 1] = 120; $data[$i + 2] = 60 }
    [IO.File]::WriteAllBytes($Path, $data)
}

function New-Fixture([string]$Name, [bool]$WithBackground) {
    $dir = Join-Path $EvidenceDirectory $Name
    $appdata = Join-Path $dir 'appdata'; $temp = Join-Path $dir 'temp'
    New-Item -ItemType Directory -Force -Path (Join-Path $appdata 'SrunFusion'), $temp | Out-Null
    $background = ''
    if ($WithBackground) { $background = Join-Path $dir 'synthetic.bmp'; Write-SyntheticBmp $background }
    $cfg = [ordered]@{
        auth = @{ username = ''; password_enc = ''; server = '127.0.0.1' }
        app = @{ mode = 'dhcp'; auto_connect = $false; silent_start = $true; start_minimized = $false; close_to_tray = $false; keep_alive = $false; auto_reconnect = $false; boot = $false; theme = 'light' }
        time = @{ enabled = $false }
        appearance = @{ style = 'plain'; pierce = $false; bg_mode = $(if ($WithBackground) { 'full' } else { 'none' }); bg_image = $background; veil = 0; sheet_alpha = 1; blur = 0; sheet_blur = 24 }
        network = @{ iface = 'auto'; dns1 = ''; dns2 = '' }
        wifi = @{ ssid = ''; password = '' }
    }
    [IO.File]::WriteAllText((Join-Path $appdata 'SrunFusion/config.json'), ($cfg | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    @{ dir = $dir; appdata = $appdata; temp = $temp }
}

function Measure-Fixture([string]$Name, [bool]$WithBackground) {
    $f = New-Fixture $Name $WithBackground
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable; $info.WorkingDirectory = $f.dir; $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    foreach ($key in @($info.EnvironmentVariables.Keys)) { if ($key -like 'SRUN_*') { $info.EnvironmentVariables.Remove($key) } }
    $info.EnvironmentVariables['APPDATA'] = $f.appdata; $info.EnvironmentVariables['TEMP'] = $f.temp; $info.EnvironmentVariables['TMP'] = $f.temp; $info.EnvironmentVariables['SRUN_TEST_MODE'] = '1'
    $process = [Diagnostics.Process]::Start($info)
    try {
        Start-Sleep -Seconds 5
        $process.Refresh()
        $trace=@();$elapsed=[Diagnostics.Stopwatch]::StartNew();$cpuBefore=$process.TotalProcessorTime.TotalMilliseconds
        if($ObservationSeconds-gt 0){
            while($elapsed.Elapsed.TotalSeconds-lt $ObservationSeconds){
                Start-Sleep -Milliseconds 500;$process.Refresh()
                if($process.HasExited){throw "Owned resource probe ended early: $Name"}
                $trace+=[ordered]@{elapsedMs=$elapsed.ElapsedMilliseconds;privateKB=[math]::Round($process.PrivateMemorySize64/1KB);workingSetKB=[math]::Round($process.WorkingSet64/1KB);handles=$process.HandleCount;threads=$process.Threads.Count}
            }
        }
        $cpuMs=$process.TotalProcessorTime.TotalMilliseconds-$cpuBefore
        [ordered]@{
            case = $Name; withBackground = $WithBackground; pid = $process.Id
            workingSetKB = [math]::Round($process.WorkingSet64 / 1KB)
            privateKB = [math]::Round($process.PrivateMemorySize64 / 1KB)
            pagedKB = [math]::Round($process.PagedMemorySize64 / 1KB)
            handles = $process.HandleCount; threads = $process.Threads.Count
            observationSeconds=$ObservationSeconds
            cpuOneCorePercent=$(if($ObservationSeconds-gt 0){[math]::Round(100*$cpuMs/$elapsed.Elapsed.TotalMilliseconds,3)}else{$null})
            cpuMachinePercent=$(if($ObservationSeconds-gt 0){[math]::Round(100*$cpuMs/$elapsed.Elapsed.TotalMilliseconds/[Environment]::ProcessorCount,3)}else{$null})
            trace=$trace
        }
    } finally {
        if (-not $process.HasExited) {
            $running = Get-Process -Id $process.Id -ErrorAction SilentlyContinue
            if ($null -eq $running -or [IO.Path]::GetFullPath($running.Path) -ine $Executable -or $running.StartTime -ne $process.StartTime) { throw "Refusing to stop an unowned process: $($process.Id)" }
            Stop-Process -Id $process.Id
            if (-not $process.WaitForExit(10000)) { throw "Owned memory probe did not exit: $($process.Id)" }
        }
        $process.Dispose()
    }
}

$rows = @(Measure-Fixture 'no-background-hidden' $false; Measure-Fixture 'background-hidden' $true)
$report = [ordered]@{
    passed = $true; completed = [DateTimeOffset]::Now.ToString('o'); executable = $Executable
    sha256 = (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash; samples = $rows
    boundary = 'Isolated SRUN_TEST_MODE processes with synthetic config/background. Working Set and Private Bytes are separate; no real user profile, network, or system settings.'
}
[IO.File]::WriteAllText((Join-Path $EvidenceDirectory 'memory.json'), ($report | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
$report | ConvertTo-Json -Depth 8
