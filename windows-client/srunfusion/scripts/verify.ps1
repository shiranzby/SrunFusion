[CmdletBinding()]
param(
    [string]$TargetDirectory = '',
    [switch]$UiSnapshots,
    [switch]$PanelBench,
    [switch]$SkipRegistryWrites
)

$ErrorActionPreference = 'Stop'
$projectDirectory = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
if ([string]::IsNullOrWhiteSpace($TargetDirectory)) {
    $TargetDirectory = Join-Path $projectDirectory 'target'
} elseif (-not [IO.Path]::IsPathRooted($TargetDirectory)) {
    $TargetDirectory = Join-Path $projectDirectory $TargetDirectory
}
$targetRoot = [IO.Path]::GetFullPath($TargetDirectory)
$runDirectory = Join-Path $targetRoot ('verification\' + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
$savedEnvironment = @{}
$environmentNames = @('APPDATA', 'TEMP', 'TMP')
$environmentNames += @(Get-ChildItem Env: | Where-Object Name -Like 'SRUN_*' | ForEach-Object Name)
$environmentNames += @('SRUN_NETTEST', 'SRUN_TEST_MODE', 'SRUN_UI_TEST', 'SRUN_DUMP', 'SRUN_DUMP_SCALES')
foreach ($name in ($environmentNames | Select-Object -Unique)) {
    $savedEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}
$verificationExitCode = 1
$locationPushed = $false

function Invoke-CargoStep {
    param([string]$LogName, [string[]]$CargoArguments)
    # Windows PowerShell 5.1 treats redirected native stderr as ErrorRecord.
    # Capture it without terminating early, then use the real process exit code.
    $previousErrorAction = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & cargo @CargoArguments 2>&1 | Tee-Object -FilePath (Join-Path $runDirectory $LogName)
        $cargoExitCode = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previousErrorAction
    }
    if ($cargoExitCode -ne 0) { throw "cargo $($CargoArguments -join ' ') failed ($cargoExitCode)" }
}

function Invoke-CandidateScenario {
    param(
        [string]$Executable,
        [string]$ScenarioDirectory,
        [string]$ProfileDirectory,
        [string]$LogPrefix,
        [hashtable]$ScenarioEnvironment,
        [int]$TimeoutMilliseconds
    )
    $startInfo = New-Object Diagnostics.ProcessStartInfo
    $startInfo.FileName = $Executable
    $startInfo.WorkingDirectory = $ScenarioDirectory
    $startInfo.UseShellExecute = $false
    $startInfo.CreateNoWindow = $true
    $startInfo.WindowStyle = [Diagnostics.ProcessWindowStyle]::Hidden
    $startInfo.RedirectStandardOutput = $true
    $startInfo.RedirectStandardError = $true
    # Build the child environment explicitly. Start-Process on Windows PowerShell
    # can reintroduce an inherited value removed from the parent process.
    foreach ($key in @($startInfo.EnvironmentVariables.Keys)) {
        if ($key -like 'SRUN_*') { $startInfo.EnvironmentVariables.Remove($key) }
    }
    $startInfo.EnvironmentVariables.Remove('SRUN_NETTEST')
    $startInfo.EnvironmentVariables['APPDATA'] = $ProfileDirectory
    $startInfo.EnvironmentVariables['TEMP'] = Join-Path $runDirectory 'temp'
    $startInfo.EnvironmentVariables['TMP'] = Join-Path $runDirectory 'tmp'
    $startInfo.EnvironmentVariables['SRUN_TEST_MODE'] = '1'
    foreach ($key in $ScenarioEnvironment.Keys) {
        $startInfo.EnvironmentVariables[$key] = [string]$ScenarioEnvironment[$key]
    }
    $scenarioProcess = New-Object Diagnostics.Process
    $scenarioProcess.StartInfo = $startInfo
    try {
        if (-not $scenarioProcess.Start()) { throw "Could not start scenario: $LogPrefix" }
        # Drain both redirected pipes while the process runs, so full pipe
        # buffers cannot deadlock WaitForExit.
        $stdoutTask = $scenarioProcess.StandardOutput.ReadToEndAsync()
        $stderrTask = $scenarioProcess.StandardError.ReadToEndAsync()
        if (-not $scenarioProcess.WaitForExit($TimeoutMilliseconds)) {
            $scenarioProcess.Kill()
            [void]$scenarioProcess.WaitForExit(5000)
            throw "Scenario $LogPrefix exceeded $TimeoutMilliseconds ms"
        }
        if (-not $stdoutTask.Wait(5000) -or -not $stderrTask.Wait(5000)) {
            throw "Scenario $LogPrefix output streams did not close"
        }
        [IO.File]::WriteAllText((Join-Path $ScenarioDirectory ($LogPrefix + '-stdout.log')), $stdoutTask.GetAwaiter().GetResult())
        [IO.File]::WriteAllText((Join-Path $ScenarioDirectory ($LogPrefix + '-stderr.log')), $stderrTask.GetAwaiter().GetResult())
        return $scenarioProcess.ExitCode
    } finally {
        $scenarioProcess.Dispose()
    }
}

try {
    New-Item -ItemType Directory -Path $runDirectory -Force | Out-Null
    foreach ($name in @('APPDATA', 'TEMP', 'TMP')) {
        $isolatedDirectory = Join-Path $runDirectory $name.ToLowerInvariant()
        New-Item -ItemType Directory -Path $isolatedDirectory -Force | Out-Null
        [Environment]::SetEnvironmentVariable($name, $isolatedDirectory, 'Process')
    }
    # Do not inherit preview, live authentication, image-setting or simulation hooks.
    foreach ($name in @($savedEnvironment.Keys | Where-Object { $_ -like 'SRUN_*' })) {
        [Environment]::SetEnvironmentVariable($name, $null, 'Process')
    }
    $env:SRUN_TEST_MODE = '1'
    Push-Location -LiteralPath $projectDirectory
    $locationPushed = $true
    Get-Command cargo -ErrorAction Stop | Out-Null
    $rustVersion = (& rustc --version | Out-String).Trim()
    $cargoVersion = (& cargo --version | Out-String).Trim()
    Write-Output "Project: $projectDirectory"
    Write-Output "Evidence: $runDirectory"
    Write-Output $rustVersion
    Write-Output $cargoVersion

    $registryWriteTests = @()
    $testArguments = @('test', '--workspace', '--locked', '--target-dir', $targetRoot)
    if ($SkipRegistryWrites) {
        $registryWriteTests = @(
            'system_settings::tests::real_autostart_registry_backend_writes_exact_command_then_deletes_only_its_value'
            'time_sync::tests::time_hook_uses_real_unique_registry_backend_and_captures_task_commands'
        )
        $testArguments += '--'
        foreach ($name in $registryWriteTests) { $testArguments += @('--skip', $name) }
    }
    if (-not $env:EASYCONNECT_OPENSSL_DIR) {
        $outputsRoot = Join-Path (Split-Path -Parent (Split-Path -Parent $projectDirectory)) 'outputs'
        if (Test-Path -LiteralPath $outputsRoot) {
            $runtime = Get-ChildItem -LiteralPath $outputsRoot -Directory | Sort-Object Name -Descending | ForEach-Object { Join-Path $_.FullName 'vpn-runtime' } | Where-Object { (Test-Path -LiteralPath (Join-Path $_ 'libssl-3-x64.dll')) -and (Test-Path -LiteralPath (Join-Path $_ 'libcrypto-3-x64.dll')) } | Select-Object -First 1
            if ($runtime) { $env:EASYCONNECT_OPENSSL_DIR = $runtime }
        }
    }
    Invoke-CargoStep -LogName 'cargo-test.log' -CargoArguments $testArguments
    Invoke-CargoStep -LogName 'cargo-release.log' -CargoArguments @('build', '--release', '--locked', '--target-dir', $targetRoot)

    $candidate = Join-Path $targetRoot 'release\SrunFusion.exe'
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw "Missing release executable: $candidate" }
    $netExitCode = Invoke-CandidateScenario -Executable $candidate -ScenarioDirectory $runDirectory `
        -ProfileDirectory (Join-Path $runDirectory 'appdata') -LogPrefix 'nettest' `
        -ScenarioEnvironment @{ SRUN_NETTEST = $runDirectory } -TimeoutMilliseconds 90000
    if ($netExitCode -ne 0) { throw "SRUN_NETTEST failed ($netExitCode)" }
    $netReport = Join-Path $runDirectory 'net_test.txt'
    if (-not (Test-Path -LiteralPath $netReport -PathType Leaf)) { throw 'SRUN_NETTEST did not create net_test.txt' }
    $netText = Get-Content -LiteralPath $netReport -Raw -Encoding UTF8
    if ($netText -notmatch 'ALL PASS' -or $netText -match '\[FAIL\]') { throw 'SRUN_NETTEST report contains failure or lacks ALL PASS' }
    $uiMessageIntegration = 'not tested'
    $offscreenSnapshots = [ordered]@{ light = 0; dark = 0; total = 0 }
    $uiChecks=[ordered]@{}
    $imageGeometry=New-Object Collections.Generic.List[object]
    if ($UiSnapshots) {
        foreach ($theme in @('light', 'dark')) {
            $themeDirectory = Join-Path $runDirectory $theme
            $profileDirectory = Join-Path $themeDirectory 'appdata'
            $configDirectory = Join-Path $profileDirectory 'SrunFusion'
            New-Item -ItemType Directory -Path $configDirectory -Force | Out-Null
            $configuration = [ordered]@{
                auth = @{ username = ''; password_enc = ''; server = '127.0.0.1:18080' }
                app = @{ theme = $theme; auto_connect = $false; boot = $false; silent_start = $false; start_minimized = $false; auto_reconnect = $false; mode = 'dhcp' }
                time = @{ enabled = $false; apply = '' }
                appearance = @{ style = 'plain'; pierce = $false; bg_mode = 'none'; bg_image = ''; icon = ''; veil = 0; sheet_alpha = 1 }
                network = @{ iface = 'auto'; dns1 = ''; dns2 = '' }
                wifi = @{ ssid = ''; password = '' }
            }
            # serde_json expects UTF-8 without a BOM, including on Windows PowerShell 5.1.
            $configPath = Join-Path $configDirectory 'config.json'
            [IO.File]::WriteAllText($configPath, ($configuration | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
            $scenarioEnvironment=@{ SRUN_UI_TEST = '1'; SRUN_DUMP = $themeDirectory; SRUN_DUMP_SCALES = '1,1.25,1.5,2' }
            if($PanelBench){$scenarioEnvironment['SRUN_PANEL_BENCH']='1'}
            $uiExitCode = Invoke-CandidateScenario -Executable $candidate -ScenarioDirectory $themeDirectory `
                -ProfileDirectory $profileDirectory -LogPrefix 'ui' -TimeoutMilliseconds 45000 `
                -ScenarioEnvironment $scenarioEnvironment
            if ($uiExitCode -ne 0) { throw "UI snapshot run ($theme) failed ($uiExitCode)" }
            $uiReportPath = Join-Path $themeDirectory 'ui_test.txt'
            $dumpReportPath = Join-Path $themeDirectory 'dump_result.txt'
            if (-not (Test-Path -LiteralPath $uiReportPath) -or -not (Test-Path -LiteralPath $dumpReportPath)) {
                throw "UI snapshot run ($theme) did not create its result reports"
            }
            $uiText = Get-Content -LiteralPath $uiReportPath -Raw -Encoding UTF8
            $dumpText = (Get-Content -LiteralPath $dumpReportPath -Raw -Encoding UTF8).Trim()
            if ($uiText -notmatch '(?m)^PASS\s' -or $uiText -notmatch '\d+ checks passed' -or $uiText -match '\bFAIL\b') {
                throw "UI message integration ($theme) did not pass all reported checks"
            }
            if ($dumpText -ne 'OK') { throw "Offscreen rendering ($theme) failed: $dumpText" }
            $uiChecks[$theme]=[int]([regex]::Match($uiText,'(\d+) checks passed').Groups[1].Value)
            foreach ($scale in @('100', '125', '150', '200')) {
                foreach ($view in @('login', 'connected', 'panel0', 'panel1', 'panel2', 'panel3', 'panel4', 'panel5', 'card-blur-low', 'card-blur-high', 'log-scrolled', 'login-min')) {
                    $snapshotPath = Join-Path $themeDirectory ($view + '@' + $scale + '.bmp')
                    if (-not (Test-Path -LiteralPath $snapshotPath) -or (Get-Item -LiteralPath $snapshotPath).Length -le 54) {
                        throw "Missing or empty offscreen snapshot: $snapshotPath"
                    }
                }
            }
            foreach($view in @('role','log','long-input','error','interfaces','time-permission','wifi-paused','wifi-cleanup')){
                if(-not(Test-Path -LiteralPath (Join-Path $themeDirectory ($view+'@125.bmp')))){throw "Missing supplemental scene: $view"}
            }
            foreach($imageFile in Get-ChildItem -LiteralPath $themeDirectory -Filter '*.bmp' -File){
                $reader=[IO.BinaryReader]::new([IO.File]::OpenRead($imageFile.FullName))
                try{$null=$reader.ReadBytes(18);$width=$reader.ReadInt32();$height=[Math]::Abs($reader.ReadInt32())}finally{$reader.Dispose()}
                $parts=$imageFile.BaseName.Split('@');$percent=[int]$parts[1]
                $baseWidth=if($parts[0] -eq 'login-min'){560}elseif($parts[0] -like 'panel*' -or $parts[0] -in @('interfaces','time-permission')){720}else{640}
                $expectedWidth=[int]($baseWidth*$percent/100)
            $baseHeight=if($parts[0] -like 'panel*' -or $parts[0] -in @('interfaces','time-permission')){816}else{620}
                $expectedHeight=[int]($baseHeight*$percent/100)
                if($width -ne $expectedWidth -or $height -ne $expectedHeight){throw "Wrong screenshot geometry: $($imageFile.Name) $width x $height"}
                $imageGeometry.Add([ordered]@{theme=$theme;file=$imageFile.Name;width=$width;height=$height})
            }
            $snapshotCount = @(Get-ChildItem -LiteralPath $themeDirectory -Filter '*.bmp' -File).Count
            if($snapshotCount -ne 56){throw "Expected 56 images per theme, got $snapshotCount"}
            $offscreenSnapshots[$theme] = $snapshotCount
            $offscreenSnapshots.total += $snapshotCount
        }
        $uiMessageIntegration = 'passed'
    }
    $candidateFile = Get-Item -LiteralPath $candidate
    $hash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash
    $summary = [ordered]@{
        completedUtc = [DateTime]::UtcNow.ToString('o')
        project = $projectDirectory
        rust = $rustVersion
        cargo = $cargoVersion
        executable = $candidate
        bytes = $candidateFile.Length
        sha256 = $hash
        cargoTest = 'passed'
        excludedRegistryWriteTests = $registryWriteTests
        releaseBuild = 'passed'
        loopbackNetTest = 'passed'
        uiMessageIntegration = $uiMessageIntegration
        uiChecksPerTheme = $uiChecks
        offscreenSnapshots = $offscreenSnapshots
        imageGeometry = $imageGeometry
        realCampusNetwork = 'not tested'
        realPppoe = 'not tested'
        realUi = 'not tested'
        snapshotScope = 'Current geometry for shared native components; full fusion pages are verified by verify-fusion.ps1'
        systemSettingsWrites = 'not tested'
    }
    $summary | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $runDirectory 'summary.json') -Encoding UTF8
    Write-Output "PASS: $($candidateFile.Length) bytes; SHA256 $hash"
    Write-Output "Evidence: $runDirectory"
    $verificationExitCode = 0
} catch {
    Write-Error -Message $_.Exception.Message -ErrorAction Continue
    if (Test-Path -LiteralPath $runDirectory) {
        $_.Exception.ToString() | Set-Content -LiteralPath (Join-Path $runDirectory 'failure.txt') -Encoding UTF8
    }
} finally {
    if ($locationPushed) { Pop-Location }
    foreach ($name in $savedEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($name, $savedEnvironment[$name], 'Process')
    }
}
exit $verificationExitCode
