[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$EvidenceDirectory
)
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath $Executable).Path
$evidence = [IO.Path]::GetFullPath($EvidenceDirectory)
if (Test-Path -LiteralPath $evidence) { throw 'Storage evidence directory must be new' }
[void][IO.Directory]::CreateDirectory($evidence)
$evidence = (Resolve-Path -LiteralPath $evidence).Path
$bin = Join-Path ([IO.Path]::GetTempPath()) ('srunfusion-storage-bin-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
[void][IO.Directory]::CreateDirectory($bin)
$ownedExe = Join-Path $bin ([IO.Path]::GetFileName($source))
Copy-Item -LiteralPath $source -Destination $ownedExe
$hash = (Get-FileHash -LiteralPath $ownedExe).Hash
if ($hash -ne (Get-FileHash -LiteralPath $source).Hash) { throw 'Storage test copy hash mismatch' }

$identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
$directoryPrefix = $evidence.TrimEnd('\') + '\'
$cases = [System.Collections.Generic.List[object]]::new()
$utf8 = [Text.UTF8Encoding]::new($false)

function Assert-FixtureDirectory([string]$Path) {
    if (-not ([IO.Path]::IsPathRooted($Path) -and ($Path -match '^[A-Za-z]:\\' -or $Path.StartsWith('\\')))) { throw 'ACL fixture path must be absolute' }
    $resolved = (Resolve-Path -LiteralPath $Path).Path
    if (-not $resolved.StartsWith($directoryPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "ACL target is outside the new evidence directory: $resolved"
    }
    for ($item = Get-Item -LiteralPath $resolved -Force; $null -ne $item; $item = $item.Parent) {
        if ($item -isnot [IO.DirectoryInfo] -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "ACL fixture contains a reparse point or non-directory: $($item.FullName)"
        }
    }
    return $resolved
}

function Test-CreateFixtureFile([string]$Path) {
    $probe = Join-Path $Path ('create-probe-' + [Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        $file = [IO.File]::Open($probe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    } catch { return ('0x{0:X8}' -f $_.Exception.GetBaseException().HResult) }
    $file.Dispose()
    [IO.File]::Delete($probe)
    return '0x00000000'
}

function Get-DataHashes([string]$Directory) {
    $files = [ordered]@{}
    foreach ($name in @('config.json', 'traffic-hours.json')) {
        $files[$name] = (Get-FileHash -LiteralPath (Join-Path $Directory $name)).Hash
    }
    return $files
}

function Invoke-StorageScenario($Fixture, [string]$Mode, [bool]$AllowFallback) {
    $output = Join-Path $Fixture.path $Mode
    $temp = Join-Path $output 'temp'
    [void][IO.Directory]::CreateDirectory($temp)
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $ownedExe
    $start.WorkingDirectory = $output
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.WindowStyle = 'Hidden'
    foreach ($key in @($start.EnvironmentVariables.Keys)) {
        if ($key -like 'SRUN_*') { $start.EnvironmentVariables.Remove($key) }
    }
    $envForTest = @{
        APPDATA = $Fixture.roaming; LOCALAPPDATA = $Fixture.localProfile; TMP = $temp; TEMP = $temp
        SRUN_TEST_MODE = '1'; SRUN_FUSION_TEST = '1'; SRUN_VPN_MODE_TEST = '1'; SRUN_DUMP = $output
    }
    if ($AllowFallback) { $envForTest['SRUN_TEST_LOCALAPPDATA'] = $Fixture.localProfile }
    if ($Mode -eq 'denied') { $envForTest['SRUN_VPN_MODE_DENIED'] = '1' }
    if ($Mode -eq 'reload') { $envForTest['SRUN_VPN_MODE_RELOAD'] = '1' }
    foreach ($entry in $envForTest.GetEnumerator()) { $start.EnvironmentVariables[$entry.Key] = $entry.Value }
    $process = [Diagnostics.Process]::Start($start)
    $started = $process.StartTime
    try {
        if (-not $process.WaitForExit(30000)) {
            $running = Get-Process -Id $process.Id -ErrorAction SilentlyContinue
            if ($null -ne $running -and $running.Path -ieq $ownedExe -and $running.StartTime -eq $started) {
                $running.Kill()
                [void]$running.WaitForExit(5000)
            }
            throw "Owned storage scenario exceeded 30 seconds: $output"
        }
        $resultPath = Join-Path $output 'result.txt'
        $result = if (Test-Path -LiteralPath $resultPath) { [IO.File]::ReadAllText($resultPath) } else { 'missing result.txt' }
        if ($process.ExitCode -ne 0 -or $result -ne 'OK') { throw "Storage scenario $output exited $($process.ExitCode): $result" }
        $check = Get-Content -LiteralPath (Join-Path $output 'vpn-mode-check.json') -Raw -Encoding UTF8 | ConvertFrom-Json
        if (-not $check.passed -or -not $check.rows.Count -or @($check.rows | Where-Object { -not $_.pass }).Count) {
            throw "Missing or unsuccessful VPN persistence checks: $output"
        }
        return [ordered]@{ path = $output; checks = $check.rows.Count; log = Join-Path $temp 'srun_fusion.log'; exitCode = $process.ExitCode }
    } finally { $process.Dispose() }
}

$failure = $null
try {
    foreach ($name in @('direct-denied', 'roaming-denied', 'local-conflict', 'pending-proxy-journal')) {
        $path = Join-Path $evidence $name
        $roaming = Join-Path $path 'roaming'
        $localProfile = Join-Path $path 'local'
        $primary = Join-Path $roaming 'SrunFusion'
        $local = Join-Path $localProfile 'SrunFusion'
        [void][IO.Directory]::CreateDirectory($primary)
        [void][IO.Directory]::CreateDirectory($localProfile)
        $config = [ordered]@{
            auth = @{ server = '127.0.0.1' }
            app = @{ title = "Storage fixture $name"; theme = 'light'; auto_connect = $false; auto_reconnect = $false; boot = $false; silent_start = $true }
            time = @{ enabled = $false }
            appearance = @{ style = 'plain'; bg_mode = 'none' }
            vpn = @{ server = '127.0.0.1'; auto_connect = $false; internet_only_campus = $false }
        }
        [IO.File]::WriteAllText((Join-Path $primary 'config.json'), ($config | ConvertTo-Json -Depth 6), $utf8)
        [IO.File]::WriteAllText((Join-Path $primary 'traffic-hours.json'),
            '{"version":1,"routes":[[],[{"hour":0,"received":1234,"sent":4321}],[]],"minutes":[[],[{"hour":0,"received":120,"sent":42}],[]]}', $utf8)
        $marker = Join-Path $local 'data-origin-v1.txt'
        $journal = Join-Path $primary 'vpn-proxy-lease-v1.dpapi'
        $localConfig = Join-Path $local 'config.json'
        $conflictHash = $null
        $journalHash = $null
        if ($name -eq 'local-conflict') {
            [void][IO.Directory]::CreateDirectory($local)
            [IO.File]::WriteAllText($localConfig, '{"app":{"title":"Independent storage fixture"}}', $utf8)
            $conflictHash = (Get-FileHash -LiteralPath $localConfig).Hash
        }
        if ($name -eq 'pending-proxy-journal') {
            [IO.File]::WriteAllText($journal, 'Synthetic pending lease marker. Never applied.', $utf8)
            $journalHash = (Get-FileHash -LiteralPath $journal).Hash
        }

        $fixture = [ordered]@{ name = $name; path = $path; roaming = $roaming; localProfile = $localProfile; primary = $primary; local = $local; originalHashes = Get-DataHashes $primary; passed = $false }
        $cases.Add($fixture)
        $aclTarget = Assert-FixtureDirectory $primary
        $baselineAcl = Get-Acl -LiteralPath $aclTarget
        $deniedAcl = Get-Acl -LiteralPath $aclTarget
        $rule = [Security.AccessControl.FileSystemAccessRule]::new($identity, [Security.AccessControl.FileSystemRights]::CreateFiles, [Security.AccessControl.AccessControlType]::Deny)
        $deniedAcl.AddAccessRule($rule)
        try {
            Set-Acl -LiteralPath (Assert-FixtureDirectory $primary) -AclObject $deniedAcl
            $fixture.createDeniedHResult = Test-CreateFixtureFile $aclTarget
            if ($fixture.createDeniedHResult -ne '0x80070005') { throw "Did not reproduce ERROR_ACCESS_DENIED for $name" }
            $mode = if ($name -eq 'roaming-denied') { 'select' } else { 'denied' }
            $fixture.run = Invoke-StorageScenario $fixture $mode ($name -ne 'direct-denied')
            $message = [IO.File]::ReadAllText($fixture.run.log)
            if ($message -notmatch 'os error 5') { throw "Client log is missing ERROR_ACCESS_DENIED for $name" }
            if ($name -eq 'roaming-denied' -and $message -notmatch '已使用本地数据目录') { throw 'Client did not log a successful migration' }
            if ($name -eq 'local-conflict' -and $message -notmatch '本地目录已有不同的') { throw 'Client did not explain the conflicting configuration' }
        } finally {
            Set-Acl -LiteralPath (Assert-FixtureDirectory $primary) -AclObject $baselineAcl
        }
        $restoredAcl = Get-Acl -LiteralPath (Assert-FixtureDirectory $primary)
        if ($restoredAcl.Sddl -ne $baselineAcl.Sddl) { throw "Fixture ACL did not restore for $name" }
        $fixture.createRestoredHResult = Test-CreateFixtureFile $aclTarget
        if ($fixture.createRestoredHResult -ne '0x00000000') { throw "Fixture retained its deny rule for $name" }

        if ($name -eq 'roaming-denied') {
            if ([IO.File]::ReadAllText($marker) -cne $primary) { throw 'Migration marker does not match its original directory' }
            $copiedConfig = Get-Content -LiteralPath $localConfig -Raw -Encoding UTF8 | ConvertFrom-Json
            if ($copiedConfig.app.title -cne $config.app.title -or -not $copiedConfig.vpn.internet_only_campus) {
                throw 'The selected VPN mode and original preferences did not coexist in the new directory'
            }
            $fixture.localHashes = Get-DataHashes $local
            if ($fixture.localHashes['traffic-hours.json'] -ne $fixture.originalHashes['traffic-hours.json']) { throw 'Migrated traffic history bytes changed' }
            $fixture.reload = Invoke-StorageScenario $fixture 'reload' $true
            foreach ($entry in (Get-DataHashes $local).GetEnumerator()) {
                if ($entry.Value -ne $fixture.localHashes[$entry.Name]) { throw "Reload unexpectedly rewrote the migrated $($entry.Name)" }
            }
        } else {
            if (Test-Path -LiteralPath $marker) { throw "A blocked migration wrote an origin marker for $name" }
            if ($conflictHash -and (Get-FileHash -LiteralPath $localConfig).Hash -ne $conflictHash) { throw 'Conflicting local configuration was overwritten' }
            if ($journalHash -and (Get-FileHash -LiteralPath $journal).Hash -ne $journalHash) { throw 'Synthetic proxy journal changed' }
            if (-not $conflictHash -and (Test-Path -LiteralPath $local)) { throw "Unexpected local data directory for $name" }
        }
        foreach ($entry in (Get-DataHashes $primary).GetEnumerator()) {
            if ($entry.Value -ne $fixture.originalHashes[$entry.Name]) { throw "The original $($entry.Name) changed for $name" }
        }
        $fixture.passed = $true
        Write-Output "PASS $name"
    }
} catch { $failure = $_.Exception.Message; throw } finally {
    if (Test-Path -LiteralPath $bin) { Remove-Item -LiteralPath $bin -Recurse -Force -ErrorAction SilentlyContinue }
    $summaryJson = ([ordered]@{
        passed = $null -eq $failure; error = $failure; executable = $source; sha256 = $hash; cases = $cases
        scope = 'Isolated Windows ACL, on-disk data and native VPN menu persistence with synthetic files. No network connection or system proxy changes.'
    } | ConvertTo-Json -Depth 10)
    [IO.File]::WriteAllText((Join-Path $evidence 'summary.json'), $summaryJson, $utf8)
}