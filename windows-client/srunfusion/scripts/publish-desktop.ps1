[CmdletBinding(DefaultParameterSetName='Auto')]
param(
    [string]$PackageDirectory='',
    [Parameter(Mandatory,ParameterSetName='Release')][switch]$Release,
    [switch]$WaitForExit,
    [ValidateRange(1,86400)][int]$WaitSeconds=43200
)
$ErrorActionPreference='Stop'
# scripts -> srunfusion -> windows-client -> migrated srun project.
$projectDirectory=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$workspace=[IO.Path]::GetFullPath((Join-Path $projectDirectory '../..'))
$audit=Join-Path $workspace 'outputs/fusion-audit'
[IO.Directory]::CreateDirectory($audit)|Out-Null
function Read-FrozenPackage([string]$Directory) {
    $manifest=Get-Content -LiteralPath (Join-Path $Directory 'manifest.json') -Raw -Encoding UTF8|ConvertFrom-Json
    if($manifest.version-notmatch'^\d+\.\d+\.\d+$'-or-not$manifest.PSObject.Properties['candidate']-or
        ($null-ne$manifest.candidate-and([string]$manifest.candidate)-notmatch'^[1-9]\d{0,4}$')){
        throw '缺少有效的冻结版本或候选编号'
    }
    $isRelease=$null-eq$manifest.candidate
    $deliveryName=if($isRelease){"v$($manifest.version)-delivery-check.json"}else{"candidate$($manifest.candidate)-delivery-check.json"}
    $delivery=Get-Content -LiteralPath (Join-Path $audit $deliveryName) -Raw -Encoding UTF8|ConvertFrom-Json
    if(-not$delivery.passed-or-not$delivery.PSObject.Properties['candidate']-or$delivery.candidate-ne$manifest.candidate-or
        $manifest.exeSha256-notmatch'^[A-Fa-f0-9]{64}$'-or$delivery.exeSha256-ne$manifest.exeSha256-or
        (($isRelease-or$delivery.version)-and$delivery.version-ne$manifest.version)){
        throw '交付检查未通过或版本/哈希不匹配，桌面未更新'
    }
    [pscustomobject]@{
        directory=$Directory
        version=[version]$manifest.version
        isRelease=$isRelease
        candidate=$manifest.candidate
        manifest=$manifest
    }
}

function Get-LatestFrozenPackage {
    $packages=foreach($directory in Get-ChildItem -LiteralPath (Join-Path $workspace 'outputs') -Directory){
        if($directory.Name-notmatch'^fusion-client-v\d+\.\d+\.\d+(?:-candidate[1-9]\d{0,4})?$'){continue}
        if(-not(Test-Path -LiteralPath ($directory.FullName+'.zip') -PathType Leaf)){continue}
        try{$package=Read-FrozenPackage $directory.FullName}catch{continue}
        $expectedName="fusion-client-v$($package.version)"
        if(-not$package.isRelease){$expectedName+="-candidate$($package.candidate)"}
        if($directory.Name-ceq$expectedName-and(-not$Release-or$package.isRelease)){$package}
    }
    $packages|Sort-Object version,isRelease,candidate -Descending|Select-Object -First 1
}

$packageExplicit=[bool]$PackageDirectory
$package=if($packageExplicit){Read-FrozenPackage (Resolve-Path -LiteralPath $PackageDirectory).Path}else{Get-LatestFrozenPackage}
if(-not$package){throw '没有已完成冻结的交付包'}
if($Release-and-not$package.isRelease){throw '指定目录是编号候选包，请选择正式版目录'}
$PackageDirectory=$package.directory
$manifest=$package.manifest
$desktop=[Environment]::GetFolderPath('Desktop')
if(-not$desktop-or-not(Test-Path -LiteralPath $desktop -PathType Container)){throw '无法找到当前用户桌面'}
$target=Join-Path $desktop 'srunfusion.exe'
$desktopSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
function Get-ActiveClient {
    $instance=$null
    try {
        # Renamed archive copies use the same session-local mutex as the desktop build.
        $registered=[Threading.Mutex]::TryOpenExisting('Local\SrunFusion_SingleInstance',[ref]$instance)
    } catch {
        if($_.Exception.GetBaseException() -isnot [UnauthorizedAccessException]){throw}
        $registered=$true
    } finally {
        if($instance){$instance.Dispose()}
    }
    $processes=@(Get-Process -Name srunfusion -ErrorAction SilentlyContinue|Where-Object{
        $_.SessionId -eq $desktopSession -and (!$_.Path-or$_.Path-ieq$target)
    })
    [pscustomobject]@{active=($registered-or$processes.Count-gt0);sharedInstance=$registered;processes=$processes}
}
$utf8NoBom=[Text.UTF8Encoding]::new($false)
$pendingPath=Join-Path $audit 'desktop-pending.json'
$client=Get-ActiveClient
if($client.active){
    if(-not$WaitForExit){throw '仍有 SrunFusion 实例在运行。请从托盘正常退出，可用 -WaitForExit 等待退出后自动更新。'}
    $pending=@{state='waiting';version=$manifest.version;candidate=$manifest.candidate;package=$PackageDirectory;exeSha256=$manifest.exeSha256;publisherPid=$PID;sharedInstance=$client.sharedInstance;waitingPids=@($client.processes|ForEach-Object{$_.Id});queuedUtc=[DateTime]::UtcNow.ToString('o');deadlineUtc=[DateTime]::UtcNow.AddSeconds($WaitSeconds).ToString('o')}
    [IO.File]::WriteAllText($pendingPath,($pending|ConvertTo-Json -Depth 5),$utf8NoBom)
    $deadline=[DateTime]::UtcNow.AddSeconds($WaitSeconds)
    do{
        if([DateTime]::UtcNow-ge$deadline){$pending.state='expired';[IO.File]::WriteAllText($pendingPath,($pending|ConvertTo-Json -Depth 5),$utf8NoBom);throw '等待客户端正常退出已超时，桌面旧版保持不变'}
        # Wait only; never stop a running client or touch its network sessions.
        if($client.processes.Count){try{$null=$client.processes[0].WaitForExit(1000)}catch{Start-Sleep -Milliseconds 1000}}
        else{Start-Sleep -Milliseconds 1000}
        $client=Get-ActiveClient
    }while($client.active)
    if(-not $packageExplicit){
        # Only an automatic request should select a newer delivery after waiting.
        $latest=Get-LatestFrozenPackage
        $newer=$latest-and($latest.version-gt$package.version-or($latest.version-eq$package.version-and(
            ($latest.isRelease-and-not$package.isRelease)-or
            (-not$latest.isRelease-and-not$package.isRelease-and[int]$latest.candidate-gt[int]$package.candidate)
        )))
        if($newer){
            $pending.state='superseded'
            [IO.File]::WriteAllText($pendingPath,($pending|ConvertTo-Json -Depth 5),$utf8NoBom)
            $PackageDirectory=$latest.directory
            $manifest=$latest.manifest
        }
    }
}
$mappings=@(
    @{source='vpn-runtime/libcrypto-3-x64.dll';target='vpn-runtime/libcrypto-3-x64.dll'},
    @{source='vpn-runtime/libssl-3-x64.dll';target='vpn-runtime/libssl-3-x64.dll'},
    @{source='vpn-runtime/OpenSSL-LICENSE.txt';target='vpn-runtime/OpenSSL-LICENSE.txt'},
    @{source='LICENSE.txt';target='vpn-runtime/SrunFusion-LICENSE.txt'},
    @{source='SrunFusion.exe';target='srunfusion.exe'}
)
$staged=[Collections.Generic.List[object]]::new();$copied=[Collections.Generic.List[string]]::new()
try{
    # Validate and stage every file before replacing any installed file.
    foreach($mapping in $mappings){
        $source=Join-Path $PackageDirectory $mapping.source;$destination=Join-Path $desktop $mapping.target
        $record=@($manifest.files|Where-Object{$_.file-ceq$mapping.source})
        if($record.Count-ne1-or(Get-FileHash -LiteralPath $source).Hash-ne$record[0].sha256){throw "候选文件哈希不匹配：$($mapping.source)"}
        if($mapping.source-eq'SrunFusion.exe'-and$record[0].sha256-ne$manifest.exeSha256){throw 'EXE与候选清单不匹配'}
        if(Test-Path -LiteralPath $destination){
            $existing=Get-Item -LiteralPath $destination -Force
            if($existing.PSIsContainer-or$existing.Attributes-band[IO.FileAttributes]::ReparsePoint){throw "目标不是普通文件：$destination"}
            if((Get-FileHash -LiteralPath $destination).Hash-eq$record[0].sha256){continue}
        }
        [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destination))|Out-Null
        $temporary=$destination+'.'+[Guid]::NewGuid().ToString('N')+'.new'
        $item=@{temporary=$temporary;destination=$destination;sha256=$record[0].sha256};$staged.Add($item)
        [IO.File]::Copy($source,$temporary,$false)
        if((Get-FileHash -LiteralPath $temporary).Hash-ne$item.sha256){throw "暂存文件校验失败：$($mapping.source)"}
    }
    if((Get-ActiveClient).active){throw '校验期间有 SrunFusion 实例启动。请正常退出后重新发布。'}
    foreach($item in $staged){
        if(Test-Path -LiteralPath $item.destination){[IO.File]::Replace($item.temporary,$item.destination,[NullString]::Value,$true)}
        else{[IO.File]::Move($item.temporary,$item.destination)}
        $copied.Add($item.destination)
    }
    $files=@(foreach($mapping in $mappings){
        $destination=Join-Path $desktop $mapping.target
        $source=Join-Path $PackageDirectory $mapping.source
        $hash=(Get-FileHash -LiteralPath $destination).Hash
        if($hash-ne(Get-FileHash -LiteralPath $source).Hash){throw "桌面文件读回不一致：$destination"}
        @{path=$destination;bytes=(Get-Item -LiteralPath $destination).Length;sha256=$hash}
    })
    $receipt=@{passed=$true;candidate=$manifest.candidate;version=$manifest.version;package=$PackageDirectory;executable=$target;exeSha256=$manifest.exeSha256;updatedUtc=[DateTime]::UtcNow.ToString('o');copied=$copied.ToArray();files=$files;scope='Verified desktop executable and required local runtime; client not launched, user configuration not changed.'}
    [IO.File]::WriteAllText((Join-Path $audit 'desktop-current.json'),($receipt|ConvertTo-Json -Depth 7),$utf8NoBom)
    if($WaitForExit){[IO.File]::WriteAllText($pendingPath,(@{state='completed';version=$manifest.version;candidate=$manifest.candidate;exeSha256=$manifest.exeSha256;publisherPid=$PID;completedUtc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json),$utf8NoBom)}
    $receipt|ConvertTo-Json -Depth 7
}catch{
    if($WaitForExit){[IO.File]::WriteAllText($pendingPath,(@{state='failed';version=$manifest.version;candidate=$manifest.candidate;publisherPid=$PID;error=$_.Exception.Message;failedUtc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json),$utf8NoBom)}
    throw
}finally{
    foreach($item in $staged){if(Test-Path -LiteralPath $item.temporary -PathType Leaf){Remove-Item -LiteralPath $item.temporary -Force}}
}
