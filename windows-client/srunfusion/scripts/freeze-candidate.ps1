[CmdletBinding(DefaultParameterSetName='Candidate')]
param(
    [Parameter(ParameterSetName='Candidate')]
    [ValidateRange(1,99999)][int]$Candidate=39,
    [Parameter(Mandatory,ParameterSetName='Release')][switch]$Release,
    [Parameter(Mandatory)][string]$Executable,
    [Parameter(Mandatory)][string]$RuntimeDirectory,
    [Parameter(Mandatory)][string]$VerificationSummary,
    [Parameter(Mandatory)][string]$FusionEvidence,
    [Parameter(Mandatory)][string]$ChartSummary,
    [switch]$NoPublish
)
$ErrorActionPreference='Stop'
$projectDirectory=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$srunDirectory=[IO.Path]::GetFullPath((Join-Path $projectDirectory '../..'))
$outputDirectory=Join-Path $srunDirectory 'outputs'
$auditDirectory=Join-Path $outputDirectory 'fusion-audit'
$Executable=(Resolve-Path -LiteralPath $Executable).Path
$RuntimeDirectory=(Resolve-Path -LiteralPath $RuntimeDirectory).Path
$FusionEvidence=(Resolve-Path -LiteralPath $FusionEvidence).Path
$versionMatch=Select-String -LiteralPath (Join-Path $projectDirectory 'Cargo.toml') -Pattern '^version\s*=\s*"(\d+\.\d+\.\d+)"'|Select-Object -First 1
if(-not$versionMatch){throw 'Package version must contain major, minor and patch numbers'}
$version=$versionMatch.Matches[0].Groups[1].Value
$candidateNumber=if($Release){$null}else{$Candidate}
if($Release){
    $info=(Get-Item -LiteralPath $Executable).VersionInfo
    $fileParts=@($info.FileMajorPart,$info.FileMinorPart,$info.FileBuildPart,$info.FilePrivatePart) -join '.'
    $productParts=@($info.ProductMajorPart,$info.ProductMinorPart,$info.ProductBuildPart,$info.ProductPrivatePart) -join '.'
    if($info.FileVersion-cne$version-or$info.ProductVersion-cne$version-or$fileParts-cne"$version.0"-or$productParts-cne"$version.0"){
        throw "Windows file and product versions must match Cargo $version (FileVersion=$($info.FileVersion), ProductVersion=$($info.ProductVersion))"
    }
}
$exeHash=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash
$verification=Get-Content -LiteralPath $VerificationSummary -Raw -Encoding UTF8|ConvertFrom-Json
if($verification.sha256-ne$exeHash-or$verification.cargoTest-ne'passed'-or$verification.releaseBuild-ne'passed'-or$verification.loopbackNetTest-ne'passed'){throw 'Offline verification does not match the executable or has not passed'}
$fusion=Get-Content -LiteralPath (Join-Path $FusionEvidence 'candidate.json') -Raw -Encoding UTF8|ConvertFrom-Json
if($fusion.sha256-ne$exeHash){throw 'Fusion evidence belongs to a different executable'}
foreach($theme in @('light','dark')){
    $themeRoot=Join-Path $FusionEvidence $theme
    $checks=@(Get-Content -LiteralPath (Join-Path $themeRoot 'checks.json') -Raw -Encoding UTF8|ConvertFrom-Json)
    if(-not$checks.Count-or@($checks|Where-Object{-not$_.pass}).Count){throw "Failed or absent Fusion checks: $theme"}
    foreach($result in @((Join-Path $themeRoot 'result.txt'),(Join-Path $themeRoot 'reload/result.txt'))){
        if((Get-Content -LiteralPath $result -Raw -Encoding UTF8).Trim()-ne'OK'){throw "Failed Fusion process result: $result"}
    }
}
$chart=Get-Content -LiteralPath $ChartSummary -Raw -Encoding UTF8|ConvertFrom-Json
if(-not$chart.passed-or$chart.sha256-ne$exeHash){throw 'Chart checks failed or belong to a different executable'}
$packageName=if($Release){"fusion-client-v$version"}else{"fusion-client-v$version-candidate$Candidate"}
$deliveryName=if($Release){"v$version-delivery-check.json"}else{"candidate$Candidate-delivery-check.json"}
$packageDirectory=Join-Path $outputDirectory $packageName
$zipPath=$packageDirectory+'.zip'
$deliveryPath=Join-Path $auditDirectory $deliveryName
foreach($path in @($packageDirectory,$zipPath,$deliveryPath)){if(Test-Path -LiteralPath $path){throw "Frozen package already exists: $path"}}
# Validate all inputs before creating a package.
$inputs=@(
    @{file='SrunFusion.exe';source=$Executable},
    @{file='LICENSE.txt';source=(Join-Path $projectDirectory 'LICENSE')},
    @{file='vpn-runtime/libcrypto-3-x64.dll';source=(Join-Path $RuntimeDirectory 'libcrypto-3-x64.dll')},
    @{file='vpn-runtime/libssl-3-x64.dll';source=(Join-Path $RuntimeDirectory 'libssl-3-x64.dll')},
    @{file='vpn-runtime/OpenSSL-LICENSE.txt';source=(Join-Path $RuntimeDirectory 'OpenSSL-LICENSE.txt')}
)
foreach($inputFile in $inputs){if(-not(Test-Path -LiteralPath $inputFile.source -PathType Leaf)){throw "Missing package input: $($inputFile.source)"}}
[IO.Directory]::CreateDirectory($auditDirectory)|Out-Null
[IO.Directory]::CreateDirectory((Join-Path $packageDirectory 'vpn-runtime'))|Out-Null
$files=@(foreach($inputFile in $inputs){
    $destination=Join-Path $packageDirectory $inputFile.file
    Copy-Item -LiteralPath $inputFile.source -Destination $destination
    $hash=(Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash
    if($hash-ne(Get-FileHash -LiteralPath $inputFile.source -Algorithm SHA256).Hash){throw "Package copy mismatch: $($inputFile.file)"}
    @{file=$inputFile.file;bytes=(Get-Item -LiteralPath $destination).Length;sha256=$hash}
})
$sourceHashes=[ordered]@{}
$projectPrefix = $projectDirectory.TrimEnd('\','/').Length + 1
foreach($path in @(Get-ChildItem -LiteralPath (Join-Path $projectDirectory 'src'),(Join-Path $projectDirectory 'vpn-core/src') -Recurse -File|Sort-Object FullName)){
    $sourceHashes[$path.FullName.Substring($projectPrefix).Replace('\','/')]=(Get-FileHash -LiteralPath $path.FullName -Algorithm SHA256).Hash
}
foreach($name in @('Cargo.toml','Cargo.lock','build.rs','app.rc','icon.ico','.cargo/config.toml','vpn-core/Cargo.toml')){
    $sourceHashes[$name]=(Get-FileHash -LiteralPath (Join-Path $projectDirectory $name) -Algorithm SHA256).Hash
}
$evidence=@{
    verificationSummary=[IO.Path]::GetFullPath($VerificationSummary)
    fusionEvidence=$FusionEvidence
    chartSummary=[IO.Path]::GetFullPath($ChartSummary)
}
$manifest=[ordered]@{
    version=$version
    candidate=$candidateNumber
    frozenUtc=[DateTime]::UtcNow.ToString('o')
    exeSha256=$exeHash
    files=$files
    sourceSha256=$sourceHashes
    scope='Offline verification of this executable. See separate records for live acceptance.'
}
if(-not$Release){foreach($key in $evidence.Keys){$manifest[$key]=$evidence[$key]}}
$utf8NoBom=[Text.UTF8Encoding]::new($false)
$manifestPath=Join-Path $packageDirectory 'manifest.json'
[IO.File]::WriteAllText($manifestPath,($manifest|ConvertTo-Json -Depth 8),$utf8NoBom)
Compress-Archive -LiteralPath $packageDirectory -DestinationPath $zipPath -CompressionLevel Optimal
$archive=[IO.Compression.ZipFile]::OpenRead($zipPath)
try{
    $manifestRecord=@{file='manifest.json';sha256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash}
    foreach($file in ($files + $manifestRecord)){
        $entry=@($archive.Entries|Where-Object{$_.FullName.Replace('\','/').EndsWith('/'+$file.file,[StringComparison]::Ordinal)})
        if($entry.Count-ne1){throw "Archive entry missing or duplicate: $($file.file)"}
        $stream=$entry[0].Open()
        $sha256=[Security.Cryptography.SHA256]::Create()
        try{$hash=([BitConverter]::ToString($sha256.ComputeHash($stream))).Replace('-','')}finally{$sha256.Dispose();$stream.Dispose()}
        if($hash-ne$file.sha256){throw "Archive hash mismatch: $($file.file)"}
    }
}finally{$archive.Dispose()}
$delivery=@{passed=$true;version=$version;candidate=$candidateNumber;exeSha256=$exeHash;package=$packageDirectory;zip=$zipPath;zipSha256=(Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash;checkedUtc=[DateTime]::UtcNow.ToString('o');files=$files;scope='Readback of package files and ZIP entries.'}+$evidence
[IO.File]::WriteAllText($deliveryPath,($delivery|ConvertTo-Json -Depth 6),$utf8NoBom)
$delivery|ConvertTo-Json -Depth 6
if(-not$NoPublish){& (Join-Path $PSScriptRoot 'publish-desktop.ps1') -PackageDirectory $packageDirectory -WaitForExit}
