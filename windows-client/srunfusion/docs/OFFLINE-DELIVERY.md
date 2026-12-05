# Windows 离线交付

从 `windows-client/srunfusion` 执行。使用 Windows、PowerShell 7 和唯一构建目录 `target/`。以下验证使用隔离配置，不发起真实校园网或 VPN 认证。

```powershell
pwsh -NoProfile -File scripts/verify.ps1 -UiSnapshots -SkipRegistryWrites
$version = ((Select-String -LiteralPath 'Cargo.toml' -Pattern '^version\s*=\s*"(\d+\.\d+\.\d+)"' | Select-Object -First 1).Matches[0].Groups[1].Value)
$exe = Join-Path $PWD 'target/release/SrunFusion.exe'
$audit = Join-Path $PWD '../../outputs/fusion-audit'
$run = Get-ChildItem -LiteralPath 'target/verification' -Directory |
    Sort-Object Name -Descending | Select-Object -First 1
$summary = Join-Path $run.FullName 'summary.json'
$case = "v${version}-" + (Get-Date -Format 'yyyyMMdd-HHmmss')
$fusion = Join-Path $audit "$case-fusion"
$chart = Join-Path $audit "$case-chart"
pwsh -NoProfile -File scripts/verify-fusion.ps1 -Executable $exe -EvidenceDirectory $fusion
pwsh -NoProfile -File scripts/verify-fusion.ps1 -Executable $exe -EvidenceDirectory (Join-Path $audit "$case-wallpaper") -WallpaperText
pwsh -NoProfile -File scripts/verify-chart.ps1 -Executable $exe -EvidenceDirectory $chart
pwsh -NoProfile -File scripts/verify-storage.ps1 -Executable $exe -EvidenceDirectory (Join-Path $audit "$case-storage")
```

将 `$runtime` 设为已验证的 OpenSSL 3 x64 运行库目录。目录包含 `libcrypto-3-x64.dll`、`libssl-3-x64.dll` 与 `OpenSSL-LICENSE.txt`。正式包要求 `FileVersion` 与 `ProductVersion` 都等于 `Cargo.toml` 的版本。

```powershell
pwsh -NoProfile -File scripts/freeze-candidate.ps1 -Release -Executable $exe `
    -RuntimeDirectory $runtime -VerificationSummary $summary -FusionEvidence $fusion `
    -ChartSummary (Join-Path $chart 'summary.json') -NoPublish
```

脚本要求离线、融合和图表回执与 EXE 哈希一致。发行目录为 `outputs/fusion-client-v<版本>/`，同名 ZIP 用于分发。证据和本机交付回执位于 `outputs/fusion-audit/`。发行包解压后保留 EXE、许可证和 `vpn-runtime` 的相对位置。编号候选可用 `-Candidate <编号>` 打包。

本地开发机可以把已验证的发行目录同步到桌面：

```powershell
$package = "../../outputs/fusion-client-v$version"
pwsh -NoProfile -File scripts/publish-desktop.ps1 -PackageDirectory $package -WaitForExit
```

更新会等待旧客户端正常退出，显式指定的目录在等待结束后仍用于本次更新。若客户端仍在运行，可以从托盘选择「保持校园网连接并退出」。`outputs/fusion-audit/desktop-current.json` 记录安装版本和文件哈希。
