# 融合客户端 VPN Core

这是 `SrunFusion` 使用的 Rust 库，复用已验证原型的认证和 L3 协议，增加可持续连接的后台生命周期。库本身不安装系统代理、不修改路由/DNS、不读取日用凭据。系统 PAC 的安装与恢复由主客户端协调。

## 调用契约

```rust,ignore
let runtime = srun_vpn_core::runtime::Runtime::spawn()?;
let mut options = srun_vpn_core::runtime::Options::new(host, username, password, source_ipv4);
options.proxy_bind = "127.0.0.1:18082".parse()?;
// 默认 None 为持续连接；限时实测用 Some(Duration::from_secs(10))。
options.lease = None;
let operation = runtime.send(Command::Connect(options))?;
// UI 定时读取 try_recv()，只处理 event.operation == operation 的结果。
```

- `Command`：`Connect(Options)`、`SubmitCode(String)`、`ResendCode`、`Disconnect`、`Stop`。
- Connect/Disconnect/Stop 推进操作序号并取消旧操作；验证码命令沿用当前序号。命令队列最多 16 个。
- `Event { operation, kind }`：`Connecting { stage }`、`WaitingCode { resend_after, delivery_reported }`、`Connected { virtual_ip, proxy_address, pac_url, policy_limited }`、`Stats(Stats)`、`Failed { message, cleanup_pending }`、`Disconnected { logout_confirmed }`。
- 所有终态连接失败都在 Failed 后发送 Disconnected。验证码错误仍发送 Failed → WaitingCode，保留本次验证会话。
- Disconnected 只表示当前网络工作已收束；`logout_confirmed=false` 仍须保留重试清理入口。退出主进程应等待对应终态，不能依靠 Runtime 的 Drop 发命令后立即结束进程。
- `Options::new` 默认不设测试资源白名单；`resource_fallback` 只用于显式、标记为 limited 的验证场景。互联网 `fallback_policy` 为 `pac::FallbackPolicy::{Direct, Proxy(String), PacScript(String)}`。
- 账号、密码和验证码只在内存；Options/Command/会话材料不实现 Debug。验证码保持六位字符串及前导零，不自动重复发送。学校报告发送失败但可能送达时以 `delivery_reported=false` 通知 UI。

## 数据路径与资源边界

- Windows HTTPS 认证使用 Schannel；L3 特殊 ClientHello 使用 OpenSSL 公开 API，并校验此前经 Schannel 验证的 DER SHA256 pin。
- TCP socket 先绑定源 IPv4 及 `IP_UNICAST_IF`，连接前登记取消与期限；源接口错误不会回退默认出口。
- 学校配置和资源 XML 在内存解析 IPv4、范围、域名、域名映射及端口；DNS 记录本身不扩大资源授权，端口缺项不放宽为全端口。
- 校内域名 A 查询使用学校下发的最多两个 DNS，在既有 L3 通道内发送 UDP，绝不调用系统 DNS。校内资源可来自明确域名授权或明确 IP/端口授权；解析结果仍须满足对应策略。
- DNS 上限：16 个进行中查询、64 个缓存项、TTL 最多 300 秒、4 秒解析期限、单个 512 字节响应；校验来源、事务 ID、问题名、A/CNAME 关系。失败返回代理错误，不静默改走 DIRECT。
- PAC 校园分支只返回本机 PROXY；互联网分支可保留原静态代理或原 PAC 函数，库不安装这些设置。
- 本机代理最多 16 个 TCP 桥，每桥 TCP 上下行各 64 KiB、待转发上下行各 64 KiB；首部 16 KiB。事件队列最多 64 条并合并 Stats，不因 UI 停止读取而无限增长。
- 控制通道发送类型 3 的心跳，识别学校重置/关闭/下线指令；停止时关闭隧道并以新 4 秒清理期限请求学校 Logout。发送关闭帧成功只代表本地写入，不代表服务端确认。

## 当前离线验证

日期：2026-11-01。本目录 `test-current.log`：58/58 测试通过，包含真实回环 TCP 客户端通过分裂 L3 字节流与独立 smoltcp DNS/TCP 服务器交换 HTTP/CONNECT、DNS 仅进入隧道、校内端口限制、取消、短 API socket 登记释放、事件边界、无效连接终态、TLS ClientHello 和既有协议向量。

`examples/pac_offline.rs` 生成合成 PAC，`verify-pac.cjs` 使用隔离 Node VM 执行，`test-pac.json` 为 13 项通过：校内精确域名、后缀、IP 不直连；互联网分别沿用 Direct、静态代理、原 PAC。

```powershell
$env:TEMP = Join-Path (Get-Location) 'test-temp'
$env:TMP = $env:TEMP
cargo test --workspace --offline --locked --target-dir "$env:TEMP\srunfusion-target"
cargo run --manifest-path vpn-core/Cargo.toml --example pac_offline --offline --locked --target-dir "$env:TEMP\srunfusion-target" |
  Set-Content pac-synthetic.json -Encoding utf8
node verify-pac.cjs pac-synthetic.json
```

以上无学校登录、验证码发送或系统网络写入。证据对应源码哈希见 `source-manifest.json`。仍需主客户端接线、系统 PAC 租约恢复、真实学校资源/DNS、原生浏览器访问、长时间心跳与重连的实测。先前 10 秒原型证据不能自动继承给本候选。

当前不支持系统 TUN、IPv6、非 HTTP/CONNECT 应用、DNS TCP 回退或所有服务器资源格式；遇到缺少可用资源/DNS 的情况会失败或标记 limited，不宣称全部校园资源已覆盖。

## 构建与部署成本

锁定 smoltcp 0.14.0 实际要求 Rust 1.91；本环境使用 Rust 1.99。发布无需厂商 EasyConnect 进程、驱动或 DLL。

L3 动态依赖 `libssl-3-x64.dll`（1,042,384 B）与 `libcrypto-3-x64.dll`（5,812,176 B），合计 6,854,560 B，约 6.54 MiB；可放 EXE 旁 `vpn-runtime/`，按需加载。此大小是当前本机库文件测量；完整融合程序体积与连接态内存须由主候选另行实测。

## 本轮经验

持续连接需要给事件、DNS、首部和 socket 登记都设边界；不能将短原型的 ten-second cap 移除后继续使用无界队列。DNS 映射与授权是两件事，单独 DNS 记录和缺失端口项不得扩大隧道允许范围。UI 应以 Disconnected 作为后台终态，而不能从 Failed 的 cleanup_pending 推断验证码验证是否还在等待。
