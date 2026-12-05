import AppKit
import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @ObservedObject var store: FusionStore
    @Environment(\.colorScheme) private var scheme
    @State private var draft: ConfigModel = .init()
    @State private var sidebarIndex: Int = 0
    @State private var hydrated: Bool = false

    private let sidebarItems: [(icon: String, title: String)] = [
        ("house", "校园网络"),
        ("globe", "VPN 与分流"),
        ("power", "启动与退出"),
        ("clock", "时间设置"),
        ("paintpalette", "外观设置"),
        ("info.circle", "关于"),
    ]

    private var hasWallpaper: Bool {
        draft.appearance.bg_mode != "none" && !draft.appearance.bg_image.isEmpty
    }

    var body: some View {
        HStack(spacing: 14) {
            // Left sidebar matching Windows SrunFusion settings
            VStack(spacing: 4) {
                ForEach(Array(sidebarItems.enumerated()), id: \.offset) { idx, item in
                    Button {
                        sidebarIndex = idx
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: item.icon)
                                .frame(width: 18)
                            Text(item.title)
                                .font(.pingFang(13, weight: sidebarIndex == idx ? .semibold : .regular))
                            Spacer()
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 9)
                        .background(
                            RoundedRectangle(cornerRadius: 7)
                                .fill(sidebarIndex == idx ? FusionPalette.accent.opacity(0.16) : Color.clear)
                        )
                        .foregroundColor(sidebarIndex == idx ? FusionPalette.accent : .primary)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                Spacer()
            }
            .frame(width: 158)
            .padding(.top, 12)

            // Right detail form + fixed action bar
            VStack(spacing: 12) {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        switch sidebarIndex {
                        case 0: campusSettings
                        case 1: vpnSettings
                        case 2: startupSettings
                        case 3: timeSettings
                        case 4: appearanceSettings
                        default: aboutSettings
                        }
                    }
                    .padding(18)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(
                    RoundedRectangle(cornerRadius: 10)
                        .fill(FusionPalette.cardBackground(
                            scheme: scheme,
                            sheetAlpha: Double(draft.appearance.sheet_alpha),
                            hasWallpaper: hasWallpaper
                        ))
                        .overlay(RoundedRectangle(cornerRadius: 10).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                )

                HStack {
                    Button("恢复本页默认") {
                        resetCurrentSection()
                    }
                    .buttonStyle(.bordered)
                    Spacer()
                    Button("取消") {
                        draft = store.snapshot.config
                    }
                    .buttonStyle(.bordered)
                    Button("保存设置") {
                        store.saveConfig(draft)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(FusionPalette.accent)
                }
            }
        }
        .padding(.horizontal, 24)
        .padding(.vertical, 16)
        .onAppear {
            if !hydrated {
                draft = store.snapshot.config
                hydrated = true
            }
        }
    }

    private var campusSettings: some View {
        Group {
            formRow("默认认证模式") {
                Picker("", selection: $draft.app.mode) {
                    Text("有线 PPPoE").tag("pppoe")
                    Text("无线 DHCP").tag("dhcp")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
            }
            formRow("Wi-Fi 名称") {
                styledTextField("留空默认 NCHU_Wireless", text: $draft.wifi.ssid)
            }
            formRow("认证服务器") {
                styledTextField("10.1.88.4", text: $draft.auth.server)
            }
            formRow("macOS PPPoE 服务名") {
                styledTextField("例如 srun-pppoe（系统网络设置中创建）", text: $draft.pppoe.connection_name)
            }
            if !store.snapshot.pppoe_services.isEmpty {
                Text("已发现系统 PPPoE 服务：\(store.snapshot.pppoe_services.joined(separator: "、"))")
                    .font(.pingFang(11.5))
                    .foregroundColor(FusionPalette.green)
            }
            formRow("指定出口网卡") {
                styledTextField("auto", text: $draft.network.iface)
            }
            formRow("DNS1 / DNS2") {
                HStack(spacing: 8) {
                    styledTextField("自动", text: $draft.network.dns1)
                    styledTextField("自动", text: $draft.network.dns2)
                }
            }
            formRow("默认用户域名") {
                styledTextField("留空按身份后缀（@nchu / @teacher）", text: $draft.app.domain)
            }
        }
    }

    private var vpnSettings: some View {
        Group {
            formRow("VPN 服务器") {
                styledTextField("vpn.nchu.edu.cn", text: $draft.vpn.server)
            }
            formRow("默认分流策略") {
                Toggle("保持公网直连，仅校内资源走 VPN 隧道 (PAC)", isOn: $draft.vpn.keep_public_network)
                    .toggleStyle(.checkbox)
            }
            formRow("代理保护") {
                Toggle("接入并保留用户原有系统代理/Clash，断开及异常重启自动恢复", isOn: $draft.vpn.preserve_proxy)
                    .toggleStyle(.checkbox)
            }
            formRow("OpenSSL 3 运行库") {
                Text(store.snapshot.vpn.openssl_hint)
                    .font(.pingFang(12))
                    .foregroundColor(store.snapshot.vpn.openssl_available ? FusionPalette.green : FusionPalette.amber)
            }
        }
    }

    private var startupSettings: some View {
        Group {
            Toggle("开机自动启动 (SMAppService 登录项)", isOn: $draft.app.boot)
                .toggleStyle(.checkbox)
            Toggle("关闭主窗口时最小化到顶部菜单栏 (不退出程序)", isOn: $draft.app.close_to_tray)
                .toggleStyle(.checkbox)
            Toggle("启动时最小化到菜单栏（静默启动）", isOn: $draft.app.start_minimized)
                .toggleStyle(.checkbox)
            Toggle("断线自动重连", isOn: $draft.app.auto_reconnect)
                .toggleStyle(.checkbox)
            Toggle("退出应用时保留已拨号的 PPPoE 连接", isOn: $draft.app.keep_alive)
                .toggleStyle(.checkbox)
        }
        .font(.pingFang(13))
    }

    private var timeSettings: some View {
        Group {
            Toggle("PPPoE 拨号前自动校准校园时间偏移", isOn: $draft.time.enabled)
                .toggleStyle(.checkbox)
            formRow("校时方式") {
                Picker("", selection: $draft.time.method) {
                    Text("HTTP Date").tag("http")
                    Text("SNTP UDP/123").tag("ntp")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
            }
            formRow("HTTP 校时地址") {
                styledTextField("http://10.1.88.4/", text: $draft.time.http_url)
            }
            formRow("NTP 服务器") {
                styledTextField("ntp.ntsc.ac.cn", text: $draft.time.ntp)
            }
            HStack {
                Button("立即测算时间偏移") {
                    store.syncTimeNow()
                }
                .buttonStyle(.bordered)
                Text(store.snapshot.campus.time_sync_note.isEmpty ? "当前偏移 \(store.snapshot.campus.time_offset_secs) 秒" : store.snapshot.campus.time_sync_note)
                    .font(.pingFang(12))
                    .foregroundColor(.secondary)
            }
        }
    }

    private var appearanceSettings: some View {
        Group {
            formRow("主题模式") {
                Picker("", selection: $draft.app.theme) {
                    Text("跟随系统").tag("system")
                    Text("浅色").tag("light")
                    Text("深色").tag("dark")
                }
                .labelsHidden()
                .pickerStyle(.segmented)
            }
            formRow("背景壁纸") {
                HStack {
                    Toggle("启用自定义壁纸", isOn: Binding(
                        get: { draft.appearance.bg_mode != "none" },
                        set: { draft.appearance.bg_mode = $0 ? "full" : "none" }
                    ))
                    .toggleStyle(.checkbox)
                    Spacer()
                    Button("选择图片...") {
                        let panel = NSOpenPanel()
                        panel.allowedContentTypes = [.image]
                        if panel.runModal() == .OK, let url = panel.url {
                            draft.appearance.bg_image = url.path
                            draft.appearance.bg_mode = "full"
                        }
                    }
                    .buttonStyle(.bordered)
                }
            }
            formRow("卡片不透明度 (\(Int(draft.appearance.sheet_alpha * 100))%)") {
                Slider(value: $draft.appearance.sheet_alpha, in: 0.4...1.0)
            }
            formRow("背景模糊 (\(Int(draft.appearance.blur * 100))%)") {
                Slider(value: $draft.appearance.blur, in: 0.0...1.0)
            }
            formRow("蒙层遮罩 (\(Int(draft.appearance.veil * 100))%)") {
                Slider(value: $draft.appearance.veil, in: 0.0...1.0)
            }
        }
    }

    private var aboutSettings: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("SrunFusion · macOS 原生版")
                .font(.pingFang(18, weight: .bold))
            Text("版本：v\(store.snapshot.version) (Universal2 Apple Silicon + Intel)")
                .font(.pingFang(13))
            Text("author: shiran")
                .font(.pingFang(13))
                .foregroundColor(FusionPalette.accent)
            Button {
                if let url = URL(string: "https://github.com/shiranzby/SrunFusion") {
                    NSWorkspace.shared.open(url)
                }
            } label: {
                VStack(alignment: .leading, spacing: 4) {
                    Text("项目仓库")
                        .font(.pingFang(12))
                        .foregroundColor(.secondary)
                    Text("https://github.com/shiranzby/SrunFusion")
                        .font(.pingFang(13, weight: .medium))
                        .foregroundColor(FusionPalette.accent)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 6)
                        .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                        .overlay(RoundedRectangle(cornerRadius: 6).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                )
            }
            .buttonStyle(.plain)
            Text("协议：CC BY-NC-SA 4.0（非商用 · 须署名 · 同协议共享）")
                .font(.pingFang(12.5))
                .foregroundColor(.secondary)
            Text("架构：Rust 静态核心 (srunfusion_core + srun-vpn-core) + 纯 SwiftUI / AppKit 原生渲染；无 Electron、无 WebView、无常驻 root/驱动守护进程。")
                .font(.pingFang(12.5))
                .foregroundColor(.secondary)
            Text("数据存储：配置保存于 ~/Library/Application Support/SrunFusion/；凭据加密托管于 macOS 系统钥匙串 (Keychain)。")
                .font(.pingFang(12.5))
                .foregroundColor(.secondary)
        }
    }

    private func formRow<Content: View>(_ label: String, @ViewBuilder content: () -> Content) -> some View {
        HStack(alignment: .center, spacing: 12) {
            Text(label)
                .font(.pingFang(13))
                .foregroundColor(.secondary)
                .frame(width: 145, alignment: .leading)
            content()
                .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func styledTextField(_ placeholder: String, text: Binding<String>) -> some View {
        TextField(placeholder, text: text)
            .textFieldStyle(.plain)
            .font(.pingFang(13))
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(FusionPalette.subtleBorder(scheme: scheme)))
            )
    }

    private func resetCurrentSection() {
        let def = ConfigModel()
        switch sidebarIndex {
        case 0:
            draft.auth.server = def.auth.server
            draft.pppoe = def.pppoe
            draft.network = def.network
            draft.wifi = def.wifi
        case 1:
            draft.vpn = def.vpn
        case 2:
            draft.app.boot = def.app.boot
            draft.app.close_to_tray = def.app.close_to_tray
            draft.app.start_minimized = def.app.start_minimized
            draft.app.auto_reconnect = def.app.auto_reconnect
            draft.app.keep_alive = def.app.keep_alive
        case 3:
            draft.time = def.time
        case 4:
            draft.app.theme = def.app.theme
            draft.appearance = def.appearance
        default:
            break
        }
    }
}
