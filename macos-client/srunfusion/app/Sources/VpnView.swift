import AppKit
import SwiftUI

struct VpnView: View {
    @ObservedObject var store: FusionStore
    @Environment(\.colorScheme) private var scheme
    @State private var showPassword = false

    private var hasWallpaper: Bool {
        store.snapshot.config.appearance.bg_mode != "none" && !store.snapshot.config.appearance.bg_image.isEmpty
    }

    private var vpn: VpnStateModel { store.snapshot.vpn }
    private var isConnected: Bool { vpn.phase == "connected" }
    private var isConnecting: Bool { vpn.phase == "connecting" }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 15) {
                    Text("连接校园内网")
                        .font(.pingFang(20, weight: .bold))
                    Text("在校外访问校园资源，同时保留当前互联网连接（用户态 smoltcp 隧道，零内核驱动驻留）")
                        .font(.pingFang(12.5))
                        .foregroundColor(.secondary)

                    VStack(alignment: .leading, spacing: 6) {
                        Text("VPN 登录账号").font(.pingFang(12.5)).foregroundColor(.secondary)
                        TextField("例如 24000001@stu.nchu.edu.cn", text: $store.vpnUsername)
                            .textFieldStyle(.plain)
                            .font(.pingFang(13.5))
                            .padding(.horizontal, 10)
                            .padding(.vertical, 8)
                            .background(
                                RoundedRectangle(cornerRadius: 7)
                                    .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                            )
                    }

                    VStack(alignment: .leading, spacing: 6) {
                        Text("统一身份认证密码").font(.pingFang(12.5)).foregroundColor(.secondary)
                        HStack {
                            Group {
                                if showPassword {
                                    TextField("请输入统一身份认证密码", text: $store.vpnPassword)
                                } else {
                                    SecureField("请输入统一身份认证密码", text: $store.vpnPassword)
                                }
                            }
                            .textFieldStyle(.plain)
                            .font(.pingFang(13.5))

                            Button {
                                showPassword.toggle()
                            } label: {
                                Image(systemName: showPassword ? "eye" : "eye.slash")
                                    .foregroundColor(.secondary)
                            }
                            .buttonStyle(.plain)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 8)
                        .background(
                            RoundedRectangle(cornerRadius: 7)
                                .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                                .overlay(RoundedRectangle(cornerRadius: 7).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                        )
                    }

                    HStack(spacing: 40) {
                        Toggle("记住密码", isOn: $store.rememberVpnPwd)
                            .toggleStyle(.checkbox)
                            .font(.pingFang(13))
                        Toggle("启动后自动连接", isOn: $store.autoConnectVpn)
                            .toggleStyle(.checkbox)
                            .font(.pingFang(13))
                        Spacer()
                    }

                    HStack(spacing: 10) {
                        splitButton(title: "保持公网访问", active: store.vpnKeepPublic) {
                            store.vpnKeepPublic = true
                        }
                        splitButton(title: "仅校园内网", active: !store.vpnKeepPublic) {
                            store.vpnKeepPublic = false
                        }
                    }

                    if vpn.waiting_code {
                        VStack(alignment: .leading, spacing: 8) {
                            Text("短信二次验证")
                                .font(.pingFang(13, weight: .semibold))
                                .foregroundColor(FusionPalette.amber)
                            HStack(spacing: 8) {
                                TextField("输入 6 位短信验证码", text: $store.smsCode)
                                    .textFieldStyle(.plain)
                                    .font(.pingFang(13.5))
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 7)
                                    .background(
                                        RoundedRectangle(cornerRadius: 7)
                                            .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                                            .overlay(RoundedRectangle(cornerRadius: 7).stroke(FusionPalette.accent))
                                    )
                                Button("提交验证码") {
                                    store.submitVpnCode()
                                }
                                .buttonStyle(.borderedProminent)
                                Button("重发") {
                                    store.resendVpnCode()
                                }
                                .buttonStyle(.bordered)
                            }
                        }
                        .padding(12)
                        .background(RoundedRectangle(cornerRadius: 8).fill(FusionPalette.amber.opacity(0.10)))
                    }

                    Button {
                        if isConnected || isConnecting || vpn.waiting_code {
                            store.disconnectVpn()
                        } else {
                            store.connectVpn()
                        }
                    } label: {
                        HStack {
                            if isConnecting {
                                ProgressView().controlSize(.small).tint(.white)
                            }
                            Text(
                                isConnected
                                    ? "断开 VPN"
                                    : (isConnecting || vpn.waiting_code ? "取消连接" : "连接 VPN")
                            )
                            .font(.pingFang(14, weight: .semibold))
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                        .background(
                            RoundedRectangle(cornerRadius: 8)
                                .fill(isConnected ? FusionPalette.red : FusionPalette.accent)
                        )
                        .foregroundColor(.white)
                    }
                    .buttonStyle(.plain)

                    VStack(alignment: .leading, spacing: 5) {
                        Text("服务器：\(store.vpnServer)    状态：\(vpn.stage_message)")
                            .font(.pingFang(12))
                            .foregroundColor(vpn.phase == "error" ? FusionPalette.red : .secondary)
                        Text("本机 IPv4：\(store.snapshot.env.local_ipv4)    本机 IPv6：\(store.snapshot.env.local_ipv6)")
                            .font(.pingFang(12))
                            .foregroundColor(.secondary)
                        if !vpn.virtual_ip.isEmpty {
                            Text("VPN 虚拟 IP：\(vpn.virtual_ip)    本地代理：\(vpn.proxy_address)")
                                .font(.pingFang(12))
                                .foregroundColor(FusionPalette.green)
                        }
                        if store.snapshot.env.upstream_campus {
                            Text("当前已在校园网环境，可直接访问校园资源，无需 VPN")
                                .font(.pingFang(12.5, weight: .medium))
                                .foregroundColor(FusionPalette.green)
                        }
                        if !vpn.openssl_available {
                            HStack {
                                Text(vpn.openssl_hint)
                                    .font(.pingFang(12))
                                    .foregroundColor(FusionPalette.amber)
                                Spacer()
                                Button("复制安装命令") {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString("brew install openssl@3", forType: .string)
                                    store.feedbackBanner = "已复制：brew install openssl@3"
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)
                            }
                        }
                    }
                }
                .padding(24)
                .background(
                    RoundedRectangle(cornerRadius: 12)
                        .fill(FusionPalette.cardBackground(
                            scheme: scheme,
                            sheetAlpha: Double(store.snapshot.config.appearance.sheet_alpha),
                            hasWallpaper: hasWallpaper
                        ))
                        .overlay(RoundedRectangle(cornerRadius: 12).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                )
            }
            .padding(.horizontal, 36)
            .padding(.vertical, 20)
        }
    }

    private func splitButton(title: String, active: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(title)
                .font(.pingFang(13, weight: active ? .semibold : .regular))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .background(
                    RoundedRectangle(cornerRadius: 7)
                        .fill(active ? FusionPalette.accent.opacity(0.14) : FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(active ? FusionPalette.accent : FusionPalette.subtleBorder(scheme: scheme)))
                )
                .foregroundColor(active ? FusionPalette.accent : .primary)
        }
        .buttonStyle(.plain)
    }
}
