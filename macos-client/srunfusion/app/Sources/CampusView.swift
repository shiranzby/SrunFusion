import AppKit
import SwiftUI

struct CampusView: View {
    @ObservedObject var store: FusionStore
    @Environment(\.colorScheme) private var scheme
    @State private var showPassword = false

    private var hasWallpaper: Bool {
        store.snapshot.config.appearance.bg_mode != "none" && !store.snapshot.config.appearance.bg_image.isEmpty
    }

    private var isConnected: Bool {
        if store.campusMode == "pppoe" {
            return store.snapshot.campus.wired_connected
        }
        return store.snapshot.campus.wifi_connected
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 18) {
                    Text("连接校园网")
                        .font(.pingFang(20, weight: .bold))

                    // Mode segmented buttons matching Windows SrunFusion
                    HStack(spacing: 10) {
                        modeButton(title: "PPPoE 有线", mode: "pppoe")
                        modeButton(title: "DHCP 无线", mode: "dhcp")
                    }

                    // Account + Identity
                    HStack(spacing: 14) {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("账号").font(.pingFang(12.5)).foregroundColor(.secondary)
                            TextField("请输入学号 / 工号", text: $store.campusUsername)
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
                            Text("身份").font(.pingFang(12.5)).foregroundColor(.secondary)
                            Picker("", selection: $store.campusIdentity) {
                                Text("学生").tag("student")
                                Text("教工").tag("teacher")
                                Text("自定义 / 无后缀").tag("other")
                            }
                            .labelsHidden()
                            .frame(width: 170, height: 34)
                            .background(
                                RoundedRectangle(cornerRadius: 7)
                                    .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                                    .overlay(RoundedRectangle(cornerRadius: 7).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                            )
                        }
                    }

                    if store.campusIdentity == "other" {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("用户域名后缀").font(.pingFang(12.5)).foregroundColor(.secondary)
                            TextField("例如 cmcc / unicom（留空则不追加 @后缀）", text: $store.campusCustomDomain)
                                .textFieldStyle(.plain)
                                .font(.pingFang(13))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 8)
                                .background(
                                    RoundedRectangle(cornerRadius: 7)
                                        .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                                )
                        }
                    }

                    // Password
                    VStack(alignment: .leading, spacing: 6) {
                        Text("密码").font(.pingFang(12.5)).foregroundColor(.secondary)
                        HStack {
                            Group {
                                if showPassword {
                                    TextField("请输入校园网密码（保存在系统钥匙串）", text: $store.campusPassword)
                                } else {
                                    SecureField("请输入校园网密码（保存在系统钥匙串）", text: $store.campusPassword)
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

                    // Toggles
                    HStack(spacing: 40) {
                        Toggle("记住密码（macOS 钥匙串）", isOn: $store.rememberCampusPwd)
                            .toggleStyle(.checkbox)
                            .font(.pingFang(13))
                        Toggle("启动后自动连接", isOn: $store.autoConnectCampus)
                            .toggleStyle(.checkbox)
                            .font(.pingFang(13))
                        Spacer()
                    }

                    // Primary Connect/Disconnect Button
                    Button {
                        if isConnected {
                            store.disconnectCampus()
                        } else {
                            store.connectCampus()
                        }
                    } label: {
                        HStack {
                            if store.snapshot.campus.busy {
                                ProgressView()
                                    .controlSize(.small)
                                    .tint(.white)
                            }
                            Text(store.snapshot.campus.busy ? "处理中..." : (isConnected ? "断开连接" : "连接"))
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
                    .disabled(store.snapshot.campus.busy)

                    // Status row + portal link
                    HStack {
                        Circle()
                            .fill(isConnected ? FusionPalette.green : (store.snapshot.campus.last_error.isEmpty ? Color.gray : FusionPalette.red))
                            .frame(width: 8, height: 8)
                        Text(store.snapshot.campus.status_message)
                            .font(.pingFang(12.5))
                            .foregroundColor(isConnected ? FusionPalette.green : .secondary)
                            .lineLimit(2)
                        Spacer()
                        Button("数字资源导航") {
                            if let url = URL(string: "https://ehall.nchu.edu.cn") {
                                NSWorkspace.shared.open(url)
                            }
                        }
                        .buttonStyle(.plain)
                        .font(.pingFang(12.5))
                        .foregroundColor(FusionPalette.accent)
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

    private func modeButton(title: String, mode: String) -> some View {
        let selected = store.campusMode == mode
        return Button {
            store.campusMode = mode
        } label: {
            Text(title)
                .font(.pingFang(13.5, weight: selected ? .semibold : .regular))
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(
                    RoundedRectangle(cornerRadius: 7)
                        .fill(selected ? FusionPalette.accent : FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(selected ? FusionPalette.accent : FusionPalette.subtleBorder(scheme: scheme)))
                )
                .foregroundColor(selected ? .white : .primary)
        }
        .buttonStyle(.plain)
    }
}
