import AppKit
import SwiftUI

struct MainWindowView: View {
    @ObservedObject var store: FusionStore
    @Environment(\.colorScheme) private var systemScheme
    @Namespace private var tabNamespace

    private let tabs = ["校园网", "校外 VPN", "连接监控", "连接日志", "高级设置"]

    private var effectiveScheme: ColorScheme {
        store.preferredColorScheme ?? systemScheme
    }

    private var hasWallpaper: Bool {
        store.snapshot.config.appearance.bg_mode != "none" && !store.snapshot.config.appearance.bg_image.isEmpty
    }

    var body: some View {
        ZStack {
            backdropLayer
            VStack(spacing: 0) {
                topTabBar
                Divider().opacity(0.4)
                ZStack {
                    switch store.selectedTab {
                    case 0: CampusView(store: store)
                    case 1: VpnView(store: store)
                    case 2: MonitorView(store: store)
                    case 3: LogsView(store: store)
                    default: SettingsView(store: store)
                    }
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                Divider().opacity(0.4)
                statusFooter
            }
        }
        .preferredColorScheme(store.preferredColorScheme)
        .frame(minWidth: 780, minHeight: 560)
        .overlay(alignment: .top) {
            if let msg = store.feedbackBanner {
                Text(msg)
                    .font(.pingFang(12, weight: .medium))
                    .foregroundColor(.white)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 7)
                    .background(Capsule().fill(Color.black.opacity(0.78)))
                    .padding(.top, 52)
                    .onAppear {
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.8) {
                            if store.feedbackBanner == msg {
                                store.feedbackBanner = nil
                            }
                        }
                    }
            }
        }
    }

    @ViewBuilder
    private var backdropLayer: some View {
        ZStack {
            VisualEffectBlur(material: .underWindowBackground, blendingMode: .behindWindow)
            if hasWallpaper, let nsImage = NSImage(contentsOfFile: store.snapshot.config.appearance.bg_image) {
                Image(nsImage: nsImage)
                    .resizable()
                    .scaledToFill()
                    .blur(radius: CGFloat(store.snapshot.config.appearance.blur) * 32.0)
                    .overlay {
                        let veilColor = effectiveScheme == .dark ? Color.black : Color.white
                        veilColor.opacity(Double(store.snapshot.config.appearance.veil) * 0.65)
                    }
                    .clipped()
            }
        }
        .ignoresSafeArea()
    }

    private var topTabBar: some View {
        HStack(spacing: 0) {
            ForEach(Array(tabs.enumerated()), id: \.offset) { idx, title in
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) {
                        store.selectedTab = idx
                    }
                } label: {
                    VStack(spacing: 6) {
                        Text(title)
                            .font(.pingFang(13.5, weight: store.selectedTab == idx ? .semibold : .regular))
                            .foregroundColor(store.selectedTab == idx ? FusionPalette.accent : .primary.opacity(0.82))
                        ZStack {
                            Rectangle().fill(Color.clear).frame(height: 2.5)
                            if store.selectedTab == idx {
                                Capsule()
                                    .fill(FusionPalette.accent)
                                    .frame(width: 48, height: 2.5)
                                    .matchedGeometryEffect(id: "tabIndicator", in: tabNamespace)
                            }
                        }
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.top, 10)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(.horizontal, 16)
        .background(Color.clear)
    }

    private var statusFooter: some View {
        let campus = store.snapshot.campus
        let vpn = store.snapshot.vpn
        let rateScope: ScopeMetricsModel = {
            if vpn.phase == "connected" { return store.snapshot.traffic_vpn }
            if campus.wired_connected { return store.snapshot.traffic_wired }
            return store.snapshot.traffic_wifi
        }()
        return HStack(spacing: 14) {
            dotStatus("有线", connected: campus.wired_connected, text: campus.wired_connected ? "已连接" : "未连接")
            dotStatus("Wi-Fi", connected: campus.wifi_connected, text: campus.wifi_connected ? "已连接" : "未连接")
            dotStatus("VPN", connected: vpn.phase == "connected", text: vpn.phase == "connected" ? "已连接" : "未连接")
            Spacer()
            Text("下载: \(formatRate(rateScope.rx_bps))  \(formatBytes(rateScope.session_rx_bytes))")
                .font(.pingFang(11.5))
                .foregroundColor(.secondary)
            Text("上传: \(formatRate(rateScope.tx_bps))  \(formatBytes(rateScope.session_tx_bytes))")
                .font(.pingFang(11.5))
                .foregroundColor(.secondary)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 7)
        .background(effectiveScheme == .dark ? Color.black.opacity(0.22) : Color.white.opacity(0.35))
    }

    private func dotStatus(_ label: String, connected: Bool, text: String) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(connected ? FusionPalette.green : Color.gray.opacity(0.55))
                .frame(width: 8, height: 8)
            Text("\(label) \(text)")
                .font(.pingFang(11.5))
                .foregroundColor(.primary.opacity(0.85))
        }
    }
}
