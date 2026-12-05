import SwiftUI

struct MonitorView: View {
    @ObservedObject var store: FusionStore
    @Environment(\.colorScheme) private var scheme
    @State private var scope: String = "wired" // "wired" | "wifi" | "vpn"
    @State private var chartMode: String = "peak" // "peak" | "avg"

    private var hasWallpaper: Bool {
        store.snapshot.config.appearance.bg_mode != "none" && !store.snapshot.config.appearance.bg_image.isEmpty
    }

    private var metrics: ScopeMetricsModel {
        switch scope {
        case "wifi": return store.snapshot.traffic_wifi
        case "vpn": return store.snapshot.traffic_vpn
        default: return store.snapshot.traffic_wired
        }
    }

    var body: some View {
        ScrollView {
            VStack(spacing: 14) {
                VStack(alignment: .leading, spacing: 14) {
                    Text("连接监控")
                        .font(.pingFang(20, weight: .bold))

                    // Connection status table
                    VStack(spacing: 0) {
                        tableHeader
                        Divider()
                        connectionRow(
                            name: "有线",
                            ok: store.snapshot.campus.wired_connected || !store.snapshot.campus.wired_ip.isEmpty,
                            status: store.snapshot.campus.wired_status,
                            ip: store.snapshot.campus.wired_ip.isEmpty ? "—" : store.snapshot.campus.wired_ip,
                            duration: formatDuration(store.snapshot.campus.wired_uptime_secs)
                        )
                        Divider().opacity(0.45)
                        connectionRow(
                            name: "无线 Wi-Fi",
                            ok: store.snapshot.campus.wifi_connected,
                            status: store.snapshot.campus.wifi_ssid.isEmpty
                                ? store.snapshot.campus.wifi_status
                                : "\(store.snapshot.campus.wifi_ssid) · \(store.snapshot.campus.wifi_status)",
                            ip: store.snapshot.campus.wifi_ip.isEmpty ? "—" : store.snapshot.campus.wifi_ip,
                            duration: formatDuration(store.snapshot.campus.wifi_uptime_secs)
                        )
                        Divider().opacity(0.45)
                        connectionRow(
                            name: "学校 VPN",
                            ok: store.snapshot.vpn.phase == "connected",
                            status: store.snapshot.vpn.stage_message,
                            ip: store.snapshot.vpn.virtual_ip.isEmpty ? "—" : store.snapshot.vpn.virtual_ip,
                            duration: formatDuration(store.snapshot.vpn.connected_seconds)
                        )
                    }
                    .background(
                        RoundedRectangle(cornerRadius: 8)
                            .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                    )

                    // Dual reachability status bars (fixed 34pt height parity)
                    HStack(spacing: 10) {
                        reachBar(title: "互联网出口", status: store.snapshot.env.internet_label, ok: store.snapshot.env.internet_ok)
                        reachBar(title: "校园资源", status: store.snapshot.env.campus_label, ok: store.snapshot.env.campus_ok)
                    }

                    // Scope selector & live counters
                    HStack(spacing: 10) {
                        Text("统计范围").font(.pingFang(12.5)).foregroundColor(.secondary)
                        Picker("", selection: $scope) {
                            Text("有线").tag("wired")
                            Text("无线 Wi-Fi").tag("wifi")
                            Text("校外 VPN").tag("vpn")
                        }
                        .labelsHidden()
                        .pickerStyle(.segmented)
                        .frame(width: 240)
                        Spacer()
                        Button("刷新探测") {
                            store.probeEnvNow()
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    // 4 summary cards
                    HStack(spacing: 12) {
                        statCard(title: "下载速度", value: formatRate(metrics.rx_bps), sub1: "峰值 \(formatRate(metrics.peak_rx_bps))", sub2: "平均 \(formatRate(metrics.avg_rx_bps))")
                        statCard(title: "上传速度", value: formatRate(metrics.tx_bps), sub1: "峰值 \(formatRate(metrics.peak_tx_bps))", sub2: "平均 \(formatRate(metrics.avg_tx_bps))")
                        statCard(title: "本次下载", value: formatBytes(metrics.session_rx_bytes), sub1: "60s 采样窗口", sub2: "原生内核零子进程")
                        statCard(title: "本次上传", value: formatBytes(metrics.session_tx_bytes), sub1: "接口实时统计", sub2: "低功耗节流采集")
                    }

                    // 60s Live Chart (Zero-dependency SwiftUI Canvas)
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text("近 60 秒 · 实时速率曲线").font(.pingFang(12.5, weight: .medium))
                            Spacer()
                            HStack(spacing: 12) {
                                legendDot(color: FusionPalette.accent, label: "下载")
                                legendDot(color: FusionPalette.green, label: "上传")
                            }
                        }
                        SpeedLineChart(points: metrics.history_60s, scheme: scheme)
                            .frame(height: 150)
                    }
                    .padding(12)
                    .background(
                        RoundedRectangle(cornerRadius: 8)
                            .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                            .overlay(RoundedRectangle(cornerRadius: 8).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                    )
                }
                .padding(22)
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
            .padding(.horizontal, 28)
            .padding(.vertical, 16)
        }
    }

    private var tableHeader: some View {
        HStack {
            Text("连接").frame(width: 110, alignment: .leading)
            Text("状态").frame(maxWidth: .infinity, alignment: .leading)
            Text("地址").frame(width: 130, alignment: .leading)
            Text("在线时长").frame(width: 90, alignment: .leading)
        }
        .font(.pingFang(12, weight: .semibold))
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func connectionRow(name: String, ok: Bool, status: String, ip: String, duration: String) -> some View {
        HStack {
            HStack(spacing: 6) {
                Circle().fill(ok ? FusionPalette.green : Color.gray.opacity(0.6)).frame(width: 8, height: 8)
                Text(name)
            }
            .frame(width: 110, alignment: .leading)
            Text(status).lineLimit(1).frame(maxWidth: .infinity, alignment: .leading)
            Text(ip).font(.system(.caption, design: .monospaced)).frame(width: 130, alignment: .leading)
            Text(duration).font(.system(.caption, design: .monospaced)).frame(width: 90, alignment: .leading)
        }
        .font(.pingFang(12.5))
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    private func reachBar(title: String, status: String, ok: Bool) -> some View {
        HStack(spacing: 8) {
            Text(title).font(.pingFang(12)).foregroundColor(.secondary)
            Text(status)
                .font(.pingFang(12.5, weight: .medium))
                .foregroundColor(ok ? .primary : .secondary)
                .lineLimit(1)
            Spacer()
        }
        .padding(.horizontal, 12)
        .frame(height: 36)
        .background(
            RoundedRectangle(cornerRadius: 7)
                .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                .overlay(RoundedRectangle(cornerRadius: 7).stroke(FusionPalette.subtleBorder(scheme: scheme)))
        )
    }

    private func statCard(title: String, value: String, sub1: String, sub2: String) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.pingFang(11.5)).foregroundColor(.secondary)
            Text(value).font(.pingFang(17, weight: .bold))
            Text(sub1).font(.pingFang(10.5)).foregroundColor(.secondary)
            Text(sub2).font(.pingFang(10.5)).foregroundColor(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                .overlay(RoundedRectangle(cornerRadius: 8).stroke(FusionPalette.subtleBorder(scheme: scheme)))
        )
    }

    private func legendDot(color: Color, label: String) -> some View {
        HStack(spacing: 4) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text(label).font(.pingFang(11)).foregroundColor(.secondary)
        }
    }
}

struct SpeedLineChart: View {
    let points: [SpeedPointModel]
    let scheme: ColorScheme

    var body: some View {
        Canvas { ctx, size in
            let w = size.width
            let h = size.height
            let gridColor = (scheme == .dark ? Color.white : Color.black).opacity(0.08)
            for row in 1...3 {
                let y = h * CGFloat(row) / 4.0
                var path = Path()
                path.move(to: CGPoint(x: 0, y: y))
                path.addLine(to: CGPoint(x: w, y: y))
                ctx.stroke(path, with: .color(gridColor), lineWidth: 1)
            }
            let vals: [Double] = points.flatMap { [$0.rx_bps ?? 0.0, $0.tx_bps ?? 0.0] }
            let peak = max(1024.0, (vals.max() ?? 1024.0) * 1.15)
            drawSeries(ctx: ctx, size: size, peak: peak, color: FusionPalette.accent) { $0.rx_bps }
            drawSeries(ctx: ctx, size: size, peak: peak, color: FusionPalette.green) { $0.tx_bps }
        }
    }

    private func drawSeries(
        ctx: GraphicsContext,
        size: CGSize,
        peak: Double,
        color: Color,
        extract: (SpeedPointModel) -> Double?
    ) {
        let count = max(2, points.count)
        let dx = size.width / CGFloat(count - 1)
        var path = Path()
        var started = false
        for (i, pt) in points.enumerated() {
            guard let v = extract(pt) else {
                started = false
                continue
            }
            let x = CGFloat(i) * dx
            let norm = min(1.0, max(0.0, v / peak))
            let y = size.height - CGFloat(norm) * (size.height - 6.0) - 3.0
            if !started {
                path.move(to: CGPoint(x: x, y: y))
                started = true
            } else {
                path.addLine(to: CGPoint(x: x, y: y))
            }
        }
        ctx.stroke(path, with: .color(color), lineWidth: 2)
    }
}
