import AppKit
import SwiftUI

struct LogsView: View {
    @ObservedObject var store: FusionStore
    @Environment(\.colorScheme) private var scheme
    @State private var sourceFilter = "全部来源"
    @State private var levelFilter = "全部"
    @State private var searchText = ""
    @State private var pauseFollow = false
    @State private var selectedEntry: LogEntryModel? = nil

    private var hasWallpaper: Bool {
        store.snapshot.config.appearance.bg_mode != "none" && !store.snapshot.config.appearance.bg_image.isEmpty
    }

    private var filteredLogs: [LogEntryModel] {
        let rows = store.snapshot.logs.filter { row in
            let matchSrc = sourceFilter == "全部来源" || row.source == sourceFilter
            let matchLvl = levelFilter == "全部" || row.level == levelFilter
            let matchQuery = searchText.trimmingCharacters(in: .whitespaces).isEmpty
                || row.message.localizedCaseInsensitiveContains(searchText)
                || row.source.localizedCaseInsensitiveContains(searchText)
            return matchSrc && matchLvl && matchQuery
        }
        return rows.reversed()
    }

    var body: some View {
        VStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("连接日志")
                        .font(.pingFang(20, weight: .bold))
                    Spacer()
                    Button("复制所选") {
                        if let e = selectedEntry {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString("[\(e.time)] [\(e.source)] [\(e.level)] \(e.message)", forType: .string)
                            store.feedbackBanner = "已复制所选日志"
                        }
                    }
                    .buttonStyle(.bordered)
                    .disabled(selectedEntry == nil)

                    Button("导出脱敏日志") {
                        store.exportSanitizedLogs()
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(FusionPalette.accent)
                }

                // Filters row
                HStack(spacing: 10) {
                    Text("来源").font(.pingFang(12.5)).foregroundColor(.secondary)
                    Picker("", selection: $sourceFilter) {
                        Text("全部来源").tag("全部来源")
                        Text("应用").tag("应用")
                        Text("有线").tag("有线")
                        Text("无线").tag("无线")
                        Text("VPN").tag("VPN")
                    }
                    .labelsHidden()
                    .frame(width: 110)

                    Text("级别").font(.pingFang(12.5)).foregroundColor(.secondary)
                    Picker("", selection: $levelFilter) {
                        Text("全部").tag("全部")
                        Text("info").tag("info")
                        Text("success").tag("success")
                        Text("warning").tag("warning")
                        Text("error").tag("error")
                    }
                    .labelsHidden()
                    .frame(width: 95)

                    TextField("搜索日志", text: $searchText)
                        .textFieldStyle(.plain)
                        .font(.pingFang(13))
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .background(
                            RoundedRectangle(cornerRadius: 6)
                                .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                                .overlay(RoundedRectangle(cornerRadius: 6).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                        )

                    Button(pauseFollow ? "恢复跟随" : "暂停跟随") {
                        pauseFollow.toggle()
                    }
                    .buttonStyle(.bordered)
                }

                // Log list
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(filteredLogs) { entry in
                            let selected = selectedEntry?.id == entry.id
                            HStack(spacing: 10) {
                                Text(entry.time)
                                    .font(.system(.caption, design: .monospaced))
                                    .foregroundColor(.secondary)
                                    .frame(width: 68, alignment: .leading)
                                Text(entry.source)
                                    .font(.pingFang(12))
                                    .frame(width: 48, alignment: .leading)
                                Text(entry.level)
                                    .font(.pingFang(11, weight: .medium))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(badgeColor(entry.level).opacity(0.16)))
                                    .foregroundColor(badgeColor(entry.level))
                                    .frame(width: 72, alignment: .center)
                                Text(entry.message)
                                    .font(.pingFang(12.5))
                                    .lineLimit(1)
                                Spacer()
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 7)
                            .background(selected ? FusionPalette.accent.opacity(0.16) : Color.clear)
                            .contentShape(Rectangle())
                            .onTapGesture {
                                selectedEntry = entry
                            }
                            Divider().opacity(0.35)
                        }
                    }
                }
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(FusionPalette.fieldBackground(scheme: scheme, hasWallpaper: hasWallpaper))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(FusionPalette.subtleBorder(scheme: scheme)))
                )

                // Detail box
                VStack(alignment: .leading, spacing: 4) {
                    Text("日志详情").font(.pingFang(13, weight: .semibold))
                    Text(selectedEntry.map { "[\($0.time)] [\($0.source)] [\($0.level)] \($0.message)" } ?? "选择一条日志查看详情")
                        .font(.pingFang(12.5))
                        .foregroundColor(.secondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(12)
                .frame(height: 76, alignment: .topLeading)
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

    private func badgeColor(_ lvl: String) -> Color {
        switch lvl {
        case "success": return FusionPalette.green
        case "error": return FusionPalette.red
        case "warning": return FusionPalette.amber
        default: return FusionPalette.accent
        }
    }
}
