import AppKit
import SwiftUI

enum FusionPalette {
    static let accent = Color(red: 0.0, green: 0.471, blue: 0.831) // #0078D4
    static let green = Color(red: 0.063, green: 0.486, blue: 0.063)
    static let red = Color(red: 0.769, green: 0.169, blue: 0.110)
    static let amber = Color(red: 0.85, green: 0.48, blue: 0.02)

    static func cardBackground(scheme: ColorScheme, sheetAlpha: Double, hasWallpaper: Bool) -> Color {
        let clamped = max(0.35, min(1.0, hasWallpaper ? sheetAlpha : 0.88))
        return scheme == .dark
            ? Color(white: 0.14).opacity(clamped)
            : Color.white.opacity(clamped)
    }

    static func fieldBackground(scheme: ColorScheme, hasWallpaper: Bool) -> Color {
        if hasWallpaper {
            return scheme == .dark ? Color(white: 0.12).opacity(0.84) : Color.white.opacity(0.84)
        }
        return scheme == .dark ? Color(white: 0.18).opacity(0.92) : Color.white.opacity(0.94)
    }

    static func subtleBorder(scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.14) : Color.black.opacity(0.10)
    }
}

struct VisualEffectBlur: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .sidebar
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .active
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
    }
}

extension Font {
    static func pingFang(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        let name: String
        switch weight {
        case .bold, .semibold, .heavy:
            name = "PingFangSC-Semibold"
        case .medium:
            name = "PingFangSC-Medium"
        default:
            name = "PingFangSC-Regular"
        }
        if NSFont(name: name, size: size) != nil {
            return .custom(name, size: size)
        }
        return .system(size: size, weight: weight)
    }
}

func formatBytes(_ bytes: UInt64) -> String {
    let b = Double(bytes)
    if b < 1024 { return "\(bytes) B" }
    if b < 1024 * 1024 { return String(format: "%.1f KB", b / 1024.0) }
    if b < 1024 * 1024 * 1024 { return String(format: "%.2f MB", b / (1024.0 * 1024.0)) }
    return String(format: "%.2f GB", b / (1024.0 * 1024.0 * 1024.0))
}

func formatRate(_ bps: Double) -> String {
    if bps < 1024 { return String(format: "%.0f B/s", max(0, bps)) }
    if bps < 1024 * 1024 { return String(format: "%.1f KB/s", bps / 1024.0) }
    return String(format: "%.2f MB/s", bps / (1024.0 * 1024.0))
}

func formatDuration(_ secs: UInt64) -> String {
    if secs == 0 { return "—" }
    let h = secs / 3600
    let m = (secs % 3600) / 60
    let s = secs % 60
    return String(format: "%02d:%02d:%02d", h, m, s)
}
