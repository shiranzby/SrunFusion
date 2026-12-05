import AppKit
import Foundation
import ServiceManagement
import SwiftUI

struct AuthCfgModel: Codable, Equatable {
    var username: String = ""
    var server: String = "10.1.88.4"
}

struct PppoeCfgModel: Codable, Equatable {
    var connection_name: String = "srun-pppoe"
}

struct NetworkCfgModel: Codable, Equatable {
    var iface: String = "auto"
    var dns1: String = ""
    var dns2: String = ""
}

struct WifiCfgModel: Codable, Equatable {
    var ssid: String = ""
}

struct AppCfgModel: Codable, Equatable {
    var close_to_tray: Bool = true
    var auto_connect: Bool = false
    var start_minimized: Bool = false
    var auto_reconnect: Bool = true
    var remember_password: Bool = true
    var silent_start: Bool = false
    var boot: Bool = false
    var keep_alive: Bool = false
    var theme: String = "system"
    var title: String = "深澜校园网"
    var identity: String = "student"
    var domain: String = ""
    var mode: String = "dhcp"
}

struct AppearanceCfgModel: Codable, Equatable {
    var bg_mode: String = "none"
    var bg_image: String = ""
    var wallpaper_text: String = "black"
    var blur: Float = 0.25
    var veil: Float = 0.25
    var style: String = "acrylic"
    var sheet_alpha: Float = 0.72
}

struct TimeCfgModel: Codable, Equatable {
    var enabled: Bool = true
    var method: String = "http"
    var ntp: String = "ntp.ntsc.ac.cn"
    var http_url: String = "http://10.1.88.4/"
    var manual_offset_secs: Int64 = 0
}

struct VpnCfgModel: Codable, Equatable {
    var server: String = "vpn.nchu.edu.cn"
    var username: String = ""
    var remember_password: Bool = true
    var auto_connect: Bool = false
    var keep_public_network: Bool = true
    var preserve_proxy: Bool = true
    var source_iface: String = "auto"
}

struct ConfigModel: Codable, Equatable {
    var auth: AuthCfgModel = .init()
    var pppoe: PppoeCfgModel = .init()
    var network: NetworkCfgModel = .init()
    var wifi: WifiCfgModel = .init()
    var app: AppCfgModel = .init()
    var appearance: AppearanceCfgModel = .init()
    var time: TimeCfgModel = .init()
    var vpn: VpnCfgModel = .init()
}

struct CampusStateModel: Codable {
    var wired_connected: Bool = false
    var wired_ip: String = ""
    var wired_status: String = "未连接"
    var wired_uptime_secs: UInt64 = 0
    var wifi_connected: Bool = false
    var wifi_ssid: String = ""
    var wifi_ip: String = ""
    var wifi_status: String = "未连接"
    var wifi_uptime_secs: UInt64 = 0
    var busy: Bool = false
    var status_message: String = "未连接"
    var last_error: String = ""
    var time_offset_secs: Int64 = 0
    var time_sync_note: String = ""
}

struct VpnStateModel: Codable {
    var phase: String = "disconnected"
    var stage_message: String = "未连接"
    var virtual_ip: String = ""
    var pac_url: String = ""
    var proxy_address: String = ""
    var bytes_rx: UInt64 = 0
    var bytes_tx: UInt64 = 0
    var rx_bps: UInt64 = 0
    var tx_bps: UInt64 = 0
    var connected_seconds: UInt64 = 0
    var active_connections: UInt32 = 0
    var openssl_available: Bool = false
    var openssl_hint: String = ""
    var waiting_code: Bool = false
    var resend_after: UInt32 = 0
    var pac_installed: Bool = false
}

struct EnvSummaryModel: Codable {
    var internet_label: String = "检测中..."
    var internet_ok: Bool = false
    var campus_label: String = "未检测"
    var campus_ok: Bool = false
    var upstream_campus: Bool = false
    var local_ipv4: String = "—"
    var local_ipv6: String = "—"
}

struct SpeedPointModel: Codable {
    var rx_bps: Double?
    var tx_bps: Double?
}

struct ScopeMetricsModel: Codable {
    var rx_bps: Double = 0
    var tx_bps: Double = 0
    var peak_rx_bps: Double = 0
    var peak_tx_bps: Double = 0
    var avg_rx_bps: Double = 0
    var avg_tx_bps: Double = 0
    var session_rx_bytes: UInt64 = 0
    var session_tx_bytes: UInt64 = 0
    var history_60s: [SpeedPointModel] = []
}

struct LogEntryModel: Codable, Identifiable, Hashable {
    var id: UInt64
    var time: String
    var source: String
    var level: String
    var message: String
}

struct NetAdapterModel: Codable, Identifiable {
    var bsd_name: String
    var kind: String
    var is_up: Bool
    var ipv4: String
    var ipv6: String
    var rx_bytes: UInt64
    var tx_bytes: UInt64
    var ssid: String?
    var id: String { bsd_name }
}

struct UiSnapshotModel: Codable {
    var version: String = "1.0.0"
    var config: ConfigModel = .init()
    var campus: CampusStateModel = .init()
    var vpn: VpnStateModel = .init()
    var env: EnvSummaryModel = .init()
    var adapters: [NetAdapterModel] = []
    var pppoe_services: [String] = []
    var traffic_wired: ScopeMetricsModel = .init()
    var traffic_wifi: ScopeMetricsModel = .init()
    var traffic_vpn: ScopeMetricsModel = .init()
    var logs: [LogEntryModel] = []
}

struct DispatchAck: Codable {
    var ok: Bool
    var message: String
}

@MainActor
final class FusionStore: ObservableObject {
    @Published var snapshot: UiSnapshotModel = .init()
    @Published var campusUsername: String = ""
    @Published var campusPassword: String = ""
    @Published var campusMode: String = "dhcp"
    @Published var campusIdentity: String = "student"
    @Published var campusCustomDomain: String = ""
    @Published var rememberCampusPwd: Bool = true
    @Published var autoConnectCampus: Bool = false

    @Published var vpnServer: String = "vpn.nchu.edu.cn"
    @Published var vpnUsername: String = ""
    @Published var vpnPassword: String = ""
    @Published var rememberVpnPwd: Bool = true
    @Published var autoConnectVpn: Bool = false
    @Published var vpnKeepPublic: Bool = true
    @Published var smsCode: String = ""

    @Published var selectedTab: Int = 0
    @Published var feedbackBanner: String? = nil

    private var handle: OpaquePointer?
    private var timer: Timer?
    private var windowVisible: Bool = true
    private var didAutoConnectRun: Bool = false
    private let campusKey = "campus_password"
    private let vpnKey = "vpn_password"

    init() {
        handle = sf_runtime_new(nil)
        refresh(initialHydrate: true)
        startTimer(interval: 1.0)
    }

    func shutdown() {
        timer?.invalidate()
        timer = nil
        if let h = handle {
            sf_runtime_free(h)
            handle = nil
        }
    }

    func setWindowVisible(_ visible: Bool) {
        windowVisible = visible
        // Drop polling frequency when hidden to menu bar to keep idle CPU ~0%
        startTimer(interval: visible ? 1.0 : 5.0)
        if visible {
            refresh()
        }
    }

    private func startTimer(interval: TimeInterval) {
        timer?.invalidate()
        timer = Timer.scheduledTimer(withTimeInterval: interval, repeats: true) { [weak self] _ in
            Task { @MainActor [weak self] in
                self?.refresh()
            }
        }
    }

    func refresh(initialHydrate: Bool = false) {
        guard let h = handle, let ptr = sf_get_snapshot_json(h) else { return }
        defer { sf_free_string(ptr) }
        let jsonStr = String(cString: ptr)
        guard let data = jsonStr.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(UiSnapshotModel.self, from: data)
        else { return }
        snapshot = decoded
        if initialHydrate {
            campusUsername = decoded.config.auth.username
            campusMode = decoded.config.app.mode
            campusIdentity = decoded.config.app.identity.isEmpty ? "student" : decoded.config.app.identity
            campusCustomDomain = decoded.config.app.domain
            rememberCampusPwd = decoded.config.app.remember_password
            autoConnectCampus = decoded.config.app.auto_connect
            campusPassword = rememberCampusPwd ? KeychainStore.load(accountKey: campusKey) : ""

            vpnServer = decoded.config.vpn.server
            vpnUsername = decoded.config.vpn.username
            rememberVpnPwd = decoded.config.vpn.remember_password
            autoConnectVpn = decoded.config.vpn.auto_connect
            vpnKeepPublic = decoded.config.vpn.keep_public_network
            vpnPassword = rememberVpnPwd ? KeychainStore.load(accountKey: vpnKey) : ""

            if !didAutoConnectRun {
                didAutoConnectRun = true
                if autoConnectCampus && !campusUsername.isEmpty && !campusPassword.isEmpty {
                    connectCampus()
                }
                if autoConnectVpn && !vpnUsername.isEmpty && !vpnPassword.isEmpty && !decoded.env.upstream_campus {
                    connectVpn()
                }
            }
        }
    }

    @discardableResult
    func dispatch(_ payload: [String: Any]) -> DispatchAck {
        guard let h = handle,
              let data = try? JSONSerialization.data(withJSONObject: payload),
              let cmdJson = String(data: data, encoding: .utf8),
              let ptr = sf_dispatch_json(h, cmdJson)
        else {
            return DispatchAck(ok: false, message: "核心未就绪")
        }
        defer { sf_free_string(ptr) }
        let ackStr = String(cString: ptr)
        guard let ackData = ackStr.data(using: .utf8),
              let ack = try? JSONDecoder().decode(DispatchAck.self, from: ackData)
        else {
            return DispatchAck(ok: false, message: "响应格式异常")
        }
        if !ack.ok {
            feedbackBanner = ack.message
        }
        refresh()
        return ack
    }

    func connectCampus() {
        if rememberCampusPwd {
            KeychainStore.save(accountKey: campusKey, secret: campusPassword)
        } else {
            KeychainStore.delete(accountKey: campusKey)
        }
        persistQuickToggles()
        dispatch([
            "cmd": "campus_connect",
            "mode": campusMode,
            "username": campusUsername,
            "password": campusPassword,
            "identity": campusIdentity,
            "domain": campusCustomDomain,
        ])
    }

    func disconnectCampus() {
        dispatch([
            "cmd": "campus_disconnect",
            "mode": campusMode,
            "username": campusUsername,
            "identity": campusIdentity,
            "domain": campusCustomDomain,
        ])
    }

    func connectVpn() {
        if rememberVpnPwd {
            KeychainStore.save(accountKey: vpnKey, secret: vpnPassword)
        } else {
            KeychainStore.delete(accountKey: vpnKey)
        }
        persistQuickToggles()
        dispatch([
            "cmd": "vpn_connect",
            "server": vpnServer,
            "username": vpnUsername,
            "password": vpnPassword,
            "keep_public_network": vpnKeepPublic,
        ])
    }

    func submitVpnCode() {
        let code = smsCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard code.count == 6 else {
            feedbackBanner = "请输入完整的 6 位短信验证码"
            return
        }
        let ack = dispatch(["cmd": "vpn_submit_code", "code": code])
        if ack.ok {
            smsCode = ""
        }
    }

    func resendVpnCode() {
        dispatch(["cmd": "vpn_resend_code"])
    }

    func disconnectVpn() {
        dispatch(["cmd": "vpn_disconnect"])
    }

    func syncTimeNow() {
        dispatch(["cmd": "sync_time_now"])
    }

    func probeEnvNow() {
        dispatch(["cmd": "probe_env_now"])
    }

    func saveConfig(_ newCfg: ConfigModel) {
        if let jsonData = try? JSONEncoder().encode(newCfg),
           let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any]
        {
            let ack = dispatch(["cmd": "save_config", "config": obj])
            if ack.ok {
                applyLaunchAtLogin(enabled: newCfg.app.boot)
                feedbackBanner = "高级设置已保存"
            }
        }
    }

    private func persistQuickToggles() {
        var cfg = snapshot.config
        cfg.auth.username = campusUsername
        cfg.app.mode = campusMode
        cfg.app.identity = campusIdentity
        cfg.app.domain = campusCustomDomain
        cfg.app.remember_password = rememberCampusPwd
        cfg.app.auto_connect = autoConnectCampus
        cfg.vpn.server = vpnServer
        cfg.vpn.username = vpnUsername
        cfg.vpn.remember_password = rememberVpnPwd
        cfg.vpn.auto_connect = autoConnectVpn
        cfg.vpn.keep_public_network = vpnKeepPublic
        if let jsonData = try? JSONEncoder().encode(cfg),
           let obj = try? JSONSerialization.jsonObject(with: jsonData) as? [String: Any]
        {
            dispatch(["cmd": "save_config", "config": obj])
        }
    }

    func applyLaunchAtLogin(enabled: Bool) {
        if #available(macOS 13.0, *) {
            do {
                if enabled {
                    try SMAppService.mainApp.register()
                } else {
                    try SMAppService.mainApp.unregister()
                }
            } catch {
                // Ad-hoc signed bundles without Developer ID outside /Applications may throw; ignore silently.
            }
        }
    }

    func exportSanitizedLogs() {
        let panel = NSSavePanel()
        panel.title = "导出脱敏连接日志"
        panel.nameFieldStringValue = "SrunFusion-sanitized-logs.txt"
        if panel.runModal() == .OK, let url = panel.url {
            let ack = dispatch(["cmd": "export_sanitized_logs", "path": url.path])
            feedbackBanner = ack.message
        }
    }

    var preferredColorScheme: ColorScheme? {
        switch snapshot.config.app.theme {
        case "light": return .light
        case "dark": return .dark
        default: return nil
        }
    }
}
