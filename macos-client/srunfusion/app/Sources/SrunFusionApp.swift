import AppKit
import SwiftUI

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate {
    let store = FusionStore()
    private var mainWindow: NSWindow?
    private var statusItem: NSStatusItem?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        setupMenuBarItem()
        createAndShowMainWindow(startMinimized: store.snapshot.config.app.start_minimized || store.snapshot.config.app.silent_start)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showMainWindow()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        store.shutdown()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        if store.snapshot.config.app.close_to_tray {
            sender.orderOut(nil)
            store.setWindowVisible(false)
            return false
        }
        NSApp.terminate(nil)
        return true
    }

    private func createAndShowMainWindow(startMinimized: Bool) {
        let rootView = MainWindowView(store: store)
        let hosting = NSHostingController(rootView: rootView)
        let win = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 860, height: 640),
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        win.title = "深澜校园网 · SrunFusion"
        win.titlebarAppearsTransparent = true
        win.isMovableByWindowBackground = false
        win.contentViewController = hosting
        win.delegate = self
        win.center()
        mainWindow = win
        if !startMinimized {
            win.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            store.setWindowVisible(true)
        } else {
            store.setWindowVisible(false)
        }
    }

    private func setupMenuBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        if let btn = item.button {
            if let sym = NSImage(systemSymbolName: "network", accessibilityDescription: "SrunFusion") {
                sym.isTemplate = true
                btn.image = sym
            } else {
                btn.title = "S"
            }
        }
        let menu = NSMenu()
        menu.addItem(withTitle: "显示主窗口", action: #selector(showMainWindowAction), keyEquivalent: "o")
        menu.addItem(.separator())
        menu.addItem(withTitle: "连接校园网", action: #selector(connectCampusAction), keyEquivalent: "")
        menu.addItem(withTitle: "断开校园网", action: #selector(disconnectCampusAction), keyEquivalent: "")
        menu.addItem(.separator())
        menu.addItem(withTitle: "连接校外 VPN", action: #selector(connectVpnAction), keyEquivalent: "")
        menu.addItem(withTitle: "断开校外 VPN", action: #selector(disconnectVpnAction), keyEquivalent: "")
        menu.addItem(.separator())
        menu.addItem(withTitle: "退出 SrunFusion", action: #selector(quitAppAction), keyEquivalent: "q")
        for m in menu.items {
            m.target = self
        }
        item.menu = menu
        statusItem = item
    }

    private func showMainWindow() {
        if let win = mainWindow {
            win.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            store.setWindowVisible(true)
        }
    }

    @objc private func showMainWindowAction() { showMainWindow() }
    @objc private func connectCampusAction() { store.connectCampus() }
    @objc private func disconnectCampusAction() { store.disconnectCampus() }
    @objc private func connectVpnAction() { store.connectVpn() }
    @objc private func disconnectVpnAction() { store.disconnectVpn() }
    @objc private func quitAppAction() {
        store.shutdown()
        NSApp.terminate(nil)
    }
}

@main
enum SrunFusionMacMain {
    static func main() {
        let app = NSApplication.shared
        let delegate = AppDelegate()
        app.delegate = delegate
        app.run()
    }
}
