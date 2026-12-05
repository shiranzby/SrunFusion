"""Exercise the Lua controller against OpenWrt-shaped logs and runtime state."""
import unittest

from test_luci_user_advanced_layout import CONTROLLER

try:
    from lupa.lua51 import LuaRuntime
except ImportError:
    LuaRuntime = None


@unittest.skipIf(LuaRuntime is None, "Lua 5.1 is unavailable (optional Lupa dependency)")
class LuCIRuntimeMonitorAndLogTests(unittest.TestCase):
    def setUp(self):
        self.lua = LuaRuntime(unpack_returned_tuples=True)
        self.lua.execute('''
            file_contents, syslog_lines, processes, counters = {}, {}, {}, {}
            logged = {}
            package.loaded["nixio.fs"] = {
                access = function(path) return path == "/etc/init.d/srun-pppoe" end,
                readfile = function(path)
                    local data = file_contents[path] or counters[path]
                    if data then return data end
                    return nil, 2, "No such file or directory"
                end,
                lstat = function(path)
                    if logged[path] then
                        return {type = "reg", mtime = os.time{year=2026, month=1, day=1, hour=12}}
                    end
                end
            }
            package.loaded["luci.jsonc"] = {parse = function(input) return input end,
                stringify = function(input) return input end}
            package.loaded["luci.util"] = {ubus = function() return processes end}
            package.loaded["luci.sys"] = {exec = function() return "100" end}
            package.loaded["luci.http"] = {header = function() end,
                prepare_content = function() end, write = function(value) response = value end}
            package.loaded["nixio"] = {}
            package.loaded["luci.dispatcher"] = {}
            package.loaded["luci.template"] = {}
            io.popen = function()
                return {lines = function()
                    local index = 0
                    return function() index = index + 1; return syslog_lines[index] end
                end, close = function() end}
            end
            io.open = function(path)
                local contents = logged[path]
                if not contents then return nil end
                return {seek = function(_, mode, at) return mode == "end" and #contents or at end,
                    read = function() return contents end, close = function() end}
            end
            function call_upvalue(export_name, target, ...)
                local exported = package.loaded["luci.controller.srunfusion"][export_name]
                local i = 1
                while true do
                    local name, value = debug.getupvalue(exported, i)
                    if not name then error("Unknown controller helper " .. target) end
                    if name == target then return value(...) end
                    i = i + 1
                end
            end
        ''')
        self.lua.execute(CONTROLLER.read_text(encoding="utf-8"))

    def test_logs_read_profile_file_without_a_system_tag_and_redact_auth_frames(self):
        self.lua.execute('''
            file_contents["/etc/srunfusion/config.json"] = {profiles = {
                {id = "first", username = "sample-account", password = "example-password"}
            }}
            file_contents["/var/run/srunfusion/first/owner.json"] = {id = "first", pid = 9}
            logged["/var/run/srunfusion/first/pppd.log"] = table.concat({
                "Connect: ppp10 <--> sf_first", "peer for sample-account", "example-password",
                "sent [CHAP Response id=0x11 <abcdef> name = <encoded>]", "local IP address 10.1.2.3"
            }, "\\n")
            syslog_lines[1] = "Thu Jan  1 11:59:59 2026 daemon.info other: srunfusion ignore"
            syslog_lines[2] = "Thu Jan  1 12:10:00 2026 daemon.info pppd[99]: unrelated ppp"
            syslog_lines[3] = "Thu Jan  1 12:15:00 2026 daemon.info pppd[9]: owned session"
            syslog_lines[4] = "Thu Jan  1 12:20:00 2026 daemon.info srunfusion-wifi: service ready"
        ''')
        lines, meta = self.lua.eval('call_upvalue("logs", "service_logs")')
        for value in ("ppp10", "[隐藏]", "[认证信息已隐藏]", "owned session", "service ready"):
            self.assertIn(value, lines)
        for secret in ("sample-account", "example-password", "abcdef", "unrelated ppp", "ignore"):
            self.assertNotIn(secret, lines)
        self.assertEqual(7, meta.count)
        self.assertTrue(meta.system and meta.pppoe and meta.undated)
        self.assertTrue(lines.endswith("service ready"))

    def test_logs_keep_latest_five_hundred_and_report_unavailable_source(self):
        self.lua.execute('''
            for i = 1, 502 do
                syslog_lines[i] = "Thu Jan  1 12:00:00 2026 daemon.info srunfusion: record " .. i
            end
        ''')
        lines, meta = self.lua.eval('call_upvalue("logs", "service_logs")')
        self.assertEqual(500, meta.count)
        self.assertEqual(500, len(lines.splitlines()))
        self.assertTrue(lines.splitlines()[0].endswith("record 3"))
        self.assertTrue(lines.endswith("record 502"))
        self.lua.execute('syslog_lines = {"__SRUNFUSION_LOGREAD_FAILED__"}')
        lines, meta = self.lua.eval('call_upvalue("logs", "service_logs")')
        self.assertEqual("", lines)
        self.assertEqual(0, meta.count)
        self.assertTrue(meta.errors)
        self.assertFalse(meta.system)

    def test_traffic_uses_current_srun_pid_and_scoped_kernel_interface(self):
        self.lua.execute('''
            processes["srun-pppoe"] = {instances = {{pid = 55, running = true}}}
            file_contents["/var/run/srunfusion/status.json"] = {pid = 55, state = "online", sessions = {
                {interface = "ppp10", up = true}, {interface = "ppp11", up = false},
                {interface = "ppp12", up = true},
                {interface = "/proc", up = true}
            }}
            counters["/proc/uptime"] = "122.75 20.45\\n"
            for _, name in ipairs({"ppp10", "ppp11"}) do
                local root = "/sys/class/net/" .. name .. "/"
                counters[root .. "ifindex"] = "88\\n"
                counters[root .. "statistics/rx_bytes"] = "23456\\n"
                counters[root .. "statistics/tx_bytes"] = "12345\\n"
            end
            package.loaded["luci.controller.srunfusion"].traffic()
        ''')
        data = self.lua.globals().response
        self.assertEqual(122.75, data.uptime)
        self.assertEqual(88, data.interfaces.ppp10.ifindex)
        self.assertEqual(23456, data.interfaces.ppp10.rx)
        self.assertEqual(12345, data.interfaces.ppp10.tx)
        self.assertIsNone(data.interfaces.ppp11)
        self.assertIsNone(data.interfaces.ppp12)
        self.assertIsNone(data.interfaces["/proc"])
        self.lua.execute('''
            file_contents["/var/run/srunfusion/status.json"].pid = 92
            package.loaded["luci.controller.srunfusion"].traffic()
        ''')
        self.assertIsNone(self.lua.globals().response.interfaces.ppp10)
