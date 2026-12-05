"""Exercise real 7.1a functions with fake kernel/DHCP effects; never touch host routes."""
import os
import io
from pathlib import Path
import subprocess
import shutil
import tempfile
import types
import unittest
from unittest import mock

from test_ntp_bootstrap import load_candidate


def result(stdout="", code=0):
    return types.SimpleNamespace(returncode=code, stdout=stdout, stderr="")


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()
        self.ns["RUNTIME"]["preauth_network"] = "auto"
        self.ns["RUNTIME"]["preauth_wifi_radio"] = ""
        self.commands = []
        self.lease = {"ip": "10.50.2.15", "subnet": "255.255.255.0",
                      "router": "10.50.2.1", "staticroutes": "", "msstaticroutes": ""}
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # Keep the production cleanup implementation, mapping only /tmp to our owned store.
        real_os = self.ns["os"]
        fake_os = types.SimpleNamespace(**{key: getattr(real_os, key) for key in dir(real_os)
                                         if not key.startswith("__")})
        fake_os.path = types.SimpleNamespace(**{key: getattr(real_os.path, key)
                                               for key in dir(real_os.path) if not key.startswith("__")})
        original_mkdir = os.mkdir
        def mkdir(path, mode):
            original_mkdir(path, mode)
        fake_os.mkdir = mkdir
        self.ns["os"] = fake_os
        self.ns["PREAUTH_ROUTE_TABLE"] = 19710
        self.ns["_pre_auth_lease"] = mock.Mock(return_value=self.lease)
        self.sync = mock.Mock(return_value=True)
        self.ns["sync_time"] = self.sync

        def run(argv, **kwargs):
            self.commands.append(argv)
            return result("10.1.88.4 from 10.50.2.15 dev pppoe_dial\n" if "get" in argv else "")
        self.ns["run"] = run
        # Use an actual writable temporary directory rather than the runtime /tmp path.
        source = self.ns["_pre_auth_dhcp_sync"].__code__
        constants = tuple(self.temp.name + "/srun-time-" if value == "/tmp/srun-time-" else value
                          for value in source.co_consts)
        self.ns["_pre_auth_dhcp_sync"] = types.FunctionType(source.replace(co_consts=constants), self.ns)

    def test_dhcp_ack_source_policy_route_bound_query_and_exact_cleanup(self):
        self.assertTrue(self.ns["pre_auth_time_sync"]())
        self.sync.assert_called_once_with("认证前", bind_address="10.50.2.15", sources=["ntp://10.1.1.1", "http://10.1.88.4/", "ntp://10.1.88.4"])
        self.assertIn(["ip", "-4", "route", "add", "table", "19710", "10.1.88.4/32",
                       "via", "10.50.2.1", "dev", "pppoe_dial", "src", "10.50.2.15", "onlink"], self.commands)
        self.assertIn(["ip", "-4", "rule", "add", "priority", "19710", "from", "10.50.2.15/32",
                       "to", "10.1.88.4/32", "lookup", "19710"], self.commands)
        self.assertEqual(self.commands[-1], ["ip", "-4", "addr", "del", "10.50.2.15/32", "dev", "pppoe_dial"])
        self.assertFalse(any("default" in cmd or "flush" in cmd for cmd in self.commands))
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_no_ack_never_installs_route_or_queries_authenticated_ppp(self):
        self.ns["_pre_auth_lease"].side_effect = OSError("No DHCP ACK")
        self.assertFalse(self.ns["pre_auth_time_sync"]())
        self.sync.assert_not_called()
        self.assertFalse(any("add" in cmd for cmd in self.commands))
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_busy_private_table_is_not_overwritten_or_flushed(self):
        self.ns["run"] = lambda cmd, **kw: result("10.0.0.0/8 dev other\n" if "table" in cmd else "")
        self.assertFalse(self.ns["pre_auth_time_sync"]())
        self.ns["_pre_auth_lease"].assert_not_called()
        self.sync.assert_not_called()

    def test_query_exception_and_partial_apply_still_remove_owned_address(self):
        def run(cmd, **kw):
            self.commands.append(cmd)
            return result(code=1 if cmd[:5] == ["ip", "-4", "rule", "add", "priority"] else 0)
        self.ns["run"] = run
        self.assertFalse(self.ns["pre_auth_time_sync"]())
        self.assertIn(["ip", "-4", "route", "del", "table", "19710", "10.1.1.1/32"], self.commands)
        self.assertEqual(self.commands[-1], ["ip", "-4", "addr", "del", "10.50.2.15/32", "dev", "pppoe_dial"])

    def test_new_private_table_may_not_be_shadowed_by_earlier_ppp_policy(self):
        def run(cmd, **kw):
            self.commands.append(cmd)
            return result("10.1.88.4 from 10.50.2.15 dev ppp0\n" if "get" in cmd else "")
        self.ns["run"] = run
        self.assertFalse(self.ns["pre_auth_time_sync"]())
        self.sync.assert_not_called()
        self.assertEqual(self.commands[-1], ["ip", "-4", "addr", "del", "10.50.2.15/32", "dev", "pppoe_dial"])

    def test_existing_address_is_bound_and_never_reconfigured(self):
        self.ns["run"] = lambda cmd, **kw: result("10.1.88.4 from 10.50.2.10 dev pppoe_dial\n" if "get" in cmd else "7: pppoe_dial inet 10.50.2.10/24 scope global\n")
        self.assertTrue(self.ns["pre_auth_time_sync"]())
        self.sync.assert_called_once_with("认证前", bind_address="10.50.2.10", sources=["ntp://10.1.1.1", "http://10.1.88.4/", "ntp://10.1.88.4"])
        self.ns["_pre_auth_lease"].assert_not_called()

    def test_existing_address_may_not_borrow_an_authenticated_ppp_default(self):
        self.ns["run"] = lambda cmd, **kw: result("10.1.88.4 from 10.50.2.10 dev ppp0\n" if "get" in cmd else "7: pppoe_dial inet 10.50.2.10/24 scope global\n")
        self.assertFalse(self.ns["pre_auth_time_sync"]())
        self.sync.assert_not_called()

    def test_disabled_bootstrap_retains_explicit_existing_network_mode(self):
        self.ns["RUNTIME"]["preauth_network"] = "off"
        self.assertTrue(self.ns["pre_auth_time_sync"]())
        self.sync.assert_called_once_with("认证前")
        self.assertEqual(self.commands, [])

    def test_custom_dns_name_is_not_turned_into_a_guessed_static_route(self):
        self.ns["RUNTIME"]["ntp_servers"] = "ntp.example.invalid"
        self.assertFalse(self.ns["pre_auth_time_sync"]())
        self.assertEqual(self.commands, [])

    def test_auto_mode_survives_account_and_source_saves(self):
        self.ns["CFG"] = str(Path(self.temp.name) / "srun.conf")
        self.ns["save_all_cfg"](preauth_network="auto")
        self.ns["save_all_cfg"]("new-user", "new-pass", "eth0", "1.1.1.1", "8.8.8.8")
        self.ns["RUNTIME"]["preauth_network"] = "off"
        self.ns["load_cfg"]()
        self.assertEqual(self.ns["RUNTIME"]["preauth_network"], "auto")


class LeaseAndRouteTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()

    def test_classless_longest_prefix_precedes_router_option(self):
        lease = {"ip": "10.50.2.15", "subnet": "255.255.255.0", "router": "10.50.2.1",
                 "staticroutes": "0.0.0.0/0 10.50.2.2 10.1.0.0/16 10.50.2.3 10.1.88.4/32 0.0.0.0"}
        self.assertIsNone(self.ns["_pre_auth_gateway"](lease, "10.1.88.4"))
        self.assertEqual(self.ns["_pre_auth_gateway"](lease, "10.1.2.3"), "10.50.2.3")
        lease["staticroutes"] = "10.2.0.0/16 10.50.2.3"
        with self.assertRaisesRegex(ValueError, "no route"):
            self.ns["_pre_auth_gateway"](lease, "10.1.88.4")

    def test_subnet_direct_and_malformed_classless_data(self):
        lease = {"ip": "10.50.2.15", "subnet": "255.255.255.0", "router": "10.50.2.1"}
        self.assertIsNone(self.ns["_pre_auth_gateway"](lease, "10.50.2.40"))
        lease["subnet"] = "255.0.255.0"
        with self.assertRaises(ValueError):
            self.ns["_pre_auth_gateway"](lease, "10.1.88.4")
        lease["staticroutes"] = "10.0.0.0/33 10.1.1.1"
        with self.assertRaises(ValueError):
            self.ns["_pre_auth_gateway"](lease, "10.1.88.4")

    def test_dhcp_failure_reports_exit_detail_and_actual_timeout_budget(self):
        with tempfile.TemporaryDirectory() as directory:
            self.ns["run"] = mock.Mock(return_value=types.SimpleNamespace(
                returncode=2, stdout="", stderr="udhcpc: invalid option argument\n"))
            with self.assertRaisesRegex(OSError, "exit 2.*invalid option argument"):
                self.ns["_pre_auth_lease"](directory)
            self.ns["run"].side_effect = subprocess.TimeoutExpired("udhcpc", 20)
            with self.assertRaisesRegex(OSError, "DHCP wait 20s exceeded"):
                self.ns["_pre_auth_lease"](directory)

    def test_udhcpc_callback_only_records_ack_and_never_applies_default_dns(self):
        with tempfile.TemporaryDirectory() as directory:
            def dhcp(argv, **kwargs):
                script = Path(argv[argv.index("-s") + 1])
                environment = {**os.environ, "ip": "10.50.2.15", "subnet": "255.255.255.0",
                               "router": "10.50.2.1", "staticroutes": "", "msstaticroutes": ""}
                shell = shutil.which("sh") or shutil.which("bash")
                if not shell:
                    for possible in [Path("C:/Program Files (x86)/Git/bin/bash.exe"), Path("C:/Program Files/Git/bin/bash.exe")]:
                        if possible.is_file():
                            shell = str(possible)
                            break
                if not shell:
                    self.skipTest("A POSIX shell is unavailable for the real callback fixture")
                subprocess.run([shell, script.as_posix(), "bound"], env=environment, check=True)
                self.assertNotIn("/usr/share/udhcpc/default.script", argv)
                self.assertEqual(argv[argv.index("-t") + 1], "5")
                self.assertEqual(argv[argv.index("-T") + 1], "3")
                self.assertEqual(kwargs["timeout"], 20)
                return result()
            self.ns["run"] = dhcp
            # Windows has no chmod semantics needed by this callback protocol fixture.
            with mock.patch.object(self.ns["os"], "chmod"):
                lease = self.ns["_pre_auth_lease"](directory)
            self.assertEqual(lease["ip"], "10.50.2.15")
            self.assertEqual(lease["router"], "10.50.2.1")


class DedicatedWifiTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()
        self.ns["RUNTIME"].update(preauth_network="auto", preauth_wifi_radio="wifi0",
                                  preauth_wifi_ssid="NCHU_Wireless")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.commands = []
        self.created = False
        self.user_vap = False
        real_os = self.ns["os"]
        fake_os = types.SimpleNamespace(**{key: getattr(real_os, key) for key in dir(real_os)
                                         if not key.startswith("__")})
        fake_os.path = types.SimpleNamespace(**{key: getattr(real_os.path, key)
                                               for key in dir(real_os.path) if not key.startswith("__")})
        fake_os.getpid = lambda: 123
        self.interface = "srtm123"
        def exists(path):
            if path == "/sys/class/net/" + self.interface:
                return self.created
            if path.endswith("/phy80211/name"):
                return True
            return real_os.path.exists(path)
        fake_os.path.exists = exists
        fake_os.listdir = lambda path: (["wifi0", "wifi1", "ath1"] + (["ath0"] if self.user_vap else [])
                                       if path == "/sys/class/net" else real_os.listdir(path))
        self.ns["os"] = fake_os
        ordinary_open = open
        def file_open(path, *args, **kwargs):
            if str(path).endswith("/phy80211/name"):
                return io.StringIO("phy0" if "/wifi0/" in path or "/ath0/" in path else "phy1")
            return ordinary_open(path, *args, **kwargs)
        self.ns["open"] = file_open
        def run(command, **kwargs):
            self.commands.append(command)
            if command[:5] == ["iw", "phy", "phy0", "interface", "add"]:
                self.created = True
            if command[:3] == ["wlanconfig", self.interface, "destroy"]:
                self.created = False
            if command[:4] == ["iw", "dev", self.interface, "link"]:
                return result("Connected to 00:11:22:33:44:55\n\tSSID: NCHU_Wireless\n")
            return result()
        self.ns["run"] = run
        self.process = mock.Mock()
        self.process.poll.side_effect = lambda: 0 if self.process.terminate.called else None
        self.factory = mock.Mock(return_value=self.process)
        self.ns["subprocess"] = types.SimpleNamespace(Popen=self.factory, DEVNULL=subprocess.DEVNULL,
                                                      TimeoutExpired=subprocess.TimeoutExpired)
        self.ns["_pre_auth_dhcp_sync"] = mock.Mock(return_value=True)
        source = self.ns["_pre_auth_wifi_sync"].__code__
        constants = tuple(self.temp.name + "/srun-wifi-time-" if value == "/tmp/srun-wifi-time-" else value
                          for value in source.co_consts)
        self.ns["_pre_auth_wifi_sync"] = types.FunctionType(source.replace(co_consts=constants), self.ns)

    def test_idle_radio_creates_only_owned_station_then_cleans_it(self):
        self.assertTrue(self.ns["_pre_auth_wifi_sync"]())
        self.ns["_pre_auth_dhcp_sync"].assert_called_once_with(self.interface)
        self.assertIn(["wlanconfig", self.interface, "create", "wlandev", "wifi0", "wlanmode", "sta", "-cfg80211"], self.commands)
        self.assertIn(["iw", "phy", "phy0", "interface", "add", self.interface, "type", "managed"], self.commands)
        self.assertIn(["wlanconfig", self.interface, "destroy", "-cfg80211"], self.commands)
        self.process.terminate.assert_called_once()
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_unconfigured_wifi_is_never_touched_after_wired_dhcp_failure(self):
        self.ns["RUNTIME"].pop("preauth_wifi_radio", None)
        self.ns["_pre_auth_dhcp_sync"].return_value = False
        sync = mock.Mock(return_value=True)
        self.ns["sync_time"] = sync

        self.assertFalse(self.ns["pre_auth_time_sync"]())

        self.ns["_pre_auth_dhcp_sync"].assert_called_once_with(self.ns["IFACE"])
        self.factory.assert_not_called()
        self.assertEqual(self.commands, [])
        sync.assert_not_called()

    def test_user_access_point_on_same_radio_is_never_reconfigured(self):
        self.user_vap = True
        self.assertFalse(self.ns["_pre_auth_wifi_sync"]())
        self.factory.assert_not_called()
        self.assertEqual(self.commands, [])
        self.ns["_pre_auth_dhcp_sync"].assert_not_called()

    def test_association_without_dhcp_does_not_claim_clock_success(self):
        self.ns["_pre_auth_dhcp_sync"].return_value = False
        self.assertFalse(self.ns["_pre_auth_wifi_sync"]())
        self.assertFalse(self.created)
        self.process.terminate.assert_called_once()
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_missing_supplicant_still_destroys_only_owned_station(self):
        self.factory.side_effect = FileNotFoundError("wpa_supplicant")
        self.assertFalse(self.ns["_pre_auth_wifi_sync"]())
        self.assertFalse(self.created)
        self.ns["_pre_auth_dhcp_sync"].assert_not_called()
        self.assertEqual(os.listdir(self.temp.name), [])


if __name__ == "__main__":
    unittest.main()
