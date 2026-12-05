import json
import tempfile
import os
import time
import unittest
from unittest import mock
from types import SimpleNamespace

from src.srunfusion_ipv6 import CHAIN, DEFAULT_ULA, IPV6_TABLE, IPv6Manager, device_ula, record_pd_event


class Runner:
    def __init__(self, outputs=None):
        self.outputs = list(outputs or [])
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        if self.outputs:
            value = self.outputs.pop(0)
            if isinstance(value, (dict, list)):
                value = json.dumps(value)
            return SimpleNamespace(returncode=0, stdout=value, stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class IPv6ManagerTests(unittest.TestCase):
    def test_missing_ipv6_settings_default_to_pd_first_with_nat66_fallback(self):
        runner = Runner([{"interface": []}])
        manager = IPv6Manager({}, "/tmp/srunfusion-test", runner)
        plan = manager.plan([{"id": "primary", "interface": "ppp10", "up": True}])
        self.assertEqual(plan["mode"], "auto")
        self.assertTrue(plan["apply"])
        self.assertTrue(manager.config["configure_lan"])

    def test_default_off_is_side_effect_free(self):
        runner = Runner([{"interface": []}])
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "off"}}, runtime, runner)
            result = manager.apply([{"id": "primary", "interface": "ppp0", "up": True}])
        self.assertEqual(result["state"], "off")
        self.assertEqual(runner.commands, [])

    def test_ppp_onlink_64_is_not_pd(self):
        dump = {"interface": [{"interface": "ppp0", "ipv6-address": [{"address": "2001:db8::1", "mask": 64}],
                               "ipv6-prefix": []}]}
        runner = Runner([dump])
        manager = IPv6Manager({"ipv6": {"mode": "auto"}}, "/tmp/srunfusion-test", runner)
        plan = manager.plan([{"id": "primary", "interface": "ppp0", "up": True}])
        self.assertIsNone(plan["pd"])
        self.assertEqual(plan["mode"], "auto")
        self.assertEqual(plan["pd_probe"]["command"][-1], "ppp0")

    def test_netifd_delegated_prefix_wins_and_does_not_nat(self):
        dump = {"interface": [{"interface": "ppp0", "ipv6-prefix": [{"address": "2001:db8:100::", "mask": 56}]}]}
        runner = Runner([dump])
        manager = IPv6Manager({"ipv6": {"mode": "auto", "lan_interface": "br-lan"}}, "/tmp/srunfusion-test", runner)
        plan = manager.plan([{"id": "primary", "interface": "ppp0", "up": True}])
        self.assertEqual(plan["pd"]["prefix"], "2001:db8:100::/56")
        self.assertFalse(any("ip6tables" in command for command in plan.get("commands", [])))
        self.assertTrue(any(command[0:3] == ["ip", "-6", "addr"] for command in plan["lan_commands"]))
        self.assertTrue(any(command[-3] == "2001:db8:100::/64" for command in plan["lan_commands"]))

    def test_nat66_is_explicit_and_uses_owned_chain(self):
        runner = Runner([{"interface": []}])
        config = {"ipv6": {"mode": "nat66", "lan_interface": "br-lan", "ula_prefix": DEFAULT_ULA,
                            "devices": [{"mac": "02:00:00:00:01:01", "allowed": True}]}}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", runner)
        plan = manager.plan([{"id": "primary", "interface": "ppp0", "up": True}])
        commands = plan["commands"]
        self.assertEqual(plan["chain"], CHAIN)
        self.assertTrue(any(command[:5] == ["ip6tables", "-t", "nat", "-N", CHAIN] for command in commands))
        self.assertTrue(any("--mac-source" in command for command in commands))
        self.assertFalse(any(command[0:2] == ["uci", "commit"] for command in commands))
        self.assertTrue(any(command[:5] == ["ip", "-6", "route", "replace", "table"] for command in commands))
        self.assertTrue(any(command[:5] == ["ip", "-6", "rule", "add", "priority"] for command in commands))

    def test_wireless_ipv6_gateway_uses_via_route_in_private_table(self):
        manager = IPv6Manager({"ipv6": {"mode": "nat66"}}, "/tmp/srunfusion-test", Runner())
        route = manager._default_route_command({
            "id": "wifi", "interface": "wlan-sta",
            "ipv6_gateway": "fe80::1"
        })
        self.assertEqual(route, [
            "ip", "-6", "route", "replace", "table", IPV6_TABLE,
            "default", "via", "fe80::1", "dev", "wlan-sta"
        ])

    def test_ppp_ipv6_keeps_point_to_point_default_route(self):
        manager = IPv6Manager({"ipv6": {"mode": "nat66"}}, "/tmp/srunfusion-test", Runner())
        route = manager._default_route_command({
            "id": "primary", "interface": "ppp10"
        })
        self.assertEqual(route, [
            "ip", "-6", "route", "replace", "table", IPV6_TABLE,
            "default", "dev", "ppp10"
        ])

    def test_disallowed_and_invalid_devices_are_not_admitted(self):
        config = {"ipv6": {"mode": "nat66", "devices": [
            {"mac": "02:00:00:00:01:01", "allowed": False},
            {"mac": "not-a-mac", "allowed": True}]}}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", Runner([{"interface": []}]))
        self.assertEqual(manager.plan([{"id": "p", "interface": "ppp0"}])["devices"], [])

    def test_device_ula_is_stable(self):
        first = device_ula(DEFAULT_ULA, "02:00:00:00:01:01")
        self.assertEqual(first, device_ula(DEFAULT_ULA, "02:00:00:00:01:01"))
        self.assertTrue(first.startswith("fd71:7171:1:"))

    def test_pd_mode_without_prefix_only_prepares_probe(self):
        runner = Runner([{"interface": []}])
        manager = IPv6Manager({"ipv6": {"mode": "pd", "pd_timeout": 12}}, "/tmp/srunfusion-test", runner)
        plan = manager.plan([{"id": "p", "interface": "ppp10"}])
        self.assertIsNone(plan["pd"])
        self.assertEqual(plan["commands"], [])
        self.assertEqual(plan["pd_probe"]["timeout"], 12)
        self.assertIn("-P", plan["pd_probe"]["command"])
        self.assertEqual(plan["pd_probe"]["command"][plan["pd_probe"]["command"].index("-P") + 1], "0")

    def test_explicit_lan_configuration_is_opt_in_and_journaled_in_plan(self):
        runner = Runner([{"interface": [{"interface": "ppp0", "ipv6-prefix": [
            {"address": "2001:db8:300::", "mask": 56}]}]}])
        config = {"ipv6": {"mode": "pd", "configure_lan": True}}
        plan = IPv6Manager(config, "/tmp/srunfusion-test", runner).plan([{"id": "p", "interface": "ppp0"}])
        self.assertIn("lan_config_commands", plan)
        self.assertIn(["uci", "set", "dhcp.lan.ra=server"], plan["lan_config_commands"])
        self.assertIn(["/etc/init.d/odhcpd", "reload"], plan["lan_config_commands"])

    def test_privacy_addresses_are_admitted_by_prefix_and_mac(self):
        runner = Runner([{"interface": []}])
        config = {"ipv6": {"mode": "nat66", "ula_prefix": "fd71:71:71:1::/64",
                            "devices": [{"mac": "02:00:00:00:01:01", "ipv6": "fd71:71:71:1::153", "allowed": True}]}}
        plan = IPv6Manager(config, "/tmp/srunfusion-test", runner).plan([{"id": "p", "interface": "ppp0"}])
        forwarding = [command for command in plan["commands"] if "--mac-source" in command][0]
        self.assertIn("fd71:71:71:1::/64", forwarding)

    def test_callback_preserves_lease_lifetime_fields(self):
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "pd"}}, runtime, Runner())
            manager.entry_script = '/tmp/a renamed script.py'
            callback, body = manager._callback()
            self.assertFalse(callback.endswith('.py'))
            self.assertIn("'/tmp/a renamed script.py' pd-callback", body)
            path = os.path.join(runtime, 'pd-a.json')
            record_pd_event(['ppp10', 'bound'], {'SRUNFUSION_PD_STATE': path,
                'PREFIXES': '2001:db8:1::/56,100,200', 'VALID': '200', 'PREFERRED': '100'})
            with open(path) as stream:
                value = json.load(stream)
            self.assertEqual(value['valid'], '200')
            self.assertEqual(value['preferred'], '100')
            self.assertEqual(value['interface'], 'ppp10')

    def test_nat66_cleanup_is_scoped_to_srun_chains(self):
        runner = Runner([{"interface": []}])
        config = {"ipv6": {"mode": "nat66", "devices": [{"mac": "02:00:00:00:01:01", "allowed": True}]}}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", runner)
        manager.apply([{"id": "primary", "interface": "ppp0", "up": True}])
        runner.commands.clear()
        result = manager.cleanup()
        self.assertTrue(result["executed"])
        self.assertTrue(any(command[-2:] == ["-X", CHAIN] for command in runner.commands))
        self.assertFalse(any("killall" in command for command in runner.commands))

    def test_nat66_admits_only_selected_devices_and_has_drop_gate(self):
        runner = Runner([{"interface": []}])
        config = {"ipv6": {"mode": "nat66", "lan_interface": "br-lan",
                            "devices": [{"mac": "02:00:00:00:01:01", "allowed": True},
                                        {"mac": "02:00:00:00:01:02", "allowed": False}]}}
        plan = IPv6Manager(config, "/tmp/srunfusion-test", runner).plan([
            {"id": "primary", "interface": "ppp0", "up": True}])
        forwards = [command for command in plan["commands"]
                    if command[:3] == ["ip6tables", "-A", "SF_FWD6"]]
        self.assertEqual(sum("--mac-source" in command for command in forwards), 1)
        self.assertTrue(any(command[-1] == "DROP" for command in forwards))
        self.assertTrue(all("02:00:00:00:01:02" not in command for command in forwards))

    def test_pd_uses_selected_upstream_and_rejects_zero_or_expired_lifetime(self):
        dump = {"interface": [
            {"interface": "ppp10", "ipv6-prefix": [{"address": "2001:db8:10::", "mask": 56,
                                                           "valid": 3600}]},
            {"interface": "ppp11", "ipv6-prefix": [{"address": "2001:db8:11::", "mask": 56,
                                                           "valid": 3600}]},
        ]}
        runner = Runner([dump])
        config = {"ipv6": {"mode": "pd", "upstream_profile": "b"}}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", runner)
        sessions = [{"id": "a", "interface": "ppp10", "up": True},
                    {"id": "b", "interface": "ppp11", "up": True}]
        plan = manager.plan(sessions)
        self.assertEqual(plan["pd"]["prefix"], "2001:db8:11::/56")
        zero = {"interface": [{"interface": "ppp11", "ipv6-prefix": [
            {"address": "2001:db8:11::", "mask": 56, "valid": 0}]}]}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", Runner([zero]))
        self.assertIsNone(manager.plan(sessions)["pd"])

    def test_existing_lan_address_is_never_owned_or_deleted(self):
        runner = Runner([{"interface": []}, "inet6 fd71:7171:1::1/64 scope global\n"])
        config = {"ipv6": {"mode": "nat66", "lan_interface": "br-lan"}}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", runner)
        manager.apply([{"id": "primary", "interface": "ppp0", "up": True}])
        runner.commands.clear()
        manager.cleanup()
        self.assertFalse(any(command[:4] == ["ip", "-6", "addr", "del"]
                             and "br-lan" in command for command in runner.commands))

    def test_reentrant_apply_preserves_ownership_and_does_not_duplicate_rules(self):
        runner = Runner([{"interface": []}])
        config = {"ipv6": {"mode": "nat66", "devices": [
            {"mac": "02:00:00:00:01:01", "allowed": True}]}}
        manager = IPv6Manager(config, "/tmp/srunfusion-test", runner)
        sessions = [{"id": "primary", "interface": "ppp0", "up": True}]
        first = manager.apply(sessions)
        second = manager.apply(sessions)
        self.assertIn(first["state"], ("applied", "partial"))
        self.assertIn(second["state"], ("applied", "partial"))
        manager.cleanup()
        self.assertEqual(sum(command[-2:] == ["-X", CHAIN] for command in runner.commands), 1)

    def test_lan_configuration_is_cas_and_does_not_overwrite_concurrent_user_change(self):
        class UciRunner(Runner):
            def __init__(self):
                super().__init__([{"interface": [{"interface": "ppp0", "ipv6-prefix": [
                    {"address": "2001:db8:20::", "mask": 56}]}]}])
                self.values = {"dhcp.lan.ra": "relay"}
            def __call__(self, command, **kwargs):
                if command[:3] == ["uci", "-q", "get"]:
                    key = command[-1]
                    return SimpleNamespace(returncode=0, stdout=self.values.get(key, ""), stderr="")
                if command[:2] == ["uci", "set"] and command[-1].startswith("dhcp.lan.ra="):
                    self.values["dhcp.lan.ra"] = "user-changed"
                return super().__call__(command, **kwargs)
        runner = UciRunner()
        manager = IPv6Manager({"ipv6": {"mode": "pd", "configure_lan": True}},
                              "/tmp/srunfusion-test", runner)
        manager.apply([{"id": "primary", "interface": "ppp0", "up": True}])
        runner.values["dhcp.lan.ra"] = "user-changed"
        runner.commands.clear()
        manager.cleanup()
        self.assertFalse(any(command[-1].startswith("dhcp.lan.ra=relay") for command in runner.commands))

    def test_available_devices_merges_ubus_neighbors_and_dnsmasq_leases(self):
        dump = {"interface": [{"interface": "lan", "l3_device": "br-lan",
                                "neighbors": [{"mac": "02:00:00:00:01:01", "address": "fd71::1"}]}]}
        runner = Runner([dump, "123 02:00:00:00:01:01 192.168.6.20 laptop *\n"])
        manager = IPv6Manager({"ipv6": {"lan_interface": "br-lan"}}, "/tmp/srunfusion-test", runner)
        devices = manager.available_devices()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["mac"], "02:00:00:00:01:01")
        self.assertEqual(devices[0]["ipv4"], "192.168.6.20")

    def test_nat66_policy_explicitly_selects_owned_table_and_mss_is_scoped(self):
        manager = IPv6Manager({"ipv6": {"mode": "nat66"}}, "/tmp/srunfusion-test", Runner())
        commands = manager.plan([{"id": "a", "interface": "ppp10"}])["commands"]
        rule = next(command for command in commands if command[:4] == ["ip", "-6", "rule", "add"])
        self.assertEqual(rule[-2:], ["lookup", IPV6_TABLE])
        self.assertTrue(any("TCPMSS" in command and "ppp10" in command for command in commands))

    def test_callback_lifetimes_reject_zero_expired_and_wrong_interface(self):
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "pd"}}, runtime, Runner())
            path = os.path.join(runtime, "pd-a.json")
            state = {"updated": time.time(), "interface": "ppp10", "prefixes": "2001:db8:12::/56,100,200"}
            def write():
                with open(path, "w") as stream:
                    json.dump(state, stream)
            write()
            session = {"id": "a", "interface": "ppp10"}
            self.assertEqual(manager._callback_pd(session)["prefix"], "2001:db8:12::/56")
            state["prefixes"] = "2001:db8:12::/56,0,0"
            write()
            self.assertIsNone(manager._callback_pd(session))
            state["prefixes"], state["updated"] = "2001:db8:12::/56,100,200", time.time() - 201
            write()
            self.assertIsNone(manager._callback_pd(session))
            state["updated"], state["interface"] = time.time(), "ppp11"
            write()
            self.assertIsNone(manager._callback_pd(session))

    def test_long_lived_client_is_reused_and_pid_reuse_is_not_signaled(self):
        class ProcessRunner(Runner):
            def __init__(self):
                super().__init__()
                self.spawned = []
            def popen(self, command, **kwargs):
                self.spawned.append(command)
                return SimpleNamespace(pid=700)
        runner = ProcessRunner()
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "auto"}}, runtime, runner)
            manager._upstream_identity = lambda pid: (runner.spawned[-1], "123")
            first = manager.ensure_upstream({"id": "a", "interface": "ppp10"})
            second = manager.ensure_upstream({"id": "a", "interface": "ppp10"})
            self.assertEqual(first["pid"], second["pid"])
            self.assertTrue(second["reused"])
            self.assertEqual(len(runner.spawned), 1)
            manager._upstream_identity = lambda pid: (runner.spawned[-1], "999")
            with mock.patch("src.srunfusion_ipv6.os.kill") as kill:
                manager.stop_upstream("a")
            kill.assert_not_called()
            self.assertFalse(os.path.exists(os.path.join(runtime, "odhcp6c-a.json")))

    def test_reapply_does_not_forget_an_address_created_by_this_manager(self):
        class AddressRunner(Runner):
            def __init__(self):
                super().__init__()
                self.present = False
            def __call__(self, command, **kwargs):
                self.commands.append(command)
                if command[:5] == ["ip", "-6", "addr", "show", "dev"]:
                    return SimpleNamespace(returncode=0, stdout="inet6 fd71:7171:1::1/64\n" if self.present else "")
                if command[:4] == ["ip", "-6", "addr", "replace"]:
                    self.present = True
                return SimpleNamespace(returncode=0, stdout="", stderr="")
        runner = AddressRunner()
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "nat66"}}, runtime, runner)
            manager.ensure_upstream = lambda _: {"pid": 1, "state_file": "unused"}
            session = [{"id": "a", "interface": "ppp10"}]
            manager.apply(session)
            manager.apply(session)
            with open(os.path.join(runtime, "ipv6-journal.json")) as stream:
                self.assertTrue(json.load(stream)["owned"])
            runner.commands.clear()
            manager.cleanup()
            self.assertTrue(any(command[:4] == ["ip", "-6", "addr", "del"] for command in runner.commands))

    def test_lan_broadcast_does_not_replace_network_address_lists(self):
        manager = IPv6Manager({"ipv6": {"mode": "nat66", "configure_lan": True}}, "/tmp/srunfusion-test", Runner())
        commands = manager._lan_commands()
        self.assertFalse(any(any("network." in str(value) for value in command) for command in commands))

    def test_fresh_manager_can_remove_recorded_nat66_after_restart(self):
        runner = Runner()
        with tempfile.TemporaryDirectory() as runtime:
            config = {"ipv6": {"mode": "nat66"}}
            original = IPv6Manager(config, runtime, runner)
            original.ensure_upstream = lambda _: {"pid": 1, "state_file": "unused"}
            original.apply([{"id": "a", "interface": "ppp10"}])
            runner.commands.clear()
            replacement = IPv6Manager(config, runtime, runner)
            replacement.cleanup()
            self.assertIn(["ip", "-6", "rule", "del", "priority", "10660", "from", DEFAULT_ULA,
                           "lookup", IPV6_TABLE], runner.commands)
            self.assertFalse(os.path.exists(os.path.join(runtime, "ipv6-plan.json")))

    def test_cleanup_removes_owned_pd_callback_script(self):
        runner = Runner()
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "pd"}}, runtime, runner)
            callback, _ = manager._callback()
            with open(callback, "w", encoding="utf-8") as stream:
                stream.write("#!/bin/sh\n")
            manager._last_plan = {"mode": "pd", "upstream": {"interface": "ppp10"},
                                  "sessions": [{"id": "a", "interface": "ppp10"}]}
            manager.cleanup()
            self.assertFalse(os.path.exists(callback))

    def test_no_upstream_removes_owned_resources_instead_of_reporting_applied(self):
        runner = Runner()
        with tempfile.TemporaryDirectory() as runtime:
            manager = IPv6Manager({"ipv6": {"mode": "nat66"}}, runtime, runner)
            manager.ensure_upstream = lambda _: {"pid": 1, "state_file": "unused"}
            manager.apply([{"id": "a", "interface": "ppp10"}])
            runner.commands.clear()
            result = manager.apply([])
            self.assertEqual(result["state"], "waiting_upstream")
            self.assertTrue(any(command[-2:] == ["-X", CHAIN] for command in runner.commands))


if __name__ == "__main__":
    unittest.main()
