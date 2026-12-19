import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from srunfusion_wireless import (LinuxStation, StationError, WirelessManager,
                             load_wifi_runtime_config, normalize_wifi_config,
                              save_wifi_credentials, save_wifi_settings,
                              _ipv6_snapshot, _wired_ipv6_service_active)


SSID = "NCHU_Wireless"
NEAR = "02:11:22:33:44:55"
OTHER = "02:55:66:77:88:99"
DEVICE = "wlan0-sta1"
LEASE = {"ipv4": "10.86.192.10", "gateway": "10.86.192.1"}


def config(network="campus"):
    return normalize_wifi_config({
        "network": network, "interface": DEVICE, "ssid": SSID, "username": "test-account",
        "password": "test-secret.", "resource_url": "https://example.test/",
        "runtime_dir": str(Path(tempfile.gettempdir()) / "srunfusion-wifi-test"),
    })


class ManagedStation:
    def __init__(self):
        self.link = self.ap(NEAR)
        self.lease = {}
        self.acknowledged = False
        self.renewed = False
        self.calls = []
        self.scan_rows = None
        self.pin_failed = False
        self.snapshot_failed = False

    def ap(self, bssid):
        return dict(ifindex=9, ssid=SSID, bssid=bssid, freq=5200 if bssid == NEAR else 2412)

    def snapshot(self):
        if self.snapshot_failed:
            raise StationError("association_observation_pending")
        return DEVICE, self.link, self.lease if self.link else {}

    def pin_ap(self, bssid, reconnect=False, freq=None):
        self.calls.append(("pin", bssid, reconnect, freq))
        if self.pin_failed:
            raise StationError("bssid_pin_failed")

    def candidates(self):
        if self.scan_rows is not None:
            return [dict(item) for item in self.scan_rows]
        return [dict(self.ap(NEAR), signal_dbm=-38), dict(self.ap(OTHER), signal_dbm=-61)]

    def scan(self):
        self.calls.append(("scan",))

    def refresh_dhcp(self, interface, link):
        self.calls.append(("refresh", interface, link["bssid"]))
        self.renewed = True

    def dhcp_confirmed(self, interface, link, lease):
        return self.renewed and self.acknowledged

    def clear_dhcp_request(self):
        self.renewed = self.acknowledged = False

    def restore_pin(self):
        self.calls.append(("restore",))


class PortalFixture:
    def __init__(self):
        self.online_addresses = set()
        self.calls = []

    def online(self, link):
        self.calls.append(("online", link["ipv4"], link["bssid"]))
        return link["ipv4"] in self.online_addresses

    def authenticate(self, link, is_current):
        if not is_current():
            raise AssertionError("Wrong interface or lease at authentication")
        self.calls.append(("authenticate", link["ipv4"], link["bssid"]))
        self.online_addresses.add(link["ipv4"])
        return "2"

    def resource_ready(self, link):
        return True

    def logout(self, link, ac_id):
        self.calls.append(("logout", link["ipv4"], link["bssid"], ac_id))


class WirelessLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.station = ManagedStation()
        self.portal = PortalFixture()
        self.now = 0
        self.manager = WirelessManager(config(), self.station, self.portal, lambda: self.now)

    def poll(self, seconds):
        self.now = seconds
        return self.manager.poll()

    def test_dhcp_timeout_cools_old_ap_and_attempts_another_after_three_seconds(self):
        self.assertEqual(self.poll(0)["detail"], "stabilizing_association")
        self.assertEqual(self.poll(2)["detail"], "awaiting_dhcp")
        self.assertFalse(self.portal.calls)
        self.assertEqual(self.poll(20)["detail"], "dhcp_timeout")
        self.assertIn(("scan",), self.station.calls)
        self.assertEqual(self.poll(21)["detail"], "waiting_to_reconnect")
        self.assertEqual(self.poll(23)["detail"], "associating")
        self.assertIn(("pin", OTHER, True, 2412), self.station.calls)
        self.assertNotIn(("pin", NEAR, True, 5200), self.station.calls)
        self.station.link = self.station.ap(OTHER)
        self.station.lease = LEASE
        self.assertEqual(self.poll(24)["state"], "associated")
        self.assertEqual(self.poll(26)["state"], "online")
        self.assertIn(("authenticate", LEASE["ipv4"], OTHER), self.portal.calls)

    def test_first_association_pins_bssid_before_stabilization_window_ends(self):
        self.assertEqual(self.poll(0)["detail"], "stabilizing_association")
        self.assertIn(("pin", NEAR, False, None), self.station.calls)

    def test_reconnect_waits_for_scan_completion_before_selecting_cached_candidate(self):
        self.station.scan_ready = lambda: False
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.station.link = None
        self.poll(20)
        self.assertEqual(self.poll(23)["detail"], "scanning_same_ssid")
        self.assertNotIn(("pin", OTHER, True, 2412), self.station.calls)
        self.station.scan_ready = lambda: True
        self.assertEqual(self.poll(26)["detail"], "associating")
        self.assertIn(("pin", NEAR, True, 5200), self.station.calls)

    def test_invisible_previous_ap_yields_to_visible_same_ssid_candidate(self):
        self.station.lease = LEASE
        self.poll(0)
        self.assertEqual(self.poll(2)["state"], "online")
        self.poll(20)
        self.station.calls.clear()
        self.station.link = None
        self.station.scan_rows = [dict(self.station.ap(OTHER), signal_dbm=-61)]
        self.assertEqual(self.poll(30)["detail"], "waiting_to_reconnect")
        self.assertEqual(self.poll(33)["detail"], "associating")
        self.assertIn(("pin", OTHER, True, 2412), self.station.calls)
        self.assertNotIn(("pin", NEAR, True, 5200), self.station.calls)

    def test_drop_keeps_visible_ap_even_if_another_is_much_stronger(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.poll(20)
        self.station.link = None
        self.station.scan_rows = [dict(self.station.ap(NEAR), signal_dbm=-70),
                                  dict(self.station.ap(OTHER), signal_dbm=-20)]
        self.poll(30)
        self.assertEqual(self.poll(33)["detail"], "associating")
        self.assertIn(("pin", NEAR, True, 5200), self.station.calls)
        self.assertNotIn(("pin", OTHER, True, 2412), self.station.calls)

    def test_ap_change_needs_ack_even_when_netifd_renew_request_succeeded(self):
        self.station.lease = LEASE
        self.poll(0)
        self.assertEqual(self.poll(2)["state"], "online")
        self.portal.calls.clear()
        self.station.link = self.station.ap(OTHER)
        self.assertEqual(self.poll(30)["state"], "associated")
        for seconds in (32, 33, 36):
            self.assertEqual(self.poll(seconds)["detail"], "awaiting_fresh_dhcp")
        self.assertEqual(self.station.calls.count(("refresh", DEVICE, OTHER)), 1)
        self.assertFalse(self.portal.calls)
        self.station.acknowledged = True
        self.assertEqual(self.poll(37)["state"], "online")
        self.assertEqual(self.portal.calls, [("online", LEASE["ipv4"], OTHER)])

    def test_same_bssid_reattach_requires_fresh_lease_without_waiting_for_reconnect(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.portal.calls.clear()
        self.station.link = None
        self.poll(20)
        self.station.link = self.station.ap(NEAR)
        self.assertEqual(self.poll(21)["detail"], "stabilizing_association")
        self.assertEqual(self.poll(23)["detail"], "awaiting_fresh_dhcp")
        self.assertIn(("refresh", DEVICE, NEAR), self.station.calls)
        self.assertNotIn(("pin", NEAR, True, 5200), self.station.calls)
        self.assertFalse(self.portal.calls)
        self.station.acknowledged = True
        self.assertEqual(self.poll(24)["state"], "online")

    def test_one_uncertain_snapshot_does_not_restart_portal_or_dhcp(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.portal.calls.clear()
        self.station.snapshot_failed = True
        status = self.poll(20)
        self.assertEqual((status["state"], status["detail"]),
                         ("online", "association_observation_pending"))
        self.station.snapshot_failed = False
        status = self.poll(21)
        self.assertEqual((status["state"], status["detail"]), ("online", "authenticated"))
        self.assertFalse(self.portal.calls)
        self.assertEqual(self.station.calls, [("pin", NEAR, False, None)])

    def test_stable_authenticated_link_remains_pinned_until_stopped(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        for seconds in (20, 21, 60, 120):
            self.assertEqual(self.poll(seconds)["state"], "online")
        self.assertEqual(self.station.calls, [("pin", NEAR, False, None)])
        self.manager.stop()
        self.assertIn(("restore",), self.station.calls)

    def test_failed_pin_does_not_report_a_working_connection_as_lost(self):
        self.station.lease = LEASE
        self.station.pin_failed = True
        self.poll(0)
        self.poll(2)
        status = self.poll(20)
        self.assertEqual((status["state"], status["detail"]), ("online", "bssid_pin_failed"))
        self.assertEqual(self.station.calls, [("pin", NEAR, False, None), ("pin", NEAR, False, None)])

    def test_new_kernel_lease_after_observed_removal_allows_portal(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.portal.calls.clear()
        self.station.link = self.station.ap(OTHER)
        self.poll(30)
        for seconds in (32, 33, 36):
            self.assertEqual(self.poll(seconds)["detail"], "awaiting_fresh_dhcp")
        self.assertFalse(self.portal.calls)
        self.assertEqual(self.station.calls.count(("refresh", DEVICE, OTHER)), 1)
        self.station.lease = {}
        self.assertEqual(self.poll(37)["detail"], "awaiting_dhcp")
        self.station.lease = LEASE
        self.assertEqual(self.poll(38)["state"], "online")

    def test_stop_logs_out_only_login_owned_by_matching_association(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        status = self.manager.stop()
        self.assertEqual(status["state"], "stopped")
        self.assertEqual(status["ipv4"], "")
        self.assertEqual(self.portal.calls[-1], ("logout", LEASE["ipv4"], NEAR, "2"))
        self.assertEqual(self.station.calls[-1], ("restore",))

    def test_stop_preserves_authentication_already_online_on_start(self):
        self.station.lease = LEASE
        self.portal.online_addresses.add(LEASE["ipv4"])
        self.poll(0)
        self.assertEqual(self.poll(2)["state"], "online")
        self.assertEqual(self.manager.stop()["state"], "stopped")
        self.assertEqual(self.portal.calls, [("online", LEASE["ipv4"], NEAR)])

    def test_failed_scan_is_retried_only_after_fixed_reconnect_delay(self):
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.station.link = None
        self.station.calls.clear()

        def fail_scan():
            self.station.calls.append(("scan-failed",))
            raise StationError("scan_unavailable")

        self.station.scan = fail_scan
        self.assertEqual(self.poll(20)["detail"], "waiting_to_reconnect")
        self.assertEqual(self.station.calls, [("scan-failed",)])
        self.assertEqual(self.poll(21)["detail"], "waiting_to_reconnect")
        self.assertEqual(self.poll(22)["detail"], "waiting_to_reconnect")
        self.assertEqual(self.poll(22.9)["detail"], "waiting_to_reconnect")
        self.assertEqual(self.poll(23)["detail"], "scan_unavailable")
        self.assertEqual(self.station.calls, [("scan-failed",), ("scan-failed",)])

    def test_disabled_reconnect_does_not_scan_or_associate_after_loss(self):
        self.manager = WirelessManager(
            dict(config(), reconnect_enabled=False),
            self.station,
            self.portal,
            lambda: self.now,
        )
        self.station.lease = LEASE
        self.poll(0)
        self.poll(2)
        self.station.calls.clear()
        self.station.link = None

        status = self.poll(20)

        self.assertEqual(status["detail"], "reconnect_disabled")
        self.assertEqual(self.station.calls, [])

    def test_status_exposes_wireless_ipv6_address_and_default_route(self):
        self.station.ipv6_status = _ipv6_snapshot({
            "ipv6-address": [
                {"address": "fe80::1234", "mask": 64},
                {"address": "2001:db8:1234::10", "mask": 64},
            ],
            "ipv6-prefix": [{"address": "2001:db8:1234::", "mask": 56}],
            "route6": [{"target": "::", "mask": 0, "nexthop": "fe80::1"}],
        })
        status = self.manager.status()
        self.assertEqual(status["ipv6"], "2001:db8:1234::10")
        self.assertEqual(status["ipv6_state"], "ready")
        self.assertTrue(status["ipv6_default_route"])
        self.assertEqual(status["ipv6_gateway"], "fe80::1")
        self.assertEqual(status["ipv6_prefixes"], ["2001:db8:1234::/56"])

    def test_ipv6_status_does_not_claim_ready_without_default_route(self):
        state = _ipv6_snapshot({
            "ipv6-address": [{"address": "2001:db8::10", "mask": 64}],
            "route6": [],
        })
        self.assertEqual(state["ipv6_state"], "address_only")
        self.assertFalse(state["ipv6_default_route"])

    def test_wired_ipv6_owner_requires_live_service_and_session(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "status.json"
            path.write_text(json.dumps({
                "state": "online",
                "sessions": [{"id": "primary", "up": True}],
            }), encoding="utf-8")
            self.assertTrue(_wired_ipv6_service_active(str(path)))
            path.write_text(json.dumps({
                "state": "degraded",
                "sessions": [{"id": "primary", "up": False}],
            }), encoding="utf-8")
            self.assertFalse(_wired_ipv6_service_active(str(path)))


class WirelessCredentialReferenceTest(unittest.TestCase):
    def _base(self, source="independent"):
        value = {
            "network": "campus",
            "interface": DEVICE,
            "ssid": SSID,
            "portal_url": "http://10.1.88.4",
            "runtime_dir": str(Path(tempfile.gettempdir()) / "srunfusion-wifi-credential-test"),
            "credential_source": source,
        }
        if source == "pppoe_profile":
            value["credential_profile"] = "primary"
        else:
            value.update(username="wireless-user", password="wireless-secret.")
        return value

    def test_pppoe_profile_reference_resolves_without_writing_duplicate_credentials(self):
        with tempfile.TemporaryDirectory() as local:
            wifi_path = Path(local) / "wifi.json"
            pppoe_path = Path(local) / "config.json"
            pppoe_path.write_text(json.dumps({
                "version": "7.1",
                "physical_interface": "eth0",
                "profiles": [{
                    "id": "primary", "unit": 10, "username": "wired-user",
                    "password": "wired-secret.", "enabled": True,
                }],
            }), encoding="utf-8")
            save_wifi_settings(wifi_path, self._base("pppoe_profile"))
            stored = json.loads(wifi_path.read_text(encoding="utf-8"))
            self.assertEqual(stored["credential_source"], "pppoe_profile")
            self.assertEqual(stored["credential_profile"], "primary")
            self.assertEqual(stored["username"], "")
            self.assertEqual(stored["password"], "")
            resolved = load_wifi_runtime_config(wifi_path, pppoe_path)
            self.assertEqual(resolved["username"], "wired-user")
            self.assertEqual(resolved["password"], "wired-secret.")

    def test_pppoe_profile_reference_rejects_missing_or_disabled_profile(self):
        with tempfile.TemporaryDirectory() as local:
            wifi_path = Path(local) / "wifi.json"
            pppoe_path = Path(local) / "config.json"
            save_wifi_settings(wifi_path, self._base("pppoe_profile"))
            pppoe_path.write_text(json.dumps({
                "version": "7.1",
                "physical_interface": "eth0",
                "profiles": [{
                    "id": "primary", "unit": 10, "username": "wired-user",
                    "password": "wired-secret.", "enabled": False,
                }],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "未启用"):
                load_wifi_runtime_config(wifi_path, pppoe_path)
            pppoe_path.write_text(json.dumps({
                "version": "7.1", "physical_interface": "eth0", "profiles": [],
            }), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "不存在"):
                load_wifi_runtime_config(wifi_path, pppoe_path)

    def test_legacy_wireless_config_defaults_to_independent_credentials(self):
        config = normalize_wifi_config(self._base("independent"))
        self.assertEqual(config["credential_source"], "independent")
        self.assertEqual(config["credential_profile"], "")

    def test_credential_save_merges_form_and_keeps_existing_secret_when_blank(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            save_wifi_settings(path, self._base("independent"))
            save_wifi_credentials(path, {
                "credential_source": "independent",
                "username": "updated-user",
                "password": "",
            })
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["username"], "updated-user")
            self.assertEqual(saved["password"], "wireless-secret.")
            self.assertEqual(saved["ssid"], SSID)

    def test_credential_save_reference_clears_duplicate_secret(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            save_wifi_settings(path, self._base("independent"))
            save_wifi_credentials(path, {
                "credential_source": "pppoe_profile",
                "credential_profile": "primary",
            })
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["credential_source"], "pppoe_profile")
            self.assertEqual(saved["credential_profile"], "primary")
            self.assertEqual(saved["username"], "")
            self.assertEqual(saved["password"], "")


class StationCommandFixture:
    def __init__(self):
        self.commands = []
        self.phy_devices = [DEVICE]
        self.profile = "0"
        self.pin = "any"
        self.lease_bound = True
        self.netifd_device = DEVICE
        self.scan_results = "bssid / frequency / signal / flags / ssid\nold\n"

    def run(self, args):
        self.commands.append(args)
        if args[:2] == ["iw", "dev"]:
            if args[-1] == "info":
                return f"Interface {DEVICE}\n\ttype managed\n"
            if args[-1] == "link":
                return f"Connected to {NEAR} (on {DEVICE})\n\tSSID: {SSID}\n\tfreq: 5200"
            return "phy#1\n" + "".join("\tInterface " + name + "\n" for name in self.phy_devices)
        if args[:2] == ["ubus", "call"]:
            if args[2] == "network.wireless":
                return json.dumps({"radio1": {"interfaces": [{
                    "ifname": DEVICE, "config": {"network": ["campus"], "mode": "sta", "ssid": SSID},
                }]}})
            if args[3] == "renew":
                return ""
            if args[3] != "status":
                raise AssertionError("Unexpected netifd lifecycle mutation")
            return json.dumps({
                "proto": "dhcp", "up": self.lease_bound, "l3_device": self.netifd_device,
                "ipv4-address": [{"address": LEASE["ipv4"]}] if self.lease_bound else [],
                "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": LEASE["gateway"]}],
            })
        if args[:3] == ["wpa_cli", "-i", DEVICE]:
            if args[3:5] != ["-p", "/var/run/wpa_supplicant-" + DEVICE]:
                raise StationError("failed_wpa_cli")
            command = args[5:]
            if command == ["ping"]:
                return "PONG\n"
            if command == ["list_networks"]:
                return f"network id / ssid / bssid / flags\n{self.profile}\t{SSID}\t{self.pin}\t[CURRENT]\n"
            if command == ["status"]:
                return f"wpa_state=COMPLETED\nid={self.profile}\nbssid={NEAR}\n"
            if command == ["scan_results"]:
                return self.scan_results
            if command in (["scan"], ["scan", "freq=5765"]):
                return "OK\n"
            if command == ["reassociate"]:
                return "OK\n"
            if command[:2] == ["bssid", self.profile]:
                self.pin = "any" if command[-1] == "00:00:00:00:00:00" else command[-1]
                return "OK\n"
        raise AssertionError(f"Unexpected command {args}")


class LinuxStationTest(unittest.TestCase):
    def setUp(self):
        self.fixture = StationCommandFixture()
        runtime = tempfile.TemporaryDirectory()
        self.addCleanup(runtime.cleanup)
        self.dhcp_runtime = Path(runtime.name)
        self.sys_class = self.dhcp_runtime / "sys-class-net"
        self.station = LinuxStation(config(), self.fixture.run, ifindex=lambda name: 9,
                                    dhcp_runtime=runtime.name, sys_class=self.sys_class)

    def configure_qsdk_parent(self, declared_parent="wifi0", parent_type="801",
                              parent_has_parent=False):
        sta = self.sys_class / DEVICE
        sta.mkdir(parents=True, exist_ok=True)
        (sta / "parent").write_text(declared_parent + "\n", encoding="ascii")
        parent = self.sys_class / "wifi0"
        parent.mkdir(exist_ok=True)
        (parent / "type").write_text(parent_type + "\n", encoding="ascii")
        parent_marker = parent / "parent"
        if parent_has_parent:
            parent_marker.write_text("wifi1\n", encoding="ascii")
        else:
            parent_marker.unlink(missing_ok=True)
        self.fixture.phy_devices = [DEVICE, "wifi0"]

    def test_openwrt_control_directory_and_cancel_restores_original_pin(self):
        interface, link, lease = self.station.snapshot()
        self.assertEqual((interface, link["bssid"], lease), (DEVICE, NEAR, LEASE))
        self.station.pin_ap(NEAR)
        self.assertEqual(self.fixture.pin, NEAR)
        self.station.restore_pin()
        self.assertEqual(self.fixture.pin, "any")

    def test_refuses_any_radio_with_existing_ap(self):
        self.fixture.phy_devices.append("existing-ap")
        with self.assertRaisesRegex(StationError, "radio_shared_with_other_interface"):
            self.station.snapshot()
        self.assertFalse(any(command[0] == "wpa_cli" for command in self.fixture.commands))

    def test_qsdk_parent_can_accompany_a_dedicated_station(self):
        self.configure_qsdk_parent()
        interface, link, lease = self.station.snapshot()
        self.assertEqual((interface, link["bssid"], lease), (DEVICE, NEAR, LEASE))

        self.fixture.phy_devices.append("existing-ap")
        with self.assertRaisesRegex(StationError, "radio_shared_with_other_interface"):
            self.station.pin_ap(NEAR, reconnect=True)
        self.assertFalse(any("reassociate" in command for command in self.fixture.commands))

    def test_refuses_unproven_qsdk_parent(self):
        for args in ({"declared_parent": "wifi2"}, {"parent_type": "1"},
                     {"parent_has_parent": True}):
            with self.subTest(args=args):
                self.configure_qsdk_parent(**args)
                with self.assertRaisesRegex(StationError, "radio_shared_with_other_interface"):
                    self.station.snapshot()
        self.assertFalse(any(command[0] == "wpa_cli" for command in self.fixture.commands))

    def test_no_reassociation_on_a_radio_that_gained_an_ap(self):
        self.station.snapshot()
        self.station.pin_ap(NEAR)
        self.fixture.phy_devices.append("existing-ap")
        before = len(self.fixture.commands)
        with self.assertRaisesRegex(StationError, "radio_shared_with_other_interface"):
            self.station.pin_ap(NEAR, reconnect=True)
        self.assertFalse(any("reassociate" in command for command in self.fixture.commands[before:]))

    def test_only_renew_dedicated_netifd_interface_and_require_matching_ack(self):
        interface, link, lease = self.station.snapshot()
        self.station.refresh_dhcp(interface, link)
        mutations = [command[-1] for command in self.fixture.commands
                     if command[:3] == ["ubus", "call", "network.interface.campus"]
                     and command[-1] != "status"]
        self.assertEqual(mutations, ["renew"])
        self.assertFalse(self.station.dhcp_confirmed(interface, link, lease))
        request = self.dhcp_runtime / 'campus.request'
        fields = request.read_text(encoding='ascii').split()
        self.assertEqual(fields[1:], [DEVICE, '9', NEAR])
        ack = self.dhcp_runtime / 'campus.lease'
        for rejected in (["stale", *fields[1:], LEASE['ipv4']],
                         [*fields[:3], OTHER, LEASE['ipv4']],
                         [*fields, '10.86.192.100']):
            ack.write_text(' '.join(rejected), encoding='ascii')
            self.assertFalse(self.station.dhcp_confirmed(interface, link, lease))
        ack.write_text(' '.join([*fields, LEASE['ipv4']]), encoding='ascii')
        self.assertTrue(self.station.dhcp_confirmed(interface, link, lease))
        self.station.clear_dhcp_request()
        self.assertFalse(request.exists())
        self.assertFalse(ack.exists())
        self.fixture.netifd_device = "br-lan"
        with self.assertRaisesRegex(StationError, "dedicated_dhcp_interface_changed"):
            self.station.refresh_dhcp(interface, link)

    def test_profile_reload_does_not_restore_pin_over_external_configuration(self):
        self.station.snapshot()
        self.station.pin_ap(NEAR)
        self.fixture.profile = "9"
        self.fixture.pin = OTHER
        self.station.restore_pin()
        self.assertEqual(self.fixture.pin, OTHER)

    def test_same_profile_reload_reapplies_our_pin(self):
        self.station.snapshot()
        self.station.pin_ap(NEAR)
        self.fixture.pin = "any"
        self.station.pin_ap(NEAR)
        self.assertEqual(self.fixture.pin, NEAR)

    def test_snapshot_reapplies_sticky_pin_after_profile_reload(self):
        self.station.snapshot()
        self.station.pin_ap(NEAR)
        self.fixture.pin = "any"
        self.station.snapshot()
        self.assertEqual(self.fixture.pin, NEAR)

    def test_cross_channel_reconnect_requests_candidate_frequency(self):
        self.station.snapshot()
        self.station.pin_ap(OTHER, reconnect=True, freq=5765)
        self.assertIn(
            ["wpa_cli", "-i", DEVICE, "-p", "/var/run/wpa_supplicant-" + DEVICE,
             "scan", "freq=5765"],
            self.fixture.commands,
        )
        self.assertIn(
            ["wpa_cli", "-i", DEVICE, "-p", "/var/run/wpa_supplicant-" + DEVICE,
             "reassociate"],
            self.fixture.commands,
        )

    def test_scan_waits_for_new_scan_results_instead_of_accepting_cache(self):
        self.station.snapshot()
        self.station.scan()
        self.assertFalse(self.station.scan_ready())
        self.fixture.scan_results = "bssid / frequency / signal / flags / ssid\nnew\n"
        self.assertTrue(self.station.scan_ready())

    def test_configured_bssid_is_never_replaced_or_cleared(self):
        self.fixture.pin = NEAR
        self.station.snapshot()
        with self.assertRaisesRegex(StationError, "station_has_fixed_bssid"):
            self.station.pin_ap(OTHER)
        self.station.restore_pin()
        self.assertEqual(self.fixture.pin, NEAR)

    def test_pin_ap_sets_bssid_before_scan_waits_scanning_and_skips_completed_reassociate(self):
        pauses = []
        status_seq = iter([
            f"wpa_state=SCANNING\nid=0\nbssid={NEAR}\n",
            f"wpa_state=COMPLETED\nid=0\nbssid={OTHER}\n",
            f"wpa_state=COMPLETED\nid=0\nbssid={OTHER}\n",
        ])
        base_run = self.fixture.run

        def wrapped_run(args):
            if len(args) >= 6 and args[5:] == ["status"] and self.station.pin == OTHER:
                self.fixture.commands.append(args)
                return next(status_seq)
            return base_run(args)

        self.station.run = wrapped_run
        self.station.pause = pauses.append
        self.station.snapshot()
        self.fixture.commands.clear()
        self.station.pin_ap(OTHER, reconnect=True, freq=5765)

        wpa_cmds = [cmd[5:] for cmd in self.fixture.commands if cmd[:2] == ["wpa_cli", "-i"]]
        bssid_idx = wpa_cmds.index(["bssid", "0", OTHER])
        scan_idx = wpa_cmds.index(["scan", "freq=5765"])
        self.assertLess(bssid_idx, scan_idx)
        self.assertEqual(pauses, [0.25])
        self.assertNotIn(["reassociate"], wpa_cmds)


class FakeProcess:
    def __init__(self, command):
        self.command = command
        self.terminated = False
        self.killed = False

    def poll(self):
        return None if not self.terminated and not self.killed else 0

    def terminate(self):
        self.terminated = True

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return 0


class PlainLinuxFixture:
    def __init__(self):
        self.commands = []
        self.processes = []
        self.supplicant_started = False
        self.external_control = False
        self.lease = False

    def run(self, args):
        self.commands.append(args)
        if args[:2] == ["iw", "dev"]:
            if args[-1] == "info":
                return f"Interface {DEVICE}\n\ttype managed\n"
            if args[-1] == "link":
                return (
                    f"Connected to {NEAR} (on {DEVICE})\n"
                    f"\tSSID: {SSID}\n\tfreq: 5200\n"
                )
            return f"phy#1\n\tInterface {DEVICE}\n"
        if args[:4] == ["ip", "link", "show", "dev"]:
            return f"2: {DEVICE}: <BROADCAST,MULTICAST>\n"
        if args[:4] == ["ip", "link", "set", "dev"]:
            return ""
        if args[:5] == ["ip", "-4", "-o", "addr", "show"]:
            if self.lease:
                return f"2: {DEVICE}    inet 10.86.192.10/24 scope global dynamic\n"
            return ""
        if args[:5] == ["ip", "-4", "route", "show", "table"]:
            return "default via 10.86.192.1 dev " + DEVICE + "\n" if self.lease else ""
        if args[:3] == ["wpa_cli", "-i", DEVICE]:
            with_control = "-p" in args
            if not with_control or not (self.supplicant_started or self.external_control):
                raise StationError("failed_wpa_cli")
            command = args[args.index("-p") + 2:]
            if command == ["ping"]:
                return "PONG\n"
            if command == ["list_networks"]:
                return f"network id / ssid / bssid / flags\n0\t{SSID}\tany\t[CURRENT]\n"
            if command == ["status"]:
                return f"wpa_state=COMPLETED\nid=0\nbssid={NEAR}\n"
            if command == ["scan"]:
                return "OK\n"
            if command[:2] == ["bssid", "0"]:
                return "OK\n"
        if args[:2] == ["dhclient", "-r"]:
            return ""
        if args[:5] == ["ip", "-4", "addr", "flush", "dev"]:
            return ""
        raise AssertionError(f"Unexpected command {args}")

    def popen(self, command, **_kwargs):
        process = FakeProcess(command)
        self.processes.append(process)
        if command and command[0] == "wpa_supplicant":
            self.supplicant_started = True
        return process


class PlainLinuxStationTest(unittest.TestCase):
    def test_starts_own_supplicant_and_dhcp_once_then_cleans_only_owned_state(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = PlainLinuxFixture()
            settings = config(network="")
            settings["runtime_dir"] = directory
            station = LinuxStation(
                settings,
                fixture.run,
                ifindex=lambda _name: 9,
                popen=fixture.popen,
                which=lambda name: "/usr/bin/udhcpc" if name == "udhcpc" else None,
                monotonic=lambda: 1,
            )
            interface, link, lease = station.snapshot()
            self.assertEqual((interface, link["bssid"], lease), (DEVICE, NEAR, {}))
            self.assertEqual([process.command[0] for process in fixture.processes],
                             ["wpa_supplicant", "udhcpc"])
            fixture.lease = True
            _, _, lease = station.snapshot()
            self.assertEqual(lease["ipv4"], LEASE["ipv4"])
            self.assertEqual([process.command[0] for process in fixture.processes],
                             ["wpa_supplicant", "udhcpc"])
            station.stop()
            self.assertTrue(all(process.terminated for process in fixture.processes))
            self.assertIn(["ip", "-4", "addr", "flush", "dev", DEVICE, "scope", "global"],
                          fixture.commands)
            self.assertIn(["ip", "link", "set", "dev", DEVICE, "down"], fixture.commands)
            self.assertFalse(Path(directory, DEVICE).exists())

    def test_external_supplicant_is_reused_and_never_terminated_or_flushed(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = PlainLinuxFixture()
            fixture.external_control = True
            fixture.lease = True
            settings = config(network="")
            settings["runtime_dir"] = directory
            station = LinuxStation(
                settings,
                fixture.run,
                ifindex=lambda _name: 9,
                popen=fixture.popen,
                which=lambda _name: "/usr/bin/udhcpc",
                monotonic=lambda: 1,
            )
            station.snapshot()
            station.stop()
            self.assertEqual(fixture.processes, [])
            self.assertFalse(any(command[:4] == ["ip", "-4", "addr", "flush"]
                                 for command in fixture.commands))

    def test_openwrt_control_probe_accepts_standard_nested_socket_directory(self):
        calls = []

        def run(args):
            calls.append(args)
            if args == [
                "wpa_cli", "-i", DEVICE, "-p",
                "/var/run/wpa_supplicant/" + DEVICE, "ping",
            ]:
                return "PONG\n"
            raise StationError("failed_wpa_cli")

        station = LinuxStation(config(), run, ifindex=lambda _name: 9)
        station.interface = DEVICE
        station._find_control()
        self.assertEqual(station.control_dir, "/var/run/wpa_supplicant/" + DEVICE)
        self.assertEqual(calls, [[
            "wpa_cli", "-i", DEVICE, "-p",
            "/var/run/wpa_supplicant/" + DEVICE, "ping",
        ]])

    def test_wireless_ipv6_bridge_caches_signature_and_respects_wired_owner(self):
        from srunfusion_wireless import WirelessIPv6Bridge

        with tempfile.TemporaryDirectory() as local:
            owner = Path(local) / "ipv6-owner.json"
            owner.write_text(json.dumps({"owner": "wired"}), encoding="utf-8")
            pppoe_status = Path(local) / "pppoe-status.json"
            pppoe_status.write_text(json.dumps({
                "state": "online",
                "sessions": [{"id": "primary", "up": True}],
            }), encoding="utf-8")
            calls = []

            class StubBridge:
                def apply(self, sessions, **kwargs):
                    calls.append(("apply", sessions, kwargs))
                    return {"active": True, "mode": "relay"}

                def stop_upstream(self, *_args):
                    calls.append(("stop_upstream", _args))

                def cleanup(self):
                    calls.append(("cleanup", None))

            now = [100.0]
            bridge = WirelessIPv6Bridge(
                {"ipv6": {"mode": "auto"}},
                local,
                pppoe_status=str(pppoe_status),
                clock=lambda: now[0],
            )
            bridge.manager = StubBridge()
            online_status = {
                "state": "online",
                "ipv6_state": "ready",
                "interface": DEVICE,
                "ipv6": "2001:db8::10",
                "ipv6_gateway": "fe80::1",
                "ipv6_default_route": True,
            }
            bridge.update(online_status)
            self.assertEqual(calls, [])

            owner.unlink()
            pppoe_status.write_text(json.dumps({"state": "stopped", "sessions": []}), encoding="utf-8")
            bridge.update(online_status)
            bridge.update(online_status)
            self.assertEqual(len([c for c in calls if c[0] == "apply"]), 1)

            owner.write_text(json.dumps({"owner": "wired"}), encoding="utf-8")
            pppoe_status.write_text(json.dumps({"state": "online", "sessions": [{"id": "primary", "up": True}]}), encoding="utf-8")
            bridge.stop()
            self.assertFalse(any(c[0] == "cleanup" for c in calls))

    def test_recover_resets_scan_requested_at_on_timeout(self):
        import types

        station = ManagedStation()
        mgr = WirelessManager(config(), station, PortalFixture(), lambda: 100.0)
        mgr.session = types.SimpleNamespace(
            reconnect_delay=3.0,
            mark_attempt=lambda *_args: None,
            reconnect_due=lambda _now: False,
            blocked_bssids=lambda _now: set(),
        )
        mgr.attempt = (NEAR, 50.0)
        mgr.scan_requested_at = 10.0
        mgr._recover(100.0)
        self.assertIsNone(mgr.scan_requested_at)

    def test_udhcpc_omits_quit_preserves_other_default_and_accepts_non_dynamic_addr(self):
        with tempfile.TemporaryDirectory() as directory:
            fixture = PlainLinuxFixture()

            def run_non_dynamic(args):
                if args[:5] == ["ip", "-4", "-o", "addr", "show"]:
                    if "dynamic" in args:
                        return ""
                    return f"2: {DEVICE}    inet 10.86.192.10/24 scope global {DEVICE}\n" if fixture.lease else ""
                return fixture.run(args)

            settings = config(network="")
            settings["runtime_dir"] = directory
            station = LinuxStation(
                settings,
                run_non_dynamic,
                ifindex=lambda _name: 9,
                popen=fixture.popen,
                which=lambda name: "/usr/bin/udhcpc" if name == "udhcpc" else None,
                monotonic=lambda: 1,
            )
            station.snapshot()
            udhcpc_procs = [p for p in fixture.processes if p.command and p.command[0] == "udhcpc"]
            self.assertEqual(len(udhcpc_procs), 1)
            self.assertNotIn("-q", udhcpc_procs[0].command)
            script_text = Path(directory, DEVICE, "udhcpc.script").read_text(encoding="utf-8")
            self.assertIn("other_default=$(ip -4 route show default", script_text)
            self.assertIn("ip -4 route replace default via", script_text)
            fixture.lease = True
            _, _, lease = station.snapshot()
            self.assertEqual(lease["ipv4"], LEASE["ipv4"])
            station.stop()

    def test_openwrt_managed_device_falls_back_to_uci_when_ubus_wireless_empty(self):
        calls = []

        def run(args):
            calls.append(args)
            if args == ["ubus", "call", "network.interface.campus", "status"]:
                return json.dumps({
                    "proto": "dhcp", "up": True, "l3_device": DEVICE,
                    "ipv4-address": [{"address": LEASE["ipv4"]}],
                    "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": LEASE["gateway"]}],
                })
            if args == ["ubus", "call", "network.wireless", "status"]:
                return "{}"
            if args == ["uci", "show", "wireless"]:
                return (
                    f"wireless.sta0=wifi-iface\n"
                    f"wireless.sta0.device='wifi0'\n"
                    f"wireless.sta0.mode='sta'\n"
                    f"wireless.sta0.ssid='{SSID}'\n"
                    f"wireless.sta0.network='campus'\n"
                    f"wireless.sta0.ifname='{DEVICE}'\n"
                )
            raise AssertionError(f"Unexpected command {args}")

        station = LinuxStation(config("campus"), run, ifindex=lambda _name: 9)
        iface, net = station._managed_device()
        self.assertEqual(iface, DEVICE)
        self.assertEqual(net["l3_device"], DEVICE)
        self.assertIn(["uci", "show", "wireless"], calls)

    def test_probe_wifi_capabilities_and_reject_unsupported_channel(self):
        from srunfusion_wireless import probe_wifi_capabilities

        def fake_run(args):
            if args == ["iw", "dev"]:
                return (
                    "phy#0\n"
                    "\tInterface wifi0\n"
                    "\t\ttype AP\n"
                    "phy#1\n"
                    "\tInterface wlan1\n"
                    "\t\ttype managed\n"
                )
            if args == ["iw", "phy", "phy0", "info"]:
                return "\t\t\t* 5765 MHz [153] (30.0 dBm)\n\t\t\t* 5500 MHz [100] (disabled)\n"
            if args == ["iw", "phy", "phy1", "info"]:
                return "\t\t\t* 2412 MHz [1] (20.0 dBm)\n\t\t\t* 2437 MHz [6] (20.0 dBm)\n"
            raise AssertionError(f"Unexpected cmd {args}")

        caps = probe_wifi_capabilities(fake_run)
        self.assertEqual(caps["interfaces"]["wifi0"]["channels"], [153])
        self.assertEqual(caps["interfaces"]["wlan1"]["channels"], [1, 6])

        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            base = {
                "network": "", "interface": "wlan1", "ssid": SSID,
                "username": "u", "password": "p", "preferred_channel": "153",
            }
            with self.assertRaisesRegex(ValueError, "不支持指定信道 153"):
                save_wifi_settings(path, base, probe=lambda: caps)
            base["preferred_channel"] = "6"
            save_wifi_settings(path, base, probe=lambda: caps)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["preferred_channel"], "6")
            self.assertEqual(saved["resource_url"], "http://web.nchu.edu.cn/")

    def test_select_default_wifi_interface_prefers_scannable_then_24ghz(self):
        from srunfusion_wireless import select_default_wifi_interface

        # Case 1: Both 2.4G and 5G can scan SSID (even if 5G has stronger RSSI) -> 2.4G wins
        cands = [
            {"name": "wlan5g", "band": "5 GHz", "can_scan_ssid": True, "signal_dbm": -50, "network": "w5"},
            {"name": "wlan2g", "band": "2.4 GHz", "can_scan_ssid": True, "signal_dbm": -68, "network": "w2"},
            {"name": "wlan6g", "band": "6 GHz", "can_scan_ssid": True, "signal_dbm": -45, "network": "w6"},
        ]
        self.assertEqual(select_default_wifi_interface(cands)["name"], "wlan2g")

        # Case 2: Only 5G can scan SSID -> scannable 5G beats unscannable 2.4G
        cands2 = [
            {"name": "wlan2g", "band": "2.4 GHz", "can_scan_ssid": False, "signal_dbm": None, "network": "w2"},
            {"name": "wlan5g", "band": "5 GHz", "can_scan_ssid": True, "signal_dbm": -74, "network": "w5"},
        ]
        self.assertEqual(select_default_wifi_interface(cands2)["name"], "wlan5g")

        # Case 3: Neither has scan cache -> falls back to 2.4G over 5G/6G
        cands3 = [
            {"name": "wlan5g", "band": "5 GHz", "can_scan_ssid": False, "network": "w5"},
            {"name": "wlan2g", "band": "2.4 GHz", "can_scan_ssid": False, "network": "w2"},
        ]
        self.assertEqual(select_default_wifi_interface(cands3)["name"], "wlan2g")

        # Case 4: save_wifi_settings with interface='auto' resolves interface & network
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            save_wifi_settings(
                path,
                {"network": "", "interface": "auto", "ssid": SSID, "username": "u", "password": "p"},
                selector=lambda: {"name": "wlan2g", "network": "campus_2g"},
            )
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["interface"], "wlan2g")
            self.assertEqual(saved["network"], "campus_2g")

    def test_netifd_passive_fallback_without_wpa_cli_and_shared_radio_opt_in(self):
        def fake_run(argv):
            if argv[0] == "wpa_cli":
                raise StationError("missing_wpa_cli")
            joined = " ".join(argv)
            if joined == "ubus call network.interface.srun_wifi status":
                return json.dumps({
                    "up": True, "proto": "dhcp", "device": "wlan0", "l3_device": "wlan0",
                    "ipv4-address": [{"address": "10.86.192.70", "mask": 20}],
                    "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "10.86.192.1"}],
                })
            if joined == "ubus call network.wireless status":
                return json.dumps({
                    "radio0": {"interfaces": [{"ifname": "wlan0", "config": {
                        "mode": "sta", "ssid": SSID, "network": ["srun_wifi"],
                    }}]}
                })
            if joined == "iw dev":
                return "phy#0\n\tInterface wlan0-ap\n\t\ttype AP\n\tInterface wlan0\n\t\ttype managed\n"
            if joined == "iw dev wlan0 info":
                return "Interface wlan0\n\ttype managed\n"
            if joined == "iw dev wlan0 link":
                return "Connected to 62:82:3d:6e:83:d7 (on wlan0)\n\tSSID: NCHU_Wireless\n\tfreq: 5765\n\tsignal: -75 dBm\n"
            raise StationError("unexpected_" + argv[0])

        cfg = normalize_wifi_config({
            "interface": "wlan0", "network": "srun_wifi", "ssid": SSID,
            "username": "u", "password": "p",
            "allow_shared_radio": True, "ipv6_enabled": False,
        })
        st = LinuxStation(cfg, run=fake_run, ifindex=lambda _: 7)
        st.wpa_ctrl = lambda ctrl_dir, iface, args: (_ for _ in ()).throw(StationError("wpa_control_unavailable"))
        iface, link, lease = st.snapshot()
        self.assertTrue(st.passive_control)
        self.assertEqual(iface, "wlan0")
        self.assertEqual(link["bssid"], "62:82:3d:6e:83:d7")
        self.assertEqual(lease["ipv4"], "10.86.192.70")
        self.assertEqual(lease["gateway"], "10.86.192.1")

    def test_prepare_wpa_client_socket_chowns_for_ujail_non_root_owner(self):
        from srunfusion_wireless import _prepare_wpa_client_socket
        import types

        # 1. root -> network:network (101:101): chown + 0o600
        calls = []
        _prepare_wpa_client_socket(
            "/tmp/sf.sock",
            types.SimpleNamespace(st_uid=101, st_gid=101),
            euid=0, egid=0,
            chown=lambda p, u, g: calls.append(("chown", u, g)),
            chmod=lambda p, m: calls.append(("chmod", m)),
        )
        self.assertEqual(calls, [("chown", 101, 101), ("chmod", 0o600)])

        # 2. chown permission denied: fallback 0o666
        calls = []
        def deny_chown(p, u, g):
            raise PermissionError("EPERM")
        _prepare_wpa_client_socket(
            "/tmp/sf.sock",
            types.SimpleNamespace(st_uid=101, st_gid=101),
            euid=1000, egid=1000,
            chown=deny_chown,
            chmod=lambda p, m: calls.append(("chmod", m)),
        )
        self.assertEqual(calls, [("chmod", 0o666)])

        # 3. same uid/gid: 0o600 without chown
        calls = []
        _prepare_wpa_client_socket(
            "/tmp/sf.sock",
            types.SimpleNamespace(st_uid=0, st_gid=0),
            euid=0, egid=0,
            chown=lambda p, u, g: calls.append(("chown", u, g)),
            chmod=lambda p, m: calls.append(("chmod", m)),
        )
        self.assertEqual(calls, [("chmod", 0o600)])
