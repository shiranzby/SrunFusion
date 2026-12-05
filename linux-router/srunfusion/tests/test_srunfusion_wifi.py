import importlib.util
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("srunfusion_wifi", ROOT / "src" / "srunfusion_wifi.py")
wifi = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(wifi)


SCAN = """\
BSS 00:11:22:33:44:55(on wlan0)
	freq: 2412
	signal: -48.00 dBm
	SSID: NCHU_Wireless
BSS 66:77:88:99:aa:bb(on wlan0)
	freq: 5765
	signal: -38.00 dBm
	SSID: NCHU_Wireless
BSS aa:bb:cc:dd:ee:ff(on wlan0)
	freq: 5180
	signal: -25.00 dBm
	SSID: dorm-wifi
"""


class WifiParsingTests(unittest.TestCase):
    def test_scan_keeps_all_same_ssid_bss_entries(self):
        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        self.assertEqual([row["bssid"] for row in rows], [
            "00:11:22:33:44:55",
            "66:77:88:99:aa:bb",
        ])
        self.assertEqual(rows[1]["freq"], 5765)

    def test_link_parser_separates_ssid_bssid_and_frequency(self):
        link = wifi.parse_iw_link(
            "Connected to 66:77:88:99:aa:bb (on wlan0)\n"
            "\tSSID: NCHU_Wireless\n\tfreq: 5765\n\tsignal: -38.00 dBm\n"
        )
        self.assertEqual(link["bssid"], "66:77:88:99:aa:bb")
        self.assertEqual(link["freq"], 5765)
        self.assertEqual(link["signal_dbm"], -38.0)

    def test_wpa_block_pins_bssid_and_channel_when_selected(self):
        block = wifi.wpa_network_block(
            "NCHU_Wireless", "66:77:88:99:aa:bb", [5765, 2412, 5765]
        )
        self.assertIn("bssid=66:77:88:99:aa:bb", block)
        self.assertIn("scan_freq=2412 5765", block)


class WifiSelectionTests(unittest.TestCase):
    def test_current_bssid_wins_over_a_stronger_same_ssid_ap(self):
        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        selected = wifi.select_candidate(rows, current_bssid="00:11:22:33:44:55")
        self.assertEqual(selected["bssid"], "00:11:22:33:44:55")

    def test_failed_bssid_is_cooled_down_and_not_selected(self):
        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        selected = wifi.select_candidate(
            rows,
            blocked_bssids=["66:77:88:99:aa:bb"],
        )
        self.assertEqual(selected["bssid"], "00:11:22:33:44:55")

    def test_no_candidates_returns_none(self):
        self.assertIsNone(wifi.select_candidate([], preferred_bssid="00:11:22:33:44:55"))


class WifiSessionTests(unittest.TestCase):
    def setUp(self):
        self.now = [100.0]
        self.session = wifi.WifiSession(
            "NCHU_Wireless",
            "wlan0",
            reconnect_delay=3,
            failure_cooldown=30,
            clock=lambda: self.now[0],
        )

    def test_association_without_lease_is_not_online(self):
        link = wifi.parse_iw_link(
            "Connected to 00:11:22:33:44:55 (on wlan0)\n"
            "\tSSID: NCHU_Wireless\n\tfreq: 2412\n"
        )
        self.assertEqual(self.session.observe_link(link), "associated")
        self.assertFalse(wifi.lease_ready({}))

    def test_dhcp_lease_needs_matching_portal_confirmation(self):
        link = wifi.parse_iw_link(
            "Connected to 00:11:22:33:44:55 (on wlan0)\n"
            "\tSSID: NCHU_Wireless\n\tfreq: 2412\n"
        )
        self.assertEqual(
            self.session.observe_link(
                link, {"ipv4": "10.86.192.10", "gateway": "10.86.192.1"}
            ),
            "leased",
        )
        generation = self.session.generation
        self.assertTrue(self.session.observe_portal(generation, True))
        self.assertEqual(self.session.state, "online")
        self.session.observe_loss()
        self.assertFalse(self.session.observe_portal(generation, True))
        self.assertEqual(self.session.state, "degraded")

    def test_reconnect_waits_three_seconds_even_when_repeatedly_polled(self):
        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        self.session.observe_loss(reason="reason3")
        self.session.observe_loss(now=101)
        self.session.observe_loss(now=102.5)
        self.assertIsNone(self.session.reconnect_plan(rows, now=102.9))
        self.assertEqual(
            self.session.reconnect_plan(rows, now=103)["bssid"],
            "66:77:88:99:aa:bb",
        )

    def test_recent_ap_has_priority_over_stronger_same_ssid_ap(self):
        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        self.session.observe_link(
            {
                "ssid": "NCHU_Wireless",
                "bssid": "00:11:22:33:44:55",
                "freq": 2412,
                "signal_dbm": -40,
            },
            {"ipv4": "10.86.192.10", "gateway": "10.86.192.1"},
        )
        self.session.observe_loss(reason="temporary_loss")
        self.assertEqual(
            self.session.reconnect_plan(rows, now=103)["bssid"],
            "00:11:22:33:44:55",
        )

    def test_failed_ap_is_skipped_until_cooldown_expires(self):
        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        self.session.observe_loss()
        self.session.mark_attempt("66:77:88:99:aa:bb")
        self.assertNotIn("66:77:88:99:aa:bb", self.session.blocked_bssids(now=100))
        self.session.mark_attempt("66:77:88:99:aa:bb", now=101)
        self.session.mark_attempt("66:77:88:99:aa:bb", now=102)
        plan = self.session.reconnect_plan(rows, now=103)
        self.assertEqual(plan["bssid"], "00:11:22:33:44:55")
        self.assertIn("66:77:88:99:aa:bb", self.session.blocked_bssids(now=103))
        self.assertNotIn(
            "66:77:88:99:aa:bb",
            self.session.blocked_bssids(now=132),
        )

    def test_channel_parsing_capability_filtering_and_strict_selection(self):
        phy_info = (
            "\tFrequencies:\n"
            "\t\t* 5180 MHz [36] (23.0 dBm)\n"
            "\t\t* 5260 MHz [52] (23.0 dBm) (radar detection)\n"
            "\t\t* 5500 MHz [100] (disabled)\n"
            "\t\t* 5765 MHz [153] (33.0 dBm)\n"
        )
        parsed = wifi.parse_iw_phy_channels(phy_info)
        self.assertEqual([item["channel"] for item in parsed], [36, 52, 153])
        self.assertEqual(parsed[2]["freq"], 5765)
        self.assertTrue(parsed[1]["radar"])
        chans, freqs = wifi.parse_preferred_channels("153, 36")
        self.assertEqual(chans, (36, 153))
        self.assertEqual(freqs, (5180, 5765))
        with self.assertRaises(ValueError):
            wifi.parse_preferred_channels("999")

        rows = wifi.parse_iw_scan(SCAN, "NCHU_Wireless")
        # Prefer channel 1 (2412 MHz) over stronger 5765 MHz when preferred_freqs=(2412,)
        selected = wifi.select_candidate(rows, preferred_freqs=(2412,), strict_freqs=False)
        self.assertEqual(selected["freq"], 2412)
        # Strict channel 36 (5180) rejects APs on 2412/5765
        self.assertIsNone(wifi.select_candidate(rows, preferred_freqs=(5180,), strict_freqs=True))


if __name__ == "__main__":
    unittest.main()
