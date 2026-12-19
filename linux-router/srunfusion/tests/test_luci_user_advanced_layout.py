import re
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
CONTROLLER = (
    ROOT
    / "packaging"
    / "openwrt"
    / "packages"
    / "luci-app-srunfusion"
    / "files"
    / "usr"
    / "lib"
    / "lua"
    / "luci"
    / "controller"
    / "srunfusion.lua"
)
TEMPLATE = (
    ROOT
    / "packaging"
    / "openwrt"
    / "packages"
    / "luci-app-srunfusion"
    / "files"
    / "usr"
    / "lib"
    / "lua"
    / "luci"
    / "view"
    / "srunfusion"
    / "status.htm"
)


def section(source, start_marker, end_marker):
    start = source.index(start_marker)
    end = source.index(end_marker, start + len(start_marker))
    return source[start:end]


class LuCIUserAdvancedLayoutTests(unittest.TestCase):
    """Contract tests for the unified 3-tab, desktop-split / mobile-switched LuCI IA."""

    @classmethod
    def setUpClass(cls):
        cls.controller = CONTROLLER.read_text(encoding="utf-8")
        cls.template = TEMPLATE.read_text(encoding="utf-8")

    def test_controller_exposes_three_pages_and_legacy_advanced_redirect(self):
        routes = {
            "network": 'entry({"admin", "services", "srunfusion"}, call("status")',
            "monitor": 'entry({"admin", "services", "srunfusion", "monitor"}, call("monitor")',
            "logs": 'entry({"admin", "services", "srunfusion", "logs"}, call("logs")',
            "advanced": 'entry({"admin", "services", "srunfusion", "advanced"}, call("advanced")',
        }
        for name, route in routes.items():
            with self.subTest(page=name):
                self.assertIn(route, self.controller)
        for func in ("function status()", "function monitor()", "function logs()", "function advanced()"):
            self.assertIn(func, self.controller)
        adv_body = section(self.controller, "function advanced()", "function monitor()")
        self.assertIn("http.redirect(target)", adv_body)
        self.assertIn('?page=monitor', adv_body)

    def test_render_receives_page_and_does_not_collapse_routes(self):
        self.assertIn("page = page or", self.controller)
        self.assertIn("page = http.formvalue", self.controller)
        self.assertIn('render(nil, nil, nil, "logs"', self.controller)
        self.assertIn('render(results[http.formvalue("result") or ""], nil, nil, "monitor"', self.controller)
        self.assertNotIn("ddns", self.controller.lower())
        self.assertNotIn("ddns", self.template.lower())

    def test_network_page_splits_desktop_columns_and_mobile_switcher(self):
        net_block = section(
            self.template,
            "<% elseif show_network then %>",
            "<% else %>\n<p class=\"srunfusion-summary\"><%:请选择上方页面。%></p>",
        )
        self.assertIn('id="srunfusion-mobile-mode-bar"', net_block)
        self.assertNotIn('id="srunfusion-mobile-mode"', net_block)
        self.assertIn('data-mobile-pick="wifi"', net_block)
        self.assertIn('data-mobile-pick="pppoe"', net_block)
        self.assertIn('data-auth-col="wifi"', net_block)
        self.assertIn('data-auth-col="pppoe"', net_block)
        self.assertLess(net_block.index('data-auth-col="wifi"'), net_block.index('data-auth-col="pppoe"'))
        self.assertIn('id="srunfusion-wifi-form"', net_block)
        self.assertIn('id="srunfusion-wired-form"', net_block)
        self.assertIn('id="srunfusion-wifi-advanced-drawer"', net_block)
        self.assertIn('id="srunfusion-wired-advanced-drawer"', net_block)
        self.assertIn('id="srunfusion-shared-advanced-drawer"', net_block)
        self.assertNotIn('id="srunfusion-wifi-advanced-drawer" open', net_block)
        self.assertNotIn('id="srunfusion-wired-advanced-drawer" open', net_block)
        self.assertNotIn('id="srunfusion-shared-advanced-drawer" open', net_block)
        for verbose in ("支持内置网口 / USB 转 RJ45", "支持主板网口与 USB 转 RJ45"):
            self.assertNotIn(verbose, self.template)

    def test_wireless_advanced_supports_selectable_radios_and_campus_scan(self):
        self.assertIn("merge_radio_fallback_choices", self.controller)
        self.assertIn("rank_wireless_candidates", self.controller)
        self.assertIn("probe_campus_scan_aps", self.controller)
        self.assertIn("campus_scan_summary", self.controller)
        self.assertIn("scan trigger", self.controller)
        self.assertIn("probe_wifi_channels", self.controller)
        self.assertIn("band_priority", self.controller)
        self.assertIn('radio_role = "idle_radio"', self.controller)
        wifi_col = section(
            self.template,
            'data-auth-col="wifi"',
            'data-auth-col="pppoe"',
        )
        scan_box = section(wifi_col, 'id="srunfusion-campus-scan-box"', 'id="srunfusion-radio-caps-box"')
        self.assertIn('class="srunfusion-scan-table"', scan_box)
        self.assertIn("rescan=1", scan_box)
        self.assertNotIn("bssid", scan_box.lower())
        for marker in (
            'id="srunfusion-wifi-interface"',
            'name="wifi_interface"',
            'name="wifi_network"',
            'name="wifi_profile"',
            'name="wifi_ssid"',
            'name="preferred_channel"',
            'name="channel_strict"',
            'name="preferred_bssid"',
            'name="portal_url"',
            'name="ac_id"',
            'name="resource_url"',
            'name="reconnect_enabled"',
            'name="autostart_wifi"',
            'id="srunfusion-campus-scan-box"',
            'id="srunfusion-radio-caps-box"',
            'data-fill-channel',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, wifi_col)

    def test_wired_advanced_supports_dual_port_aggregation_and_clean_labels(self):
        wired_col = section(
            self.template,
            'data-auth-col="pppoe"',
            'id="srunfusion-shared-advanced-drawer"',
        )
        for marker in (
            'id="srunfusion-wired-lines-box"',
            'data-select-wired-profile="__new__"',
            'name="account_profile"',
            'value="__new__"',
            'name="profile_physical_interface"',
            'name="profile_alias"',
            'name="profile_weight"',
            'name="profile_enabled"',
            'name="autostart_pppoe"',
            'name="physical_interface"',
            'name="wired_resource_url"',
            'id="srunfusion-wired-ports-box"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, wired_col)

    def test_shared_advanced_drawer_owns_aggregation_ipv6_and_time(self):
        shared = section(
            self.template,
            'id="srunfusion-shared-advanced-drawer"',
            "<script>",
        )
        for marker in (
            'name="mode" value="preferences"',
            'name="connection_policy"',
            'name="link_aggregation"',
            'name="routing_policy"',
            'name="routing_wireless_weight"',
            'name="routing_extra_excluded_cidrs"',
            'name="routing_passthrough_marks"',
            'name="wired_profile"',
            'name="ipv6_mode"',
            'name="ipv6_configure_lan"',
            'name="ipv6_allow_all"',
            'name="lan_interface"',
            'name="ula_prefix"',
            'name="pd_timeout"',
            'name="time_bootstrap_protocol"',
            'name="time_sources"',
            'name="dns_enabled"',
            'name="dns_campus_only"',
            'name="dns_servers"',
            'name="dns_campus_domains"',
            'name="dns_campus_server"',
            'name="dns_hijack_lan_dns"',
            'name="dns_openclash_sync"',
            'name="dns_openclash_direct_rules"',
            'name="dns_openclash_edu_fallback"',
            'name="dns_openclash_overwrite_sync"',
            'name="dns_openclash_enforce_bootstrap_dns"',
            'name="dns_openclash_strip_geosite_cn"',
            'id="srunfusion-openclash-diag"',
            'openclash_public_dns',
            'dnsmasq_conflicts',
            'turboacc_dns_caching',
            'other_dns_plugins',
            '198.18.0.0/15',
            '/0xffff',
            'form="srunfusion-both-action-form"',
        ):
            with self.subTest(marker=marker):
                self.assertIn(marker, shared)
        self.assertIn('preferences-save', self.controller)
        self.assertIn('probe_openclash_coexistence', self.controller)
        for private_domain in ('shyvps', 'tianrunyi'):
            self.assertNotIn(private_domain, self.controller.lower())
            self.assertNotIn(private_domain, self.template.lower())

    def test_all_forms_reset_theme_column_dimensions_locally(self):
        form_css = section(self.template, ".srunfusion-root .cbi-value,", ".srunfusion-root .cbi-value-title {")
        self.assertIn(".srunfusion-root .cbi-value-field", form_css)
        self.assertIn("min-width: 0", form_css)
        self.assertIn("float: none", form_css)
        self.assertIn("margin", form_css)

    def test_page_navigation_has_three_tabs_and_no_standalone_advanced(self):
        nav = section(self.template, '<nav class="srunfusion-page-nav"', "</nav>")
        self.assertIn("校园网络", nav)
        self.assertIn("连接监控", nav)
        self.assertIn("连接日志", nav)
        self.assertNotIn("高级设置", nav)
        self.assertNotIn("page_url('advanced')", self.template)
        self.assertNotIn("srunfusion-subnav", self.template)
        self.assertIn("grid-template-columns: repeat(3, minmax(0, 1fr))", self.template)
        self.assertIn("page_url('monitor')", nav)
        self.assertIn("page_url('logs')", nav)
        self.assertIn('if page == "monitor" then return monitor() end', self.controller)
        self.assertIn('if page == "logs" then return logs() end', self.controller)
        self.assertIn('if page == "advanced" then return advanced() end', self.controller)

    def test_monitor_page_embeds_runtime_controls_and_snapshot_stays_readonly(self):
        monitor = section(
            self.template,
            '<select id="srunfusion-refresh-interval"',
            '</select>',
        )
        for value in ('value="1"', 'value="3"', 'value="5"', 'value="10"'):
            self.assertIn(value, monitor)
        self.assertIn('value="3" selected', monitor)
        self.assertIn('data-default-interval="3"', monitor)
        self.assertIn("intervalSeconds = validInterval(value) ? value : 3", self.template)
        mon_page = section(self.template, "<% elseif show_monitor then %>", "<% elseif show_network then %>")
        self.assertIn('id="srunfusion-monitor-mobile-bar"', mon_page)
        self.assertIn('data-monitor-pick="wifi"', mon_page)
        self.assertIn('data-monitor-pick="pppoe"', mon_page)
        self.assertIn('<h4><%:认证会话%></h4>', mon_page)
        self.assertIn('wifi_st ~= "stopped"', mon_page)
        self.assertIn('st ~= "stopped" and st ~= "disabled"', mon_page)
        self.assertIn('text-align: left !important;', self.template)
        self.assertIn('name="mode" value="wifi"', mon_page)
        self.assertIn('name="mode" value="pppoe"', mon_page)
        self.assertIn('name="page" value="monitor"', mon_page)
        self.assertIn("启动无线认证", mon_page)
        self.assertIn("连接有线", mon_page)
        start = self.controller.index("local function monitor_snapshot(")
        end = self.controller.index("local function render(", start)
        snapshot = self.controller[start:end]
        for marker in ("sys.call(", "run_python(", "http.formvalue(", "uci ", "commit"):
            with self.subTest(marker=marker):
                self.assertNotIn(marker, snapshot)

    def test_password_is_never_rendered_back_into_either_page(self):
        self.assertNotIn('value="<%=escape(account_password', self.template)
        self.assertNotIn('value="<%=escape(wifi.password', self.template)
        self.assertIn('type="password"', self.template)

    def test_no_duplicate_advanced_route_registration(self):
        routes = re.findall(
            r'entry\(\{"admin",\s*"services",\s*"srunfusion",\s*"advanced"\}',
            self.controller,
        )
        self.assertEqual(len(routes), 1)

    def test_card_action_bars_never_use_cbi_page_actions_and_stay_in_flow(self):
        self.assertNotIn("cbi-page-actions", self.template)
        actions_css = section(self.template, ".srunfusion-actions {", ".srunfusion-actions .cbi-button {")
        for rule in ("position: static;", "right: auto;", "float: none;"):
            with self.subTest(rule=rule):
                self.assertIn(rule, actions_css)
        panel_actions_css = section(self.template, ".srunfusion-panel-actions {", ".srunfusion-page-nav {")
        self.assertIn("margin-top: auto;", panel_actions_css)
        monitor_panel_css = section(self.template, ".srunfusion-monitor-panel {", ".srunfusion-monitor-panel h4 {")
        self.assertIn("display: flex;", monitor_panel_css)
        self.assertIn("flex-direction: column;", monitor_panel_css)

    def test_plugin_name_is_srunfusion_without_campus_suffix(self):
        self.assertIn('_("SrunFusion")', self.controller)
        self.assertNotIn("SrunFusion 校园网", self.controller)
        self.assertIn("<h2><%:SrunFusion%></h2>", self.template)
        self.assertNotIn("SrunFusion 校园网", self.template)

    def test_wifi_action_does_not_require_wpa_cli_and_exposes_ipv6_toggle_and_shared_radio(self):
        action_body = self.controller[self.controller.index("function action()"):]
        self.assertNotIn("wpa_cli", action_body)
        self.assertIn("command -v iw", action_body)
        self.assertIn('id="srunfusion-ipv6-quick-bar"', self.template)
        self.assertIn('name="mode" value="ipv6_toggle"', self.template)
        self.assertIn('name="ipv6_enabled"', self.template)
        self.assertIn('name="allow_shared_radio"', self.template)
        self.assertIn('elseif mode == "ipv6_toggle" then', self.controller)
        self.assertIn('apply_ipv6_live_change(', self.controller)
        self.assertIn('"ipv6-cleanup"', self.controller)
        self.assertIn('ipv6_off_applied', self.controller)


if __name__ == "__main__":
    unittest.main()
