import importlib.util
import gzip
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from io import BytesIO
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPENWRT = ROOT / "packaging" / "openwrt"
CLI = ROOT / "dist" / "SrunFusion_1.0.5_linux_python.py"
SCRIPTS = OPENWRT / "packages" / "srunfusion" / "files" / "usr" / "share" / "srunfusion"
LEASE_HOOK = (
    OPENWRT / "packages" / "srunfusion" / "files" / "etc" / "udhcpc.user.d"
    / "95-srunfusion-lease"
)
SPEC = importlib.util.spec_from_file_location("srun_openwrt_ipk", OPENWRT / "build-ipk.py")
BUILDER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILDER)


class OpenWrtPackagingTests(unittest.TestCase):
    def test_ipks_rebuild_with_openwrt_tar_layout_and_posix_modes(self):
        with tempfile.TemporaryDirectory() as local:
            output = Path(local)
            for name in BUILDER.DEPENDENCIES:
                with self.subTest(name=name):
                    ipk = BUILDER.build_package(name, "7.1-1", "all", CLI, output)
                    original = ipk.read_bytes()
                    BUILDER.build_package(name, "7.1-1", "all", CLI, output)
                    self.assertEqual(original, ipk.read_bytes())
                    with tarfile.open(ipk, "r:gz") as archive:
                        self.assertEqual(archive.getnames(), ["./debian-binary", "./data.tar.gz", "./control.tar.gz"])
                        self.assertEqual(archive.extractfile("./debian-binary").read(), b"2.0\n")
                        control_bytes = archive.extractfile("./control.tar.gz").read()
                        data_bytes = archive.extractfile("./data.tar.gz").read()
                    with tarfile.open(fileobj=BytesIO(control_bytes), mode="r:gz") as archive:
                        control_text = archive.extractfile("./control").read()
                        self.assertIn(b"Architecture: all", control_text)
                        self.assertIn(b"Source: srunfusion\n", control_text)
                        self.assertIn(b"License: CC-BY-NC-SA-4.0\n", control_text)
                        self.assertIn(b"URL: https://github.com/shiranzby/SrunFusion\n", control_text)
                        installed_size = len(gzip.decompress(data_bytes))
                        self.assertIn(f"Installed-Size: {installed_size}\n".encode(), control_text)
                        self.assertEqual(archive.getmember("./postinst").mode, 0o755)
                        if name == "srunfusion":
                            self.assertIn(b"Depends: python3-light, ppp, ppp-mod-pppoe, curl", control_text)
                            self.assertNotIn("./conffiles", archive.getnames())
                        else:
                            self.assertIn(b"luci-compat", control_text)
                    with tarfile.open(fileobj=BytesIO(data_bytes), mode="r:gz") as archive:
                        names = set(archive.getnames())
                        self.assertTrue(all(member.startswith("./") and ".." not in member.split("/") for member in names))
                        if name == "srunfusion":
                            self.assertEqual(archive.extractfile("./usr/bin/srunfusion.py").read(), CLI.read_bytes())
                            self.assertEqual(archive.getmember("./usr/bin/srunfusion.py").mode, 0o755)
                            for service in ("srunfusion-pppoe", "srunfusion-wifi"):
                                self.assertEqual(archive.getmember("./usr/share/srunfusion/init.d/" + service).mode, 0o755)
                            self.assertEqual(archive.getmember("./usr/share/srunfusion/register-services.sh").mode, 0o755)
                            self.assertEqual(archive.getmember("./usr/share/srunfusion/firewall.include").mode, 0o755)
                            fw_inc = archive.extractfile("./usr/share/srunfusion/firewall.include").read()
                            self.assertIn(b"reconcile-firewall", fw_inc)
                            reg_sh = archive.extractfile("./usr/share/srunfusion/register-services.sh").read()
                            self.assertIn(b"firewall.srunfusion=include", reg_sh)
                            self.assertIn(b".srunfusion-upgrade-enabled", reg_sh)
                            unreg_sh = archive.extractfile("./usr/share/srunfusion/unregister-services.sh").read()
                            self.assertIn(b"firewall.srunfusion", unreg_sh)
                            self.assertIn(b".srunfusion-upgrade-enabled", unreg_sh)
                            hook = archive.extractfile("./etc/udhcpc.user.d/95-srunfusion-lease").read()
                            self.assertIn(b"bound|renew", hook)
                            self.assertIn(b".request", hook)
                            self.assertIn(b"iw dev", hook)
                            self.assertEqual(archive.getmember("./etc/udhcpc.user.d/95-srunfusion-lease").mode, 0o755)
                            self.assertNotIn("./etc/init.d/srunfusion", names)
                            self.assertNotIn("./etc/srunfusion/config.json", names)
                            self.assertNotIn("./etc/srunfusion/wifi.json", names)
                            self.assertNotIn("./etc/srunfusion/ddns.json", names)
                            self.assertIn("./lib/upgrade/keep.d/srunfusion", names)
                        else:
                            self.assertIn("./usr/lib/lua/luci/controller/srunfusion.lua", names)
                            self.assertIn("./usr/lib/lua/luci/view/srunfusion/status.htm", names)

    def invoke(self, action, path, data=None):
        return subprocess.run(
            [sys.executable, "-X", "utf8", str(CLI), action, "--config", str(path)],
            input=json.dumps(data), capture_output=True, text=True, encoding="utf-8", timeout=10,
        )

    def test_wireless_form_save_validates_keeps_blanks_and_rejects_invalid_without_write(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            settings = {"network": "campus_wifi", "ssid": "校园网", "username": "test-user",
                        "password": "example ' $ password", "portal_url": "http://10.1.88.4"}
            first = self.invoke("wifi-save", path, settings)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(self.invoke("wifi-check", path).returncode, 0)
            replacement = dict(settings, preferred_bssid="02:00:00:00:00:01", username="", password="")
            updated = self.invoke("wifi-save", path, replacement)
            self.assertEqual(updated.returncode, 0, updated.stderr)
            before = path.read_bytes()
            saved = json.loads(before)
            self.assertEqual(saved["username"], settings["username"])
            self.assertEqual(saved["password"], settings["password"])
            self.assertEqual(saved["preferred_bssid"], replacement["preferred_bssid"])
            result = self.invoke("wifi-save", path, dict(replacement, preferred_bssid="invalid"))
            self.assertEqual(result.returncode, 1)
            self.assertEqual(path.read_bytes(), before)
            self.assertNotIn(settings["password"], result.stdout + result.stderr)

    def test_wireless_runtime_save_preserves_top_level_connection_settings(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            initial = {
                "network": "campus_wifi", "interface": "wlan0-sta1",
                "ssid": "NCHU_Wireless", "username": "campus-user",
                "password": "campus-password.", "portal_url": "http://10.1.88.4",
            }
            self.assertEqual(self.invoke("wifi-save", path, initial).returncode, 0)
            result = self.invoke("wifi-save", path, {
                "preferred_bssid": "02:00:00:00:00:01",
                "reconnect_delay": 5,
                "failure_cooldown": 45,
                "dhcp_timeout": 25,
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            for key in ("network", "interface", "ssid", "username", "password"):
                self.assertEqual(saved[key], initial[key])
            self.assertEqual(saved["preferred_bssid"], "02:00:00:00:00:01")
            self.assertEqual(saved["reconnect_delay"], 5.0)
            self.assertEqual(saved["failure_cooldown"], 45.0)
            self.assertEqual(saved["dhcp_timeout"], 25.0)

    def test_wireless_credential_save_and_pppoe_account_save_commands(self):
        with tempfile.TemporaryDirectory() as local:
            wifi_path = Path(local) / "wifi.json"
            pppoe_path = Path(local) / "config.json"
            wifi = {
                "network": "campus_wifi", "ssid": "校园网",
                "username": "old-user", "password": "old-password.",
                "portal_url": "http://10.1.88.4",
            }
            profile = {
                "id": "primary", "unit": 10, "username": "old-wired",
                "password": "old-wired-password.", "enabled": True,
            }
            self.assertEqual(self.invoke("wifi-save", wifi_path, wifi).returncode, 0)
            self.assertEqual(self.invoke("wifi-credential-save", wifi_path, {
                "credential_source": "independent", "username": "new-user", "password": "",
            }).returncode, 0)
            saved_wifi = json.loads(wifi_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_wifi["username"], "new-user")
            self.assertEqual(saved_wifi["password"], "old-password.")
            self.assertEqual(saved_wifi["connection_mode"], "wifi")
            pppoe_path.write_text(json.dumps({
                "version": "7.1", "physical_interface": "eth0", "profiles": [profile],
            }), encoding="utf-8")
            result = self.invoke("pppoe-account-save", pppoe_path, {
                "profile_id": "primary", "username": "new-wired", "password": "",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved_pppoe = json.loads(pppoe_path.read_text(encoding="utf-8"))
            self.assertEqual(saved_pppoe["profiles"][0]["username"], "new-wired")
            self.assertEqual(saved_pppoe["profiles"][0]["password"], "old-wired-password.")
            self.assertEqual(saved_pppoe["connection_mode"], "pppoe")
            bad = self.invoke("pppoe-account-save", pppoe_path, {
                "profile_id": "missing", "username": "new", "password": "secret",
            })
            self.assertNotEqual(bad.returncode, 0)
            self.assertNotIn("secret", bad.stdout + bad.stderr)

    def test_pppoe_account_save_creates_primary_from_missing_config(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "first-install" / "config.json"
            result = self.invoke("pppoe-account-save", path, {
                "profile_id": "", "username": "first-user@example",
                "password": "first-password.", "physical_interface": "eth0",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["connection_mode"], "pppoe")
            self.assertEqual(saved["physical_interface"], "eth0")
            self.assertEqual(len(saved["profiles"]), 1)
            self.assertEqual(saved["profiles"][0]["id"], "primary")
            self.assertEqual(saved["profiles"][0]["label"], "主线路")
            self.assertEqual(saved["profiles"][0]["unit"], 10)
            self.assertEqual(saved["profiles"][0]["username"], "first-user@example")
            self.assertEqual(saved["profiles"][0]["password"], "first-password.")

    def test_pppoe_account_save_creates_second_profile_with_independent_interface(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "dual-uplink" / "config.json"
            initial = {
                "version": "7.1",
                "physical_interface": "eth0",
                "profiles": [{
                    "id": "primary", "label": "主线路", "unit": 10,
                    "username": "first-user@example",
                    "password": "first-password.", "enabled": True,
                }],
            }
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps(initial), encoding="utf-8")
            result = self.invoke("pppoe-account-save", path, {
                "profile_id": "__new__",
                "username": "second-user@example",
                "password": "second-password.",
                "physical_interface": "eth0",
                "profile_physical_interface": "eth3",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual([row["id"] for row in saved["profiles"]], ["primary", "account2"])
            self.assertEqual(saved["profiles"][1]["unit"], 11)
            self.assertEqual(saved["profiles"][1]["physical_interface"], "eth3")
            self.assertEqual(saved["profiles"][1]["username"], "second-user@example")
            self.assertEqual(saved["profiles"][1]["password"], "second-password.")
            self.assertEqual(saved["physical_interface"], "eth0")

    def test_pppoe_account_save_rejects_new_profile_without_credentials(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "dual-uplink-missing" / "config.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({
                "version": "7.1",
                "physical_interface": "eth0",
                "profiles": [{
                    "id": "primary", "unit": 10,
                    "username": "first-user@example", "password": "first-password.",
                    "enabled": True,
                }],
            }), encoding="utf-8")
            before = path.read_bytes()
            result = self.invoke("pppoe-account-save", path, {
                "profile_id": "__new__",
                "username": "",
                "password": "",
                "physical_interface": "eth0",
                "profile_physical_interface": "eth3",
            })
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(path.read_bytes(), before)
            self.assertNotIn("first-password.", result.stdout + result.stderr)

    def test_pppoe_auto_interface_is_preserved_for_later_detection(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "auto-interface" / "config.json"
            result = self.invoke("pppoe-account-save", path, {
                "profile_id": "", "username": "auto-user@example",
                "password": "auto-password.", "physical_interface": "auto",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["physical_interface"], "auto")

    def test_advanced_preferences_save_keeps_single_default_and_ipv6_settings(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "advanced" / "config.json"
            result = self.invoke("preferences-save", path, {
                "connection_policy": "both",
                "wired_profile": "primary",
                "wireless_profile": "",
                "ipv6_mode": "auto",
                "ipv6_configure_lan": True,
                "lan_interface": "br-lan",
                "lan_uci_section": "lan",
                "ula_prefix": "fd71:7171:1::/64",
                "pd_hint": "auto",
                "pd_timeout": "12",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["connection_policy"]["mode"], "both")
            self.assertEqual(saved["connection_policy"]["wired_profile"], "primary")
            self.assertEqual(saved["ipv6"]["mode"], "auto")
            self.assertTrue(saved["ipv6"]["configure_lan"])
            self.assertEqual(saved["ipv6"]["ula_prefix"], "fd71:7171:1::/64")

    def test_preferences_save_empty_time_sources_restores_default_sources(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "time-defaults" / "config.json"
            result = self.invoke("preferences-save", path, {
                "connection_policy": "single",
                "ipv6_mode": "auto",
                "time_sources": "",
                "time_bootstrap_protocol": "srun3",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["time"]["sources"], [
                "ntp://10.1.1.1", "http://10.1.88.4/", "ntp://10.1.88.4"
            ])

    def test_preferences_save_preserves_existing_policy_when_policy_is_omitted(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "time-only" / "config.json"
            path.parent.mkdir(parents=True)
            path.write_text(json.dumps({
                "version": "7.1",
                "physical_interface": "eth0",
                "profiles": [],
                "connection_policy": {
                    "mode": "both",
                    "wired_profile": "primary",
                    "wireless_profile": "wireless",
                },
                "time": {"sources": ["ntp://old.example"], "bootstrap_protocol": "off"},
                "ipv6": {"mode": "auto", "configure_lan": True},
            }), encoding="utf-8")
            result = self.invoke("preferences-save", path, {
                "time_sources": "ntp://10.1.1.1\nhttp://10.1.88.4/",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["connection_policy"]["mode"], "both")
            self.assertEqual(saved["time"]["sources"], [
                "ntp://10.1.1.1", "http://10.1.88.4/"
            ])

    def test_advanced_preferences_rejects_invalid_policy_without_writing(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "advanced-invalid" / "config.json"
            result = self.invoke("preferences-save", path, {
                "connection_policy": "invalid",
                "ipv6_mode": "auto",
            })
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(path.exists())

    def test_preferences_save_supports_campus_only_dns_and_rejects_bad_ip(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "dns-campus-only" / "config.json"
            result = self.invoke("preferences-save", path, {
                "routing_extra_excluded_cidrs": "100.35.0.0/16, 10.88.88.0/24",
                "routing_passthrough_marks": "0x162/0xffff",
                "dns_enabled": True,
                "dns_campus_only": True,
                "dns_servers": "",
                "dns_campus_server": "10.1.1.1",
                "dns_campus_domains": "nchu.edu.cn, campus.local",
                "dns_hijack_lan_dns": True,
                "dns_openclash_sync": True,
                "dns_openclash_direct_rules": False,
                "dns_openclash_edu_fallback": True,
                "dns_openclash_overwrite_sync": True,
                "dns_openclash_enforce_bootstrap_dns": True,
                "dns_openclash_strip_geosite_cn": True,
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["routing"]["extra_excluded_cidrs"], ["100.35.0.0/16", "10.88.88.0/24"])
            self.assertEqual(saved["routing"]["passthrough_marks"], ["0x162/0xffff"])
            self.assertTrue(saved["dns"]["enabled"])
            self.assertTrue(saved["dns"]["campus_only"])
            self.assertTrue(saved["dns"]["campus_enabled"])
            self.assertTrue(saved["dns"]["hijack_lan_dns"])
            self.assertTrue(saved["dns"]["openclash_sync"])
            self.assertFalse(saved["dns"]["openclash_direct_rules"])
            self.assertTrue(saved["dns"]["openclash_edu_fallback"])
            self.assertTrue(saved["dns"]["openclash_overwrite_sync"])
            self.assertTrue(saved["dns"]["openclash_enforce_bootstrap_dns"])
            self.assertTrue(saved["dns"]["openclash_strip_geosite_cn"])
            bad_mark = self.invoke("preferences-save", path, {
                "routing_passthrough_marks": "0x10000/0xff0000",
            })
            self.assertNotEqual(bad_mark.returncode, 0)
            self.assertEqual(saved["dns"]["servers"], [])
            self.assertEqual(saved["dns"]["campus_domains"], ["nchu.edu.cn", "campus.local"])
            bad = self.invoke("preferences-save", path, {
                "dns_enabled": True,
                "dns_campus_only": False,
                "dns_servers": "not-an-ip",
            })
            self.assertNotEqual(bad.returncode, 0)
            doctor = subprocess.run(
                [sys.executable, str(CLI), "doctor", "--config", str(path)],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(doctor.returncode, 0, doctor.stderr)
            report = json.loads(doctor.stdout)
            self.assertIn("openclash", report)
            self.assertTrue(report["openclash"]["overwrite_sync_enabled"])
            self.assertTrue(report["openclash"]["strip_geosite_cn"])

    def test_first_pppoe_save_without_credentials_does_not_create_config(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "missing-credentials" / "config.json"
            result = self.invoke("pppoe-account-save", path, {
                "profile_id": "", "username": "", "password": "",
                "physical_interface": "auto",
            })
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(path.exists())
            self.assertNotIn("password", result.stdout + result.stderr)

    @unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "requires a POSIX shell")
    def test_package_scripts_preserve_existing_services_while_registering_owned_links(self):
        with tempfile.TemporaryDirectory() as local:
            stage = Path(local)
            init_dir = stage / "etc" / "init.d"
            init_dir.mkdir(parents=True)
            owned = stage / "usr" / "share" / "srunfusion"
            shutil.copytree(SCRIPTS, owned)
            legacy = init_dir / "srunfusion"
            legacy.write_text("existing service", encoding="utf-8")
            wifi = init_dir / "srunfusion-wifi"
            pppoe = init_dir / "srunfusion-pppoe"
            env = dict(os.environ, IPKG_INSTROOT=local, PKG_UPGRADE="0", IPKG_NO_SCRIPT="0")

            def invoke(kind, *args):
                return subprocess.run(
                    ["sh", "-c", BUILDER.CONTROL_SCRIPTS["srunfusion"][kind], kind, *args],
                    capture_output=True, text=True, env=env, timeout=5,
                )

            wifi.write_text("foreign service", encoding="utf-8")
            collision = invoke("postinst")
            self.assertNotEqual(collision.returncode, 0)
            self.assertEqual(wifi.read_text(encoding="utf-8"), "foreign service")
            self.assertFalse(pppoe.is_symlink())
            wifi.unlink()
            env["IPKG_NO_SCRIPT"] = "1"
            skipped = invoke("postinst")
            self.assertEqual(skipped.returncode, 0, skipped.stderr)
            self.assertFalse(pppoe.is_symlink())
            self.assertFalse(wifi.is_symlink())
            env["IPKG_NO_SCRIPT"] = "0"
            for _ in range(2):
                registered = invoke("postinst")
                self.assertEqual(registered.returncode, 0, registered.stderr)
                self.assertEqual(wifi.resolve(), owned / "init.d" / "srunfusion-wifi")
                self.assertEqual(pppoe.resolve(), owned / "init.d" / "srunfusion-pppoe")
            boot = stage / "etc" / "rc.d"
            boot.mkdir()
            self.assertFalse(list(boot.iterdir()))
            boot_link = boot / "S99srunfusion-wifi"
            boot_link.symlink_to("../init.d/srunfusion-wifi")
            upgrade = invoke("prerm", "upgrade")
            self.assertEqual(upgrade.returncode, 0, upgrade.stderr)
            self.assertTrue(boot_link.is_symlink())
            self.assertTrue(wifi.is_symlink())

            removed = invoke("prerm", "remove")
            self.assertEqual(removed.returncode, 0, removed.stderr)
            self.assertFalse(wifi.is_symlink())
            self.assertFalse(pppoe.is_symlink())
            self.assertFalse(boot_link.is_symlink())
            self.assertEqual(legacy.read_text(encoding="utf-8"), "existing service")

    @unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "requires a POSIX shell")
    def test_lease_hook_matches_interface_and_deconfig_cleans_before_link_probe(self):
        with tempfile.TemporaryDirectory() as local:
            root = Path(local)
            runtime = root / "dhcp"
            sys_class_net = root / "sys" / "class" / "net"
            fake_bin = root / "bin"
            runtime.mkdir(parents=True)
            (sys_class_net / "wlan0").mkdir(parents=True)
            fake_bin.mkdir()
            (sys_class_net / "wlan0" / "ifindex").write_text("9\n", encoding="ascii")
            fake_iw = fake_bin / "iw"
            fake_iw.write_text(
                "#!/bin/sh\n"
                "printf '%s\\n' 'Connected to AA:BB:CC:DD:EE:FF (on wlan0)'\n",
                encoding="ascii",
            )
            fake_iw.chmod(0o755)
            (runtime / "campus.request").write_text(
                "nonce-campus wlan0 9 aa:bb:cc:dd:ee:ff\n", encoding="ascii"
            )
            (runtime / "other.request").write_text(
                "nonce-other wlan0 9 aa:bb:cc:dd:ee:ff\n", encoding="ascii"
            )
            (runtime / "other.lease").write_text("old-other\n", encoding="ascii")

            def invoke(event, interface="wlan0", ip="10.86.192.10"):
                environment = os.environ.copy()
                environment.update({
                    "INTERFACE": "campus",
                    "interface": interface,
                    "ip": ip,
                    "PATH": str(fake_bin) + os.pathsep + environment["PATH"],
                    "SRUNFUSION_DHCP_RUNTIME": str(runtime),
                    "SRUNFUSION_SYS_CLASS_NET": str(sys_class_net),
                })
                return subprocess.run(
                    ["sh", "-c", '. "$1" "$2"', "lease-hook-test", str(LEASE_HOOK), event],
                    capture_output=True,
                    text=True,
                    env=environment,
                    timeout=5,
                )

            bound = invoke("bound")
            self.assertEqual(bound.returncode, 0, bound.stderr)
            self.assertEqual(
                (runtime / "campus.lease").read_text(encoding="ascii"),
                "nonce-campus wlan0 9 aa:bb:cc:dd:ee:ff 10.86.192.10\n",
            )
            self.assertEqual((runtime / "other.lease").read_text(encoding="ascii"), "old-other\n")

            (sys_class_net / "wlan0" / "ifindex").unlink()
            (sys_class_net / "wlan0").rmdir()
            deconfig = invoke("deconfig", interface="", ip="")
            self.assertEqual(deconfig.returncode, 0, deconfig.stderr)
            self.assertFalse((runtime / "campus.lease").exists())
            self.assertEqual((runtime / "other.lease").read_text(encoding="ascii"), "old-other\n")

    def test_luci_uses_one_resolved_python_interpreter(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        self.assertIn("local function python_bin()", controller)
        self.assertIn('nixio.execp(interpreter, "-X", "utf8", "/usr/bin/srunfusion.py", verb)', controller)
        self.assertIn('http.prepare_content("text/html; charset=utf-8")', controller)
        self.assertNotIn('nixio.execp("python3.9"', controller)

    def test_luci_account_form_is_top_level_and_maps_to_existing_credentials(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        template = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "view" / "srunfusion" / "status.htm"
        ).read_text(encoding="utf-8")
        self.assertIn('id="srunfusion-mobile-mode-bar"', template)
        self.assertIn('data-mobile-pick="wifi"', template)
        self.assertIn('data-mobile-pick="pppoe"', template)
        self.assertIn('id="srunfusion-wifi-form"', template)
        self.assertIn('id="srunfusion-wired-form"', template)
        self.assertIn('name="account_mode" value="wifi"', template)
        self.assertIn('name="account_mode" value="pppoe"', template)
        self.assertIn('name="account_username"', template)
        self.assertIn('name="account_password"', template)
        self.assertIn('name="account_profile"', template)
        self.assertIn('name="wifi_interface"', template)
        self.assertIn('name="wifi_network"', template)
        self.assertIn('wireless_networks', controller)
        self.assertIn('local function wireless_network_choices', controller)
        self.assertIn('local function validate_wireless_selection', controller)
        self.assertIn('所选 Wi-Fi 接口没有绑定到这个 DHCP 逻辑接口', controller)
        self.assertIn('data-interface=', template)
        self.assertIn('data-network=', template)
        self.assertIn('srunfusion-wireless-pair-warning', template)
        self.assertIn('syncWirelessPair', template)
        self.assertIn('data-auth-col="wifi"', template)
        self.assertIn('data-auth-col="pppoe"', template)
        self.assertIn('run_settings("pppoe-account-save", settings)', controller)
        self.assertIn('run_settings("wifi-save", settings)', controller)
        self.assertIn('local function account_profiles()', controller)
        self.assertIn('local function wireless_interfaces()', controller)
        self.assertIn('wireless_choices = wireless_discovery_status.candidates', controller)
        self.assertIn('PingFang SC', template)
        self.assertIn('local function wired_choice_label', template)
        self.assertIn('if name == "auto" then return "自动感应" end', template)
        self.assertNotIn('value="<%=escape(account_password', template)
        self.assertIn('physical_selection == name', template)
        self.assertNotIn('保存有线接口', template)
        self.assertIn('有线认证（PPPoE）', template)
        self.assertIn('无线认证（DHCP + Portal）', template)
        self.assertLess(template.index('id="srunfusion-wifi-username"'),
                        template.index('id="srunfusion-wifi-password"'))
        self.assertLess(template.index('id="srunfusion-wired-username"'),
                        template.index('id="srunfusion-wired-password"'))

    def test_ddns_feature_is_absent_from_cli_and_luci_package(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        template = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "view" / "srunfusion" / "status.htm"
        ).read_text(encoding="utf-8")
        source = (ROOT / "src" / "srunfusion.py").read_text(encoding="utf-8")
        self.assertNotIn("ddns", controller.lower())
        self.assertNotIn("ddns", template.lower())
        self.assertNotIn("ddns", source.lower())
        self.assertFalse((ROOT / "src" / "srunfusion_ddns.py").exists())

    def test_luci_wireless_profile_reference_does_not_duplicate_credentials(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        self.assertIn('settings.credential_source = wifi_draft.source', controller)
        self.assertIn('settings.credential_profile = wifi_draft.profile', controller)
        self.assertIn('if wifi_draft.source == "pppoe_profile" then', controller)
        self.assertIn('settings.username = ""', controller)
        self.assertIn('settings.password = ""', controller)

    def test_luci_wireless_discovery_cross_checks_ubus_and_iw(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        template = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "view" / "srunfusion" / "status.htm"
        ).read_text(encoding="utf-8")
        self.assertIn('util.ubus("network.wireless", "status", {})', controller)
        self.assertIn('util.ubus("network.interface", "dump", {})', controller)
        self.assertIn('sys.exec("iw dev 2>/dev/null")', controller)
        self.assertIn('candidate.runtime_type', controller)
        self.assertIn('candidate.conflicts', controller)
        self.assertIn('state = "multiple_matches"', controller)
        self.assertIn('state = "radio_shared"', controller)
        self.assertIn('state = "no_dhcp"', controller)
        self.assertIn('and iface.disabled ~= true and config.disabled ~= true', controller)
        self.assertIn('wireless_discovery = wireless_discovery_status', controller)
        self.assertIn('local wireless_choices = wireless_discovery_status.candidates or {}', controller)
        self.assertIn('merge_radio_fallback_choices', controller)
        self.assertIn('source = "saved"', controller)
        self.assertIn('wireless_discovery.candidates', template)
        self.assertIn('已配置，尚未运行', template)

    def test_wireless_timing_settings_are_validated_and_used(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "wifi.json"
            settings = {
                "network": "campus_wifi",
                "ssid": "校园网",
                "username": "test-user",
                "password": "example.",
                "portal_url": "http://10.1.88.4",
                "reconnect_delay": 5,
                "failure_cooldown": 45,
                "dhcp_timeout": 25,
            }
            result = self.invoke("wifi-save", path, settings)
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["reconnect_delay"], 5.0)
            self.assertEqual(saved["failure_cooldown"], 45.0)
            self.assertEqual(saved["dhcp_timeout"], 25.0)
            invalid = self.invoke("wifi-save", path, dict(settings, dhcp_timeout=0))
            self.assertNotEqual(invalid.returncode, 0)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), saved)

    def test_pppoe_interface_save_uses_current_profile_config(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "config.json"
            profile = {"id": "account", "unit": 11, "username": "test-id", "password": "not-real"}
            path.write_text(json.dumps({"version": "7.1", "profiles": [profile]}), encoding="utf-8")
            good = self.invoke("pppoe-interface-save", path, {"physical_interface": "eth0.4"})
            self.assertEqual(good.returncode, 0, good.stderr)
            self.assertEqual(self.invoke("pppoe-check", path).returncode, 0)
            before = path.read_bytes()
            saved = json.loads(before)
            self.assertEqual(saved["physical_interface"], "eth0.4")
            self.assertEqual(saved["profiles"][0]["password"], profile["password"])
            bad = self.invoke("pppoe-interface-save", path, {"physical_interface": "lan\n"})
            self.assertEqual(bad.returncode, 1)
            self.assertEqual(path.read_bytes(), before)

    def test_pppoe_account_save_initializes_routing_for_br_lan_when_missing(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "config.json"
            result = self.invoke("pppoe-account-save", path, {
                "username": "campus-user",
                "password": "campus-password",
                "physical_interface": "wan",
            })
            self.assertEqual(result.returncode, 0, result.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(saved["profiles"][0]["id"], "primary")
            self.assertEqual(saved["routing"]["lan_interface"], "br-lan")

    def test_pppoe_account_save_supports_dual_port_alias_weight_enabled_and_resource_url(self):
        with tempfile.TemporaryDirectory() as local:
            path = Path(local) / "config.json"
            first = self.invoke("pppoe-account-save", path, {
                "username": "campus-user-1",
                "password": "campus-password-1",
                "physical_interface": "auto",
                "profile_physical_interface": "eth0",
                "alias": "墙口1",
                "weight": 2,
                "enabled": True,
                "resource_url": "http://web.nchu.edu.cn/",
            })
            self.assertEqual(first.returncode, 0, first.stderr)
            second = self.invoke("pppoe-account-save", path, {
                "profile_id": "__new__",
                "username": "campus-user-2",
                "password": "campus-password-2",
                "profile_physical_interface": "eth3",
                "alias": "墙口2",
                "weight": 3,
                "enabled": True,
            })
            self.assertEqual(second.returncode, 0, second.stderr)
            saved = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(len(saved["profiles"]), 2)
            self.assertEqual(saved["profiles"][0]["physical_interface"], "eth0")
            self.assertEqual(saved["profiles"][0]["alias"], "墙口1")
            self.assertEqual(saved["profiles"][0]["weight"], 2)
            self.assertEqual(saved["profiles"][1]["id"], "account2")
            self.assertEqual(saved["profiles"][1]["physical_interface"], "eth3")
            self.assertEqual(saved["profiles"][1]["alias"], "墙口2")
            self.assertEqual(saved["profiles"][1]["weight"], 3)
            self.assertEqual(saved["resource_url"], "http://web.nchu.edu.cn/")
            bad = self.invoke("pppoe-account-save", path, {
                "profile_id": "account2",
                "weight": 999,
            })
            self.assertNotEqual(bad.returncode, 0)

    def test_openwrt_lease_hook_uses_lf_and_subshell_isolation(self):
        lease_hook = (
            OPENWRT / "packages" / "srunfusion" / "files" / "etc" / "udhcpc.user.d" / "95-srunfusion-lease"
        ).read_bytes()
        self.assertNotIn(b"\r", lease_hook)
        text = lease_hook.decode("utf-8")
        self.assertIn("(\n", text)
        self.assertIn(")\nreturn 0 2>/dev/null || exit 0", text)
        self.assertIn("tr 'A-Z' 'a-z'", text)
        self.assertNotIn("[:upper:]", text)

    def test_luci_controller_preserves_reconnect_enabled_and_unified_preferences(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        self.assertIn("reconnect_enabled", controller)
        self.assertIn('if http.formvalue("time_sources") ~= nil then', controller)
        self.assertIn('if http.formvalue("time_bootstrap_protocol") ~= nil then', controller)
        self.assertIn('local existing_ipv6 = type(existing_pppoe.ipv6)', controller)

    def test_luci_filters_non_wired_interfaces_and_has_uci_wireless_fallback(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        self.assertIn("local function is_wired_interface(name)", controller)
        for prefix in ('"^wifi"', '"^ath"', '"^sit"', '"^gre"', '"^dummy"', '"^soc"'):
            self.assertIn(prefix, controller)
        self.assertIn("if is_wired_interface(name) then", controller)
        self.assertIn('local name = line:match("^%s*%d+:%s*([^:]+):%s*<")', controller)
        self.assertIn("if next(wireless_status) == nil then", controller)
        self.assertIn('pcall(require, "luci.model.uci")', controller)
        self.assertIn('["11axa"] = "5 GHz"', controller)

    def test_openwrt_luci_template_and_ipk_data_entries_use_lf_line_endings(self):
        import gzip
        import io
        import tarfile

        template_bytes = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "view" / "srunfusion" / "status.htm"
        ).read_bytes()
        self.assertNotIn(b"\r", template_bytes)
        with tempfile.TemporaryDirectory() as local:
            out = Path(local)
            source = ROOT / "dist" / "SrunFusion_1.0.5_linux_python.py"
            for pkg in ("srunfusion", "luci-app-srunfusion"):
                ipk = BUILDER.build_package(pkg, "7.1-1", "all", source, output=out)
                with tarfile.open(fileobj=io.BytesIO(gzip.decompress(ipk.read_bytes())), mode="r:*") as outer:
                    data_bytes = outer.extractfile("./data.tar.gz").read()
                with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data_bytes)), mode="r:*") as inner:
                    for member in inner.getmembers():
                        if member.isfile():
                            self.assertNotIn(b"\r", inner.extractfile(member).read(), member.name)

    def test_luci_supports_channel_probe_usb_nics_aggregation_and_resource_probe(self):
        controller = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "controller" / "srunfusion.lua"
        ).read_text(encoding="utf-8")
        template = (
            OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
            / "lua" / "luci" / "view" / "srunfusion" / "status.htm"
        ).read_text(encoding="utf-8")
        self.assertIn("probe_wifi_channels", controller)
        self.assertIn("is_usb_interface", controller)
        self.assertIn("probe_campus_resource", controller)
        self.assertIn("link_aggregation", template)
        self.assertIn("preferred_channel", template)
        self.assertIn("channel_strict", template)
        self.assertIn("USB", template)

    def test_native_zero_python_ipk_and_init_integration(self):
        with tempfile.TemporaryDirectory() as local:
            output = Path(local)
            fake_elf = b"\x7fELF\x02\x01\x01\x00" + b"\r\n\x00" * 16
            binary = output / "srun"
            binary.write_bytes(fake_elf)
            srun_ipk = BUILDER.build_package("srunfusion", "7.1-1", "aarch64_cortex-a53", binary, output=output, runtime="native")
            luci_ipk = BUILDER.build_package("luci-app-srunfusion", "7.1-1", "aarch64_cortex-a53", binary, output=output, runtime="native")
            self.assertEqual(srun_ipk.name, "SrunFusion_7.1-1_aarch64_cortex-a53.ipk")
            self.assertEqual(luci_ipk.name, "SrunFusion_7.1-1_luci_all.ipk")
            with tarfile.open(srun_ipk, "r:gz") as archive:
                control_bytes = archive.extractfile("./control.tar.gz").read()
                data_bytes = archive.extractfile("./data.tar.gz").read()
            with tarfile.open(fileobj=BytesIO(control_bytes), mode="r:gz") as archive:
                control_text = archive.extractfile("./control").read().decode("utf-8")
                self.assertIn("Architecture: aarch64_cortex-a53", control_text)
                self.assertIn("Depends: ppp, ppp-mod-pppoe, curl\n", control_text)
                self.assertNotIn("python3", control_text)
            with tarfile.open(fileobj=BytesIO(data_bytes), mode="r:gz") as archive:
                names = set(archive.getnames())
                self.assertIn("./usr/bin/srunfusion", names)
                self.assertNotIn("./usr/bin/srunfusion.py", names)
                self.assertEqual(archive.extractfile("./usr/bin/srunfusion").read(), fake_elf)
                self.assertEqual(archive.getmember("./usr/bin/srunfusion").mode, 0o755)
                pppoe_init = archive.extractfile("./usr/share/srunfusion/init.d/srunfusion-pppoe").read().decode("utf-8")
                wifi_init = archive.extractfile("./usr/share/srunfusion/init.d/srunfusion-wifi").read().decode("utf-8")
                self.assertIn("/usr/bin/srunfusion pppoe-check", pppoe_init)
                self.assertIn("/usr/bin/srunfusion daemon", pppoe_init)
                self.assertIn("/usr/bin/srunfusion wifi-check", wifi_init)
                self.assertIn("/usr/bin/srunfusion wifi-daemon", wifi_init)
                for member in archive.getmembers():
                    if member.isfile() and member.name != "./usr/bin/srunfusion":
                        self.assertNotIn(b"\r", archive.extractfile(member).read(), member.name)
            controller = (
                OPENWRT / "packages" / "luci-app-srunfusion" / "files" / "usr" / "lib"
                / "lua" / "luci" / "controller" / "srunfusion.lua"
            ).read_text(encoding="utf-8")
            self.assertIn("local function native_bin()", controller)
            self.assertIn('nixio.execp(native, verb)', controller)

    def test_compiled_go_native_cli_settings_match_python(self):
        go_bin = shutil.which("go") or r"C:\Program Files\Go\bin\go.exe"
        if not Path(go_bin).is_file():
            self.skipTest("go compiler unavailable")
        with tempfile.TemporaryDirectory() as local:
            root = Path(local)
            exe = root / ("srunfusion.exe" if os.name == "nt" else "srunfusion")
            build = subprocess.run(
                [go_bin, "build", "-o", str(exe), "."],
                cwd=ROOT / "native",
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(build.returncode, 0, build.stderr)

            def run_go(action, cfg_path, data=None):
                return subprocess.run(
                    [str(exe), action, "--config", str(cfg_path)],
                    input=json.dumps(data) if data is not None else "",
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    timeout=10,
                )

            ver = run_go("version", root / "none.json")
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertFalse(json.loads(ver.stdout)["python_required"])

            wifi_path = root / "wifi.json"
            self.assertEqual(run_go("wifi-save", wifi_path, {
                "network": "campus_wifi",
                "ssid": "校园网",
                "username": "test-user",
                "password": "example ' $ password",
                "portal_url": "http://10.1.88.4",
            }).returncode, 0)
            self.assertEqual(run_go("wifi-check", wifi_path).returncode, 0)

            pppoe_path = root / "config.json"
            res1 = run_go("pppoe-account-save", pppoe_path, {
                "username": "campus-user-1",
                "password": "campus-password-1",
                "physical_interface": "auto",
                "profile_physical_interface": "eth0",
                "alias": "墙口1",
                "weight": 2,
                "enabled": True,
                "resource_url": "http://web.nchu.edu.cn/",
            })
            self.assertEqual(res1.returncode, 0, res1.stderr)
            res2 = run_go("pppoe-account-save", pppoe_path, {
                "profile_id": "__new__",
                "username": "campus-user-2",
                "password": "campus-password-2",
                "profile_physical_interface": "eth3",
                "alias": "墙口2",
                "weight": 3,
            })
            self.assertEqual(res2.returncode, 0, res2.stderr)
            saved = json.loads(pppoe_path.read_text(encoding="utf-8"))
            self.assertEqual([p["id"] for p in saved["profiles"]], ["primary", "account2"])
            self.assertEqual(saved["profiles"][1]["physical_interface"], "eth3")
            self.assertEqual(saved["profiles"][1]["weight"], 3)
            self.assertEqual(run_go("pppoe-check", pppoe_path).returncode, 0)

            res3 = run_go("preferences-save", pppoe_path, {
                "connection_policy": "both",
                "connection_policy_aggregate": True,
                "routing_policy": "balanced",
                "routing_wireless_weight": 5,
                "ipv6_mode": "auto",
                "ipv6_configure_lan": True,
                "time_sources": "",
            })
            self.assertEqual(res3.returncode, 0, res3.stderr)
            saved2 = json.loads(pppoe_path.read_text(encoding="utf-8"))
            self.assertTrue(saved2["connection_policy"]["aggregate"])
            self.assertEqual(saved2["routing"]["wireless_weight"], 5)
            self.assertEqual(len(saved2["time"]["sources"]), 3)

    def test_build_ipk_cli_accepts_underscore_openwrt_architectures(self):
        with tempfile.TemporaryDirectory() as local:
            out = Path(local)
            binary = out / "srun"
            binary.write_bytes(b"\x7fELF" + b"\x00" * 64)
            old_out = BUILDER.OUTPUT
            try:
                BUILDER.OUTPUT = out
                old_argv = sys.argv
                sys.argv = [
                    "build-ipk.py",
                    "--runtime",
                    "native",
                    "--architecture",
                    "aarch64_cortex-a53",
                    "--binary",
                    str(binary),
                ]
                self.assertEqual(BUILDER.main(), 0)
                self.assertTrue((out / "SrunFusion_1.0.5-1_aarch64_cortex-a53.ipk").is_file())
                self.assertTrue((out / "SrunFusion_1.0.5-1_luci_all.ipk").is_file())
            finally:
                sys.argv = old_argv
                BUILDER.OUTPUT = old_out
