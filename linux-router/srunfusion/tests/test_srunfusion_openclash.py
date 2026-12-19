import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from src.srunfusion_dns import DNSManager
from src.srunfusion_openclash import (
    BEGIN_MARKER,
    END_MARKER,
    OpenClashManager,
    detect_fwmark_conflicts,
    inspect_openclash,
)


class FakeOpenClashUCI:
    def __init__(self, installed=True, section="config", values=None, extra_uci="", packages=None, rules_out=""):
        self.installed = installed
        self.section = section
        self.values = dict(values or {})
        self.extra_uci = extra_uci
        self.packages = dict(packages or {})
        self.rules_out = rules_out
        self.commits = 0

    def export(self):
        lines = ["package openclash", "", f"config openclash '{self.section}'"]
        for key in sorted(self.values):
            lines.append(f"\toption {key} '{self.values[key]}'")
        out = "\n".join(lines) + "\n"
        if self.extra_uci:
            out += "\n" + self.extra_uci.rstrip("\n") + "\n"
        return out

    def __call__(self, argv, **kwargs):
        if argv == ["uci", "-q", "export", "openclash"]:
            if not self.installed:
                return SimpleNamespace(returncode=1, stdout="", stderr="Entry not found")
            return SimpleNamespace(returncode=0, stdout=self.export(), stderr="")
        if len(argv) == 4 and argv[:3] == ["uci", "-q", "export"]:
            if argv[3] in self.packages:
                return SimpleNamespace(returncode=0, stdout=self.packages[argv[3]], stderr="")
            return SimpleNamespace(returncode=1, stdout="", stderr="Entry not found")
        if argv == ["ip", "-4", "rule", "show"]:
            return SimpleNamespace(returncode=0, stdout=self.rules_out, stderr="")
        if len(argv) == 3 and argv[:2] == ["uci", "set"]:
            k, v = argv[2].split("=", 1)
            prefix = f"openclash.{self.section}."
            if k.startswith(prefix):
                self.values[k[len(prefix):]] = v
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if len(argv) == 4 and argv[:3] == ["uci", "-q", "delete"]:
            k = argv[3]
            prefix = f"openclash.{self.section}."
            if k.startswith(prefix):
                self.values.pop(k[len(prefix):], None)
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        if argv == ["uci", "commit", "openclash"]:
            self.commits += 1
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")


class OpenClashCoexistenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.custom_dir = Path(self.temp.name) / "custom"
        self.custom_dir.mkdir()
        self.runtime = Path(self.temp.name) / "runtime"

    def test_disabled_or_not_installed_never_mutates_files_or_uci(self):
        uci = FakeOpenClashUCI(installed=True, values={"custom_name_policy": "0"})
        mgr = OpenClashManager({"dns": {"openclash_sync": False, "openclash_dir": str(self.custom_dir)}},
                               str(self.runtime), runner=uci)
        self.assertEqual(mgr.apply()["state"], "disabled")
        self.assertEqual(uci.commits, 0)
        self.assertEqual(list(self.custom_dir.iterdir()), [])

        uci.installed = False
        mgr2 = OpenClashManager({"dns": {"openclash_sync": True, "openclash_dir": str(self.custom_dir)}},
                                str(self.runtime), runner=uci)
        self.assertEqual(mgr2.apply()["state"], "not_installed")
        self.assertEqual(uci.commits, 0)

    def test_sync_idempotent_dedup_indented_rules_and_cas_rollback(self):
        uci = FakeOpenClashUCI(installed=True, values={
            "custom_name_policy": "0",
            "custom_fakeip_filter": "0",
            "enable_custom_clash_rules": "0",
        })
        policy = self.custom_dir / "openclash_custom_domain_dns_policy.list"
        fake_filter = self.custom_dir / "openclash_custom_fake_filter.list"
        rules = self.custom_dir / "openclash_custom_rules.list"
        policy.write_text("# user\n'*.lan': '192.168.1.1:53'\n", encoding="utf-8")
        fake_filter.write_text("*.lan\n+.custom.example\n", encoding="utf-8")
        rules.write_text("script:\nrules:\n  - DOMAIN-SUFFIX,user.example,DIRECT\n", encoding="utf-8")

        cfg = {
            "routing": {"extra_excluded_cidrs": ["100.35.0.0/16"]},
            "dns": {
                "enabled": True,
                "campus_only": True,
                "campus_enabled": True,
                "campus_server": "10.1.1.1",
                "campus_domains": ["nchu.edu.cn", "campus.local"],
                "openclash_sync": True,
                "openclash_direct_rules": True,
                "openclash_edu_fallback": True,
                "openclash_dir": str(self.custom_dir),
            },
        }
        mgr = OpenClashManager(cfg, str(self.runtime), runner=uci)
        first = mgr.apply()
        self.assertEqual(first["state"], "applied")
        self.assertTrue(first["changed"])
        self.assertEqual(uci.commits, 1)

        policy_text = policy.read_text(encoding="utf-8")
        self.assertEqual(policy_text.count("'*.lan':"), 1)
        self.assertIn("'*.local': '127.0.0.1:53'", policy_text)
        self.assertIn("'+.nchu.edu.cn': '10.1.1.1'", policy_text)
        self.assertIn("'+.campus.local': '10.1.1.1'", policy_text)
        self.assertIn("'+.edu.cn': '10.1.1.1'", policy_text)

        rules_text = rules.read_text(encoding="utf-8")
        self.assertIn("  - DOMAIN-SUFFIX,nchu.edu.cn,DIRECT\n", rules_text)
        self.assertIn("  - IP-CIDR,10.1.1.1/32,DIRECT,no-resolve\n", rules_text)
        self.assertIn("  - IP-CIDR,100.35.0.0/16,DIRECT,no-resolve\n", rules_text)
        self.assertIn("  - DOMAIN-SUFFIX,user.example,DIRECT\n", rules_text)

        second = mgr.apply()
        self.assertFalse(second["changed"])
        self.assertEqual(uci.commits, 1)

        # Toggle direct rules off -> restores custom_rules only.
        cfg["dns"]["openclash_direct_rules"] = False
        mgr.apply()
        self.assertNotIn(BEGIN_MARKER, rules.read_text(encoding="utf-8"))
        self.assertIn("user.example", rules.read_text(encoding="utf-8"))
        self.assertEqual(uci.values["enable_custom_clash_rules"], "0")
        self.assertEqual(uci.values["custom_name_policy"], "1")

        # User edits policy & UCI externally; cleanup preserves both.
        policy.write_text(policy_text + "# keep user comment\n", encoding="utf-8")
        uci.values["custom_fakeip_filter"] = "user_override"
        mgr.cleanup()
        cleaned = policy.read_text(encoding="utf-8")
        self.assertNotIn(BEGIN_MARKER, cleaned)
        self.assertIn("# keep user comment", cleaned)
        self.assertEqual(uci.values["custom_name_policy"], "0")
        self.assertEqual(uci.values["custom_fakeip_filter"], "user_override")
        self.assertFalse((self.runtime / "openclash.json").exists())

    def test_dns_manager_syncs_and_rolls_back_openclash_when_dnsmasq_disabled(self):
        uci = FakeOpenClashUCI(installed=True, values={})
        dns_mgr = DNSManager(
            {"dns": {"enabled": False, "openclash_sync": True, "openclash_dir": str(self.custom_dir)}},
            str(self.runtime),
            runner=uci,
        )
        res = dns_mgr.apply()
        self.assertEqual(res["state"], "preserved")
        self.assertEqual(res["openclash"]["state"], "applied")
        dns_mgr.cleanup()
        self.assertEqual(list(self.custom_dir.iterdir()), [])
        self.assertNotIn("custom_name_policy", uci.values)

    def test_malformed_markers_fail_closed(self):
        uci = FakeOpenClashUCI(installed=True, values={})
        policy = self.custom_dir / "openclash_custom_domain_dns_policy.list"
        broken = f"{BEGIN_MARKER}\n'+.nchu.edu.cn': '10.1.1.1'\n"
        policy.write_text(broken, encoding="utf-8")
        mgr = OpenClashManager({"dns": {"openclash_sync": True, "openclash_dir": str(self.custom_dir)}},
                               str(self.runtime), runner=uci)
        with self.assertRaises(ValueError):
            mgr.apply()
        self.assertEqual(policy.read_text(encoding="utf-8"), broken)
        self.assertEqual(uci.commits, 0)

    def test_detect_fwmark_conflicts_skips_own_and_masked_rules(self):
        rules = (
            "11010: from all fwmark 0xb0000/0xff0000 lookup 17110\n"
            "13010: from all fwmark 0xb0000/0xff0000 lookup 18110\n"
            "32765: from all fwmark 0x162 lookup 354\n"
            "32766: from all fwmark 0x162/0xffff lookup 354\n"
        )
        conflicts = detect_fwmark_conflicts(rules)
        self.assertEqual(conflicts, ["32765: from all fwmark 0x162 lookup 354"])

    def test_overwrite_sync_idempotent_preserves_user_lines_and_rolls_back(self):
        uci = FakeOpenClashUCI(installed=True, values={"enable_meta_sniffer": "1"})
        overwrite = self.custom_dir / "openclash_custom_overwrite.sh"
        orig = (
            "#!/bin/sh\n"
            ". /usr/share/openclash/ruby.sh\n"
            ". /usr/share/openclash/log.sh\n\n"
            "CONFIG_FILE=\"$1\"\n"
            "ruby_edit \"$CONFIG_FILE\" \"['user']\" \"'keep'\"\n"
            "exit 0\n"
        )
        overwrite.write_text(orig, encoding="utf-8")
        checks = []

        def fake_check(path):
            checks.append(path)

        cfg = {
            "dns": {
                "enabled": False,
                "campus_server": "10.1.1.1",
                "campus_domains": ["nchu.edu.cn"],
                "openclash_sync": False,
                "openclash_overwrite_sync": True,
                "openclash_enforce_bootstrap_dns": True,
                "openclash_strip_geosite_cn": True,
                "openclash_dir": str(self.custom_dir),
            }
        }
        mgr = OpenClashManager(cfg, str(self.runtime), runner=uci, shell_check=fake_check)
        first = mgr.apply()
        self.assertEqual(first["state"], "applied")
        self.assertTrue(first["changed"])
        self.assertTrue(first["overwrite_sync"])
        self.assertEqual(len(checks), 1)
        self.assertEqual(uci.commits, 0)

        body = overwrite.read_text(encoding="utf-8")
        self.assertLess(body.index(BEGIN_MARKER), body.index(END_MARKER))
        self.assertLess(body.index(END_MARKER), body.rindex("\nexit 0\n"))
        self.assertIn(
            'write_ruby_part "threads.each(&:join); threads.clear; yaml_file_path=\'$_sf_cfg\'; if Value.is_a?(Hash); sf_val = Value; $_sf_rb; end; nil"',
            body,
        )
        self.assertIn("sf_val['dns'] = {} unless sf_val['dns'].is_a?(Hash);", body)
        self.assertIn("sf_val['dns']['default-nameserver'] = ['10.1.1.1'];", body)
        self.assertIn("sf_val['dns']['proxy-server-nameserver'] = ['10.1.1.1'];", body)
        self.assertIn("_f.delete('geosite:cn') if _f.is_a?(Array)", body)
        self.assertIn("ruby -ryaml", body)
        # Regression guard simulating /etc/init.d/openclash:3616-3618 grep + sed pipeline.
        sf_rb_expr = ""
        write_ruby_payload = ""
        for line in body.splitlines():
            trimmed = line.strip()
            if trimmed.startswith('_sf_rb="') and trimmed.endswith('"'):
                sf_rb_expr = trimmed[len('_sf_rb="'):-1]
            if trimmed.startswith('write_ruby_part "') and trimmed.endswith('"'):
                write_ruby_payload = trimmed[len('write_ruby_part "'):-1]
        self.assertTrue(sf_rb_expr and write_ruby_payload)
        expanded = write_ruby_payload.replace("$_sf_cfg", "/tmp/config.yaml").replace("$_sf_rb", sf_rb_expr)
        self.assertIn("yaml_file_path='/tmp/config.yaml'", expanded)
        self.assertNotIn("YAML.load_file", expanded)
        self.assertNotIn("File.open", expanded)
        sed_out = expanded
        if sed_out.startswith("threads << Thread.new do "):
            sed_out = sed_out[len("threads << Thread.new do "):]
        if sed_out.endswith(" end"):
            sed_out = sed_out[:-len(" end")]
        self.assertTrue(sed_out.endswith("; end; nil"), sed_out)

        second = mgr.apply()
        self.assertFalse(second["changed"])
        self.assertEqual(len(checks), 1)

        overwrite.write_text(body.replace("\nexit 0\n", "\n# user-kept-line\nexit 0\n"), encoding="utf-8")
        cfg["dns"]["openclash_overwrite_sync"] = False
        third = mgr.apply()
        self.assertEqual(third["state"], "disabled")
        cleaned = overwrite.read_text(encoding="utf-8")
        self.assertNotIn(BEGIN_MARKER, cleaned)
        self.assertIn("# user-kept-line", cleaned)
        self.assertTrue(cleaned.endswith("exit 0\n"))
        self.assertFalse((self.runtime / "openclash.json").exists())

    def test_overwrite_fail_closed_cases(self):
        uci = FakeOpenClashUCI(installed=True, values={})
        overwrite = self.custom_dir / "openclash_custom_overwrite.sh"
        cfg = {
            "dns": {
                "enabled": False,
                "campus_server": "10.1.1.1",
                "openclash_overwrite_sync": True,
                "openclash_enforce_bootstrap_dns": True,
                "openclash_dir": str(self.custom_dir),
            }
        }
        mgr = OpenClashManager(cfg, str(self.runtime), runner=uci, shell_check=lambda p: None)

        # Missing script -> fail-closed
        with self.assertRaises(FileNotFoundError):
            mgr.apply()
        self.assertFalse(overwrite.exists())

        # Non-ruby script -> fail-closed
        non_ruby = "#!/bin/sh\necho hi\nexit 0\n"
        overwrite.write_text(non_ruby, encoding="utf-8")
        with self.assertRaises(ValueError):
            mgr.apply()
        self.assertEqual(overwrite.read_text(encoding="utf-8"), non_ruby)

        # Early top-level exit -> fail-closed
        early = "#!/bin/sh\n. /usr/share/openclash/ruby.sh\nexit 1\nexit 0\n"
        overwrite.write_text(early, encoding="utf-8")
        with self.assertRaises(ValueError):
            mgr.apply()
        self.assertEqual(overwrite.read_text(encoding="utf-8"), early)

        # Failing sh -n -> original file untouched
        valid = "#!/bin/sh\n. /usr/share/openclash/ruby.sh\nexit 0\n"
        overwrite.write_text(valid, encoding="utf-8")

        def fail_check(path):
            raise ValueError("syntax error")

        mgr_bad = OpenClashManager(cfg, str(self.runtime), runner=uci, shell_check=fail_check)
        with self.assertRaises(ValueError):
            mgr_bad.apply()
        self.assertEqual(overwrite.read_text(encoding="utf-8"), valid)

    def test_inspect_openclash_multi_plugin_dns_pollution_diagnostics(self):
        snippet_dir = Path(self.temp.name) / "dnsmasq.d"
        snippet_dir.mkdir()
        (self.custom_dir / "openclash_custom_overwrite.sh").write_text(
            f"#!/bin/sh\n{BEGIN_MARKER}\n{END_MARKER}\nexit 0\n", encoding="utf-8"
        )
        (snippet_dir / "srunfusion-dns.conf").write_text("server=8.8.8.8\n", encoding="utf-8")
        (snippet_dir / "dnsmasq-ssrplus.conf").write_text(
            "server=/example.com/127.0.0.1#5335\nserver=127.0.0.1#5335\nserver=114.114.114.114\n",
            encoding="utf-8",
        )
        uci = FakeOpenClashUCI(
            installed=True,
            values={"custom_name_policy": "1", "enable_meta_sniffer": "0"},
            extra_uci=(
                "config dns_servers\n\toption enabled '1'\n\toption ip '114.114.114.114'\n\n"
                "config dns_servers\n\toption enabled '0'\n\toption ip '8.8.8.8'\n\n"
                "config dns_servers\n\toption enabled '1'\n\toption ip '10.1.1.1'\n"
            ),
            packages={
                "turboacc": "package turboacc\nconfig turboacc 'config'\n\toption dns_caching '1'\n",
                "mosdns": "package mosdns\nconfig mosdns 'config'\n\toption enabled '1'\n",
                "shadowsocksr": "package shadowsocksr\nconfig global\n\toption global_server 'cfg012345'\n",
                "passwall": "package passwall\nconfig global\n\toption enabled '0'\n",
            },
            rules_out="32765: from all fwmark 0x162 lookup 354\n",
        )
        cfg = {
            "dns": {
                "enabled": True,
                "campus_only": True,
                "campus_server": "10.1.1.1",
                "openclash_overwrite_sync": True,
                "openclash_strip_geosite_cn": True,
                "openclash_dir": str(self.custom_dir),
                "snippet_dir": str(snippet_dir),
            }
        }
        report = inspect_openclash(cfg, runner=uci)
        self.assertTrue(report["installed"])
        self.assertTrue(report["overwrite_exists"])
        self.assertTrue(report["overwrite_synced"])
        self.assertEqual(report["openclash_public_dns"], ["114.114.114.114"])
        self.assertEqual(report["dnsmasq_conflicts"], ["dnsmasq-ssrplus.conf: server=114.114.114.114"])
        self.assertTrue(report["turboacc_dns_caching"])
        self.assertEqual(report["other_dns_plugins"], ["mosdns", "shadowsocksr"])
        self.assertEqual(report["fwmark_conflicts"], ["32765: from all fwmark 0x162 lookup 354"])
        warnings_text = "\n".join(report["warnings"])
        for want in ("114.114.114.114", "geosite:cn", "TurboACC", "mosdns, shadowsocksr"):
            self.assertIn(want, warnings_text)
        self.assertTrue(report["bootstrap_dns_mitigated"])
        self.assertNotIn("OpenClash @dns_servers", warnings_text)

        # Without synced overwrite, @dns_servers warning is emitted.
        (self.custom_dir / "openclash_custom_overwrite.sh").unlink()
        report_unmitigated = inspect_openclash(cfg, runner=uci)
        self.assertFalse(report_unmitigated["bootstrap_dns_mitigated"])
        self.assertIn("OpenClash @dns_servers", "\n".join(report_unmitigated["warnings"]))

    def test_sync_normalizes_fwmark_in_custom_firewall_rules_and_cleans_up(self):
        fw_path = self.custom_dir / "openclash_custom_firewall_rules.sh"
        orig = "#!/bin/sh\necho user-fw >/dev/null\nexit 0\n"
        fw_path.write_text(orig, encoding="utf-8")
        uci = FakeOpenClashUCI(installed=True, section="config", values={})
        cfg = {
            "dns": {
                "openclash_sync": True,
                "campus_server": "10.1.1.1",
                "campus_domains": ["nchu.edu.cn"],
                "openclash_dir": str(self.custom_dir),
            }
        }
        mgr = OpenClashManager(cfg, str(self.runtime), runner=uci)
        res = mgr.apply()
        self.assertEqual(res["state"], "applied")
        body = fw_path.read_text(encoding="utf-8")
        self.assertIn("echo user-fw >/dev/null", body)
        self.assertIn("fwmark 0x162/0xffff lookup 354", body)
        self.assertLess(body.index(END_MARKER), body.rindex("exit 0"))
        self.assertTrue(inspect_openclash(cfg, runner=uci)["firewall_rules_synced"])
        mgr.cleanup()
        self.assertEqual(fw_path.read_text(encoding="utf-8"), orig)


if __name__ == "__main__":
    unittest.main()
