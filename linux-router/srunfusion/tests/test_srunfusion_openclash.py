import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from src.srunfusion_dns import DNSManager
from src.srunfusion_openclash import (
    BEGIN_MARKER,
    OpenClashManager,
    detect_fwmark_conflicts,
)


class FakeOpenClashUCI:
    def __init__(self, installed=True, section="config", values=None):
        self.installed = installed
        self.section = section
        self.values = dict(values or {})
        self.commits = 0

    def export(self):
        lines = ["package openclash", "", f"config openclash '{self.section}'"]
        for key in sorted(self.values):
            lines.append(f"\toption {key} '{self.values[key]}'")
        return "\n".join(lines) + "\n"

    def __call__(self, argv, **kwargs):
        if argv == ["uci", "-q", "export", "openclash"]:
            if not self.installed:
                return SimpleNamespace(returncode=1, stdout="", stderr="Entry not found")
            return SimpleNamespace(returncode=0, stdout=self.export(), stderr="")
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


if __name__ == "__main__":
    unittest.main()
