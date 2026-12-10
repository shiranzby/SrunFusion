import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from srunfusion import migrate_srun71_config
from srunfusion_core import load_config

CLI = ROOT / "dist" / "SrunFusion_1.0.3_linux_python.py"


def _write_legacy_config(base_dir: Path):
    src = base_dir / "srun71" / "config.json"
    src.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "version": "7.1",
        "physical_interface": "eth0",
        "profiles": [
            {
                "id": "primary",
                "label": "主账号",
                "alias": "宿舍主力",
                "username": "20230001@stu.nchu.edu.cn",
                "password": "super-secret-pass-71",
                "unit": 10,
                "weight": 2,
                "mac": "02:11:22:33:44:55",
                "enabled": True,
                "ipv6_enabled": True,
            },
            {
                "id": "backup",
                "label": "副账号",
                "username": "20230002@stu.nchu.edu.cn",
                "password": "backup-secret-pass-71",
                "unit": 11,
                "weight": 1,
                "mac": "02:11:22:33:44:66",
                "enabled": False,
                "ipv6_enabled": False,
            },
        ],
        "time": {
            "sources": ["ntp://10.1.1.1", "http://10.1.88.4/"],
            "bootstrap_protocol": "srun3",
            "refresh_seconds": 1800,
        },
        "routing": {
            "enabled": True,
            "policy": "balanced",
            "lan_interface": "br-lan",
            "lan_network": "192.168.6.0/24",
        },
        "dns": {
            "enabled": True,
            "servers": ["10.1.1.1", "8.8.8.8"],
            "campus_enabled": True,
            "campus_server": "10.1.1.1",
            "campus_domains": ["nchu.edu.cn"],
        },
        "ipv6": {
            "mode": "auto",
            "upstream_profile": "primary",
            "lan_interface": "br-lan",
            "configure_lan": True,
        },
    }
    raw = json.dumps(payload, ensure_ascii=False, indent=2)
    src.write_text(raw, encoding="utf-8")
    return src, raw


class MigrateSrun71Tests(unittest.TestCase):
    def test_dry_run_and_safe_migration_preserves_source_and_hides_credentials(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src, orig_raw = _write_legacy_config(base)
            (src.parent / "wifi.json").write_text("{}", encoding="utf-8")
            dst = base / "srunfusion" / "config.json"

            dry = migrate_srun71_config(str(src), str(dst), dry_run=True)
            self.assertEqual(dry["state"], "dry_run")
            self.assertFalse(dst.exists())
            self.assertTrue(dry["source_preserved"])
            self.assertTrue(dry["legacy_wifi_config_detected"])
            dry_text = json.dumps(dry, ensure_ascii=False)
            for secret in ("super-secret-pass-71", "backup-secret-pass-71", "20230001@stu.nchu.edu.cn"):
                self.assertNotIn(secret, dry_text)

            res = migrate_srun71_config(str(src), str(dst), dry_run=False)
            self.assertEqual(res["state"], "migrated")
            self.assertTrue(dst.exists())
            self.assertEqual(src.read_text(encoding="utf-8"), orig_raw)

            migrated = load_config(str(dst))
            self.assertEqual(migrated["version"], "1.0")
            self.assertEqual(len(migrated["profiles"]), 2)
            self.assertEqual(migrated["profiles"][0]["password"], "super-secret-pass-71")
            self.assertEqual(migrated["profiles"][0]["unit"], 10)
            self.assertEqual(migrated["profiles"][0]["weight"], 2)
            self.assertEqual(migrated["profiles"][0]["mac"], "02:11:22:33:44:55")
            self.assertEqual(migrated["dns"]["servers"], ["10.1.1.1"])
            self.assertFalse(migrated["dns"].get("openclash_sync", False))

            with self.assertRaises(ValueError):
                migrate_srun71_config(str(src), str(dst), dry_run=False, openclash_preset=True, force=False)

    def test_single_file_cli_openclash_preset_migration(self):
        if not CLI.exists():
            self.skipTest("single-file CLI not built")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            src, orig_raw = _write_legacy_config(base)
            dst = base / "srunfusion" / "config.json"

            proc = subprocess.run(
                [sys.executable, str(CLI), "migrate-srun71", "--source", str(src), "--config", str(dst), "--openclash-preset"],
                capture_output=True, text=True, timeout=15, check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["state"], "migrated")
            self.assertTrue(report["openclash_preset"])
            self.assertEqual(src.read_text(encoding="utf-8"), orig_raw)

            saved = load_config(str(dst))
            for key in (
                "enabled", "campus_only", "campus_enabled",
                "openclash_sync", "openclash_direct_rules",
                "openclash_overwrite_sync", "openclash_enforce_bootstrap_dns",
                "openclash_strip_geosite_cn",
            ):
                self.assertTrue(saved["dns"][key], key)
            self.assertEqual(saved["dns"]["servers"], [])
            self.assertEqual(saved["routing"]["passthrough_marks"], ["0x162/0xffff"])
            dst_text = dst.read_text(encoding="utf-8").lower()
            for private_name in ("shyvps", "tianrunyi"):
                self.assertNotIn(private_name, dst_text)


if __name__ == "__main__":
    unittest.main()
