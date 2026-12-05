import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from src.srunfusion_dns import DNSManager


class DNSManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.commands = []
        self.exit = 0
        self.config = {'dns': {'enabled': True, 'servers': ['10.1.1.1', '8.8.8.8'],
                               'snippet_dir': self.temp.name}}
        self.manager = DNSManager(self.config, self.temp.name + '/runtime', self.run_command)

    def run_command(self, args, **kwargs):
        self.commands.append(args)
        return SimpleNamespace(returncode=self.exit)

    def test_cold_boot_creates_own_upstreams_and_restart_adopts_without_restarting_dns(self):
        self.assertEqual(self.manager.apply()['state'], 'applied')
        body = Path(self.manager.path).read_text()
        self.assertIn('server=10.1.1.1\n', body)
        self.assertIn('server=8.8.8.8\n', body)
        self.assertIn('server=/nchu.edu.cn/10.1.1.1\n', body)
        self.assertIn('rebind-domain-ok=/nchu.edu.cn/\n', body)
        resumed = DNSManager(self.config, self.temp.name + '/runtime', self.run_command)
        resumed.apply()
        self.assertEqual(len(self.commands), 1)
        resumed.cleanup()
        self.assertFalse(os.path.exists(self.manager.path))
        self.assertEqual(len(self.commands), 2)

    def test_other_dns_policy_and_concurrent_user_change_are_preserved(self):
        other = Path(self.temp.name) / 'user.conf'
        other.write_text('server=1.1.1.1\n')
        self.manager.apply()
        Path(self.manager.path).write_text('user-edited\n')
        self.manager.cleanup()
        self.assertEqual(other.read_text(), 'server=1.1.1.1\n')
        self.assertEqual(Path(self.manager.path).read_text(), 'user-edited\n')

    def test_failed_dns_load_is_retried_and_not_reported_applied(self):
        self.exit = 1
        with self.assertRaises(OSError):
            self.manager.apply()
        self.exit = 0
        self.assertEqual(self.manager.apply()['state'], 'applied')
        self.assertEqual(len(self.commands), 2)

    def test_disabled_does_not_change_files_or_services(self):
        self.manager.config['enabled'] = False
        self.assertEqual(self.manager.apply()['state'], 'preserved')
        self.assertEqual(os.listdir(self.temp.name), [])
        self.assertEqual(self.commands, [])

    def test_campus_names_do_not_depend_on_general_upstream_order(self):
        self.manager.config['servers'] = ['223.5.5.5', '10.1.1.1']
        self.manager.apply()
        body = Path(self.manager.path).read_text()
        self.assertLess(body.index('server=223.5.5.5'), body.index('server=10.1.1.1'))
        self.assertIn('server=/nchu.edu.cn/10.1.1.1\n', body)

    def test_campus_resolver_can_be_changed_or_disabled(self):
        self.manager.config.update(campus_server='10.2.2.2', campus_domains=['private.example'])
        self.manager.apply()
        self.assertIn('server=/private.example/10.2.2.2\n', Path(self.manager.path).read_text())
        self.manager.config['campus_enabled'] = False
        self.manager.apply()
        self.assertNotIn('server=/', Path(self.manager.path).read_text())

    def test_invalid_campus_rule_does_not_write_or_restart_dns(self):
        self.manager.config['campus_domains'] = ['nchu.edu.cn\nserver=1.1.1.1']
        with self.assertRaises(ValueError):
            self.manager.apply()
        self.assertEqual(self.commands, [])
        self.assertFalse(os.path.exists(self.manager.path))


if __name__ == '__main__':
    unittest.main()
