import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('srunfusion_preflight', Path(__file__).resolve().parents[1] / 'packaging/preflight.py')
preflight = importlib.util.module_from_spec(spec)
spec.loader.exec_module(preflight)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.pppd = str(Path(self.temp.name) / 'pppd')
        Path(self.pppd).write_text('test')
        os.chmod(self.pppd, 0o700)
        self.config = {'profiles': [{'id': 'a', 'enabled': True, 'ipv6_enabled': False}],
                       'physical_interface': 'eth0', 'routing': {'enabled': True},
                       'time': {'sources': ['ntp://10.1.1.1']}}

    def check(self, which=lambda name: '/bin/' + name, exists=lambda path: True, dnsmasq_configs=None):
        return preflight.check(self.config, self.pppd, '/test/plugin', which=which,
                               exists=exists, dnsmasq_configs=dnsmasq_configs)

    def test_only_enabled_modules_require_dependencies(self):
        value = self.check()
        self.assertNotIn('dnsmasq', value['required_commands'])
        self.assertNotIn('odhcp6c', value['required_commands'])
        self.assertNotIn('curl', value['required_commands'])
        self.config['ipv6'] = {'mode': 'auto', 'configure_lan': True}
        with self.assertRaisesRegex(OSError, 'odhcp6c'):
            self.check(which=lambda name: None if name == 'odhcp6c' else '/bin/' + name)

    def test_physical_interface_and_pppoe_plugin_are_checked_before_cutover(self):
        with self.assertRaisesRegex(OSError, '物理WAN接口'):
            self.check(exists=lambda path: not path.startswith('/sys/class/net/'))
        with self.assertRaisesRegex(OSError, 'PPPoE插件'):
            self.check(exists=lambda path: path != '/test/plugin')

    def test_each_enabled_profile_interface_is_checked(self):
        self.config['profiles'].append({
            'id': 'b', 'enabled': True, 'ipv6_enabled': False,
            'physical_interface': 'eth1'
        })
        def exists(path):
            return path != '/sys/class/net/eth1'
        with self.assertRaisesRegex(OSError, '物理WAN接口'):
            self.check(exists=exists)

    def test_dns_snippet_must_be_in_actual_running_dnsmasq_confdir(self):
        conf = Path(self.temp.name) / 'dnsmasq.conf'
        self.config['dns'] = {'enabled': True, 'servers': ['10.1.1.1'], 'snippet_dir': self.temp.name + '/snippets'}
        conf.write_text('conf-dir=/unrelated\n')
        with self.assertRaisesRegex(OSError, '片段目录'):
            self.check(dnsmasq_configs=[str(conf)])
        conf.write_text('conf-dir=' + self.config['dns']['snippet_dir'] + '\n')
        self.assertEqual(self.check(dnsmasq_configs=[str(conf)])['state'], 'preflight_passed')

    def test_dns_upstreams_are_validated_without_service_restart(self):
        self.config['dns'] = {'enabled': True, 'servers': ['not-an-ip']}
        with self.assertRaises(ValueError):
            self.check(dnsmasq_configs=[])

    def test_dns_campus_only_mode_passes_preflight_without_global_servers(self):
        conf = Path(self.temp.name) / 'dnsmasq.conf'
        snippet_dir = self.temp.name + '/snippets'
        conf.write_text('conf-dir=' + snippet_dir + '\n')
        self.config['dns'] = {'enabled': True, 'campus_only': True, 'servers': [],
                              'campus_enabled': True, 'snippet_dir': snippet_dir}
        self.assertEqual(self.check(dnsmasq_configs=[str(conf)])['state'], 'preflight_passed')
        self.config['dns']['campus_enabled'] = False
        with self.assertRaises(ValueError):
            self.check(dnsmasq_configs=[str(conf)])

    def test_actual_dnsmasq_process_selects_config_not_stale_glob(self):
        process = Path(self.temp.name) / '123'
        process.mkdir()
        (process / 'cmdline').write_bytes(b'/usr/sbin/dnsmasq\0-C\0/var/etc/current.conf\0-k\0')
        other = Path(self.temp.name) / '456'
        other.mkdir()
        (other / 'cmdline').write_bytes(b'/bin/sh\0-C\0/var/etc/unrelated.conf\0')
        self.assertEqual(preflight.active_dnsmasq_configs(self.temp.name), ['/var/etc/current.conf'])


if __name__ == '__main__':
    unittest.main()
