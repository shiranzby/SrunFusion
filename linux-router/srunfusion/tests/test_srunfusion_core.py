"""Offline lifecycle/config tests; fake only the kernel/process command boundary."""
import base64
import importlib.util
import json
import os
import signal
import stat
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

MODULE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src', 'srunfusion_core.py')
spec = importlib.util.spec_from_file_location('srunfusion_core_under_test', MODULE)
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)


def profile(key='primary', unit=10):
    return {'id': key, 'username': 'test-account@stu.example', 'password': 'test-secret.',
            'enabled': True, 'unit': unit, 'weight': 1}


def config():
    value = core.default_config()
    value['profiles'] = [profile()]
    return value


class FakeRunner:
    def __init__(self):
        self.commands, self.spawns, self.signals = [], [], []
        self.links = {'eth0': {'mac': '00:11:22:33:44:55', 'index': '2', 'parent': '2'},
                      'ppp0': {'mac': '', 'index': '9', 'parent': '2'}}
        self.processes = {99: {'live': True, 'ticks': 'old', 'cmdline': '/usr/sbin/pppd\0file\0/old/options\0'}}
        self.next_pid = 120
        self.fail_spawn = False
        self.fail_sysctl = False
        self.ipv6_output = ''

    def exists(self, path):
        if path in (core.DEFAULT_PPPD, core.DEFAULT_PLUGIN):
            return True
        if path.startswith('/sys/class/net/'):
            return path.split('/')[4] in self.links
        if path.startswith('/proc/'):
            item = self.processes.get(int(path.split('/')[2]))
            return bool(item and item['live'])
        return os.path.exists(path)

    def read_text(self, path):
        if path.startswith('/sys/class/net/'):
            words = path.split('/')
            item = self.links.get(words[4])
            if not item:
                raise FileNotFoundError(path)
            return {'address': item['mac'], 'iflink': item['parent'], 'ifindex': item['index']}[words[5]]
        if path.startswith('/proc/'):
            words = path.split('/')
            item = self.processes.get(int(words[2]))
            if not item or not item['live']:
                raise FileNotFoundError(path)
            if words[3] == 'cmdline':
                return item['cmdline']
            return '%s (pppd) %s' % (words[2], ' '.join(['S'] + ['0'] * 18 + [item['ticks']]))
        with open(path) as stream:
            return stream.read()

    def run(self, args, **kwargs):
        self.commands.append(args)
        out = ''
        if args[0] == 'sysctl' and self.fail_sysctl:
            return types.SimpleNamespace(returncode=1, stdout='', stderr='test sysctl failure')
        if args[:3] == ['ip', 'link', 'add']:
            name = args[args.index('name') + 1]
            self.links[name] = {'mac': args[args.index('address') + 1], 'index': '50', 'parent': '2'}
        elif args[:3] == ['ip', 'link', 'delete']:
            self.links.pop(args[3], None)
        elif args[:4] == ['ip', '-4', '-o', 'addr']:
            name = args[-1]
            if name in self.links:
                out = '50: %s inet 10.31.1.100 peer 10.31.0.1/32 scope global\n' % name
        elif args[:4] == ['ip', '-6', '-o', 'addr']:
            out = self.ipv6_output
        return types.SimpleNamespace(returncode=0, stdout=out, stderr='')

    def popen(self, args, **kwargs):
        self.spawns.append(args)
        if self.fail_spawn:
            raise OSError('test spawn failure')
        self.next_pid += 1
        pid = self.next_pid
        with open(args[-1]) as stream:
            options = stream.read().splitlines()
        unit = next(line.split()[1] for line in options if line.startswith('unit '))
        iface = 'ppp' + unit
        self.links[iface] = {'mac': '', 'index': '60', 'parent': '2'}
        self.processes[pid] = {'live': True, 'ticks': str(pid * 100),
                               'cmdline': '\0'.join(args) + '\0', 'iface': iface}
        return types.SimpleNamespace(pid=pid, poll=lambda: None if self.processes[pid]['live'] else 0)

    def signal(self, pid, number):
        self.signals.append((pid, number))
        self.processes[pid]['live'] = False
        self.links.pop(self.processes[pid]['iface'], None)

    def sleep(self, seconds):
        pass


class ConfigTests(unittest.TestCase):
    def test_profile_physical_interface_inherits_legacy_global_interface(self):
        value = config()
        value['physical_interface'] = 'eth0'
        value['profiles'][0].pop('physical_interface', None)
        normalized = core.validate_config(value)
        self.assertNotIn('physical_interface', normalized['profiles'][0])
        self.assertEqual(
            core.resolve_profile_physical_interface(normalized['profiles'][0], normalized),
            'eth0')

    def test_profile_physical_interface_can_select_a_second_uplink(self):
        value = config()
        value['physical_interface'] = 'eth0'
        value['profiles'][0]['physical_interface'] = 'eth1'
        normalized = core.validate_config(value)
        self.assertEqual(normalized['profiles'][0]['physical_interface'], 'eth1')
        with tempfile.TemporaryDirectory() as directory:
            for name in ('eth0', 'eth1'):
                os.makedirs(os.path.join(directory, name))
                Path(os.path.join(directory, name, 'carrier')).write_text('1')
                Path(os.path.join(directory, name, 'operstate')).write_text('up')
            self.assertEqual(
                core.resolve_profile_physical_interface(
                    normalized['profiles'][0], normalized, os.path.join(directory)),
                'eth1')

    def test_profile_physical_interface_rejects_unsafe_values(self):
        value = config()
        value['profiles'][0]['physical_interface'] = 'eth0;rm'
        with self.assertRaisesRegex(ValueError, 'profile physical interface'):
            core.validate_config(value)

    def test_auto_physical_interface_prefers_carrier_then_operstate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = os.path.join(directory, 'net')
            os.makedirs(os.path.join(root, 'eth0'))
            os.makedirs(os.path.join(root, 'eth1'))
            os.makedirs(os.path.join(root, 'wlan0'))
            Path(os.path.join(root, 'eth0', 'carrier')).write_text('0')
            Path(os.path.join(root, 'eth0', 'operstate')).write_text('up')
            Path(os.path.join(root, 'eth1', 'carrier')).write_text('1')
            Path(os.path.join(root, 'eth1', 'operstate')).write_text('up')
            Path(os.path.join(root, 'wlan0', 'carrier')).write_text('1')
            Path(os.path.join(root, 'wlan0', 'operstate')).write_text('up')
            self.assertEqual(
                core.resolve_physical_interface('auto', sys_class=root), 'eth1')
            self.assertEqual(
                core.resolve_physical_interface('eth0', sys_class=root), 'eth0')

    def test_account_name_and_alias_are_displayed_without_runtime_identifiers(self):
        value = dict(profile(), alias='宿舍主账号')
        self.assertEqual(core.account_display(value, 1), '账号1: test-account@stu.example（宿舍主账号）')
        self.assertNotIn(value['password'], core.account_display(value, 1))
        self.assertEqual(core.account_display(profile(), 2), '账号2: test-account@stu.example')

    def test_alias_is_saved_without_changing_authentication_or_interface_identity(self):
        value = core.validate_config(config())
        original = dict(value['profiles'][0])
        value['profiles'][0]['alias'] = '手机备用'
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, 'config.json')
            core.save_config(value, path)
            restored = core.load_config(path)['profiles'][0]
        self.assertEqual(restored['alias'], '手机备用')
        for field in ('id', 'username', 'password', 'unit', 'mac'):
            self.assertEqual(restored[field], original[field])
        value['profiles'][0]['alias'] = '坏\n别名'
        with self.assertRaises(ValueError):
            core.validate_config(value)

    def test_legacy_dns_upstreams_survive_import_for_independent_cold_boot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'legacy.conf')
            with open(path, 'w', encoding='utf8') as stream:
                stream.write('USR=test-account@stu.example\nPWD=secret.\nPHY=eth0\n'
                             'DNS1=10.1.1.1\nDNS2=1.1.1.1\n')
            value = core.import_legacy_config(path)
        self.assertEqual(value['dns'], {'enabled': True, 'servers': ['10.1.1.1', '1.1.1.1']})

    def test_save_load_atomic_private_and_preserves_other_module_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'config.json')
            value = config()
            value['time'] = {'bootstrap': {'policy': 'explicit'}, 'future_option': [1, 2]}
            value['routing'] = {'backend': 'test'}
            core.save_config(value, path)
            loaded = core.load_config(path)
            self.assertEqual(loaded['time'], value['time'])
            self.assertEqual(loaded['routing'], value['routing'])
            self.assertEqual(loaded['profiles'][0]['password'], 'test-secret.')
            self.assertEqual(os.listdir(directory), ['config.json'])
            if os.name != 'nt':
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)

    def test_failed_atomic_replace_preserves_previous_config(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, 'config.json')
            core.save_config(config(), path)
            with open(path, 'rb') as stream:
                before = stream.read()
            changed = config()
            changed['profiles'][0]['password'] = 'new-secret'
            with mock.patch.object(core.os, 'replace', side_effect=OSError('test replace')):
                with self.assertRaises(OSError):
                    core.save_config(changed, path)
            with open(path, 'rb') as stream:
                self.assertEqual(stream.read(), before)
            self.assertEqual(os.listdir(directory), ['config.json'])

    def test_legacy_import_is_explicit_and_preserves_password_punctuation(self):
        with tempfile.TemporaryDirectory() as directory:
            old = os.path.join(directory, 'srun.conf')
            new = os.path.join(directory, 'config.json')
            original = '\n'.join('%s="%s"' % (key, base64.b64encode(value.encode()).decode())
                                 for key, value in [('USR', 'test-account@stu.example'),
                                                    ('PWD', 'test-secret.'), ('PHY', 'eth0')])
            with open(old, 'w') as stream:
                stream.write(original)
            value = core.import_legacy_config(old)
            self.assertFalse(os.path.exists(new))
            self.assertEqual(value['profiles'][0]['password'], 'test-secret.')
            core.import_legacy_config(old, new)
            self.assertTrue(os.path.exists(new))
            with open(old) as stream:
                self.assertEqual(stream.read(), original)

    def test_duplicate_units_macs_and_unsafe_ids_are_rejected_without_secrets(self):
        for alteration in ('unit', 'mac', 'id'):
            value = config()
            value['profiles'].append(profile('second', 11))
            if alteration == 'unit':
                value['profiles'][1]['unit'] = 10
            elif alteration == 'mac':
                for item in value['profiles']:
                    item['mac'] = '02:00:00:00:00:01'
            else:
                value['profiles'][1]['id'] = '../secret'
            with self.assertRaises(ValueError) as caught:
                core.validate_config(value)
            self.assertNotIn('test-secret', str(caught.exception))

    def test_stable_profile_mac_is_unique_unicast_local_and_name_fits(self):
        first = core.profile_mac('primary', 'eth0')
        self.assertEqual(first, core.profile_mac('primary', 'eth0'))
        self.assertNotEqual(first, core.profile_mac('second', 'eth0'))
        self.assertEqual(int(first[:2], 16) & 3, 2)
        self.assertLessEqual(len(core.ProfileSession(profile('abcdefghij'), 'eth0').device), 15)
        with self.assertRaises(ValueError):
            core.ProfileSession(profile('last', 255), 'eth0')

    def test_s4_matches_existing_algorithm_and_srun3_is_never_automatic(self):
        now = types.SimpleNamespace(tm_hour=2, tm_min=3, tm_sec=4)
        with mock.patch.object(core.time, 'localtime', return_value=now):
            account = '123456'
            expected = ('{S4}%x\r\n%s@stu.example' %
                        (sum(map(ord, account)) + 7384,
                         ''.join('%02x' % (ord(char) + 4) for char in account))).encode('latin1')
            self.assertEqual(core.encode_username(account + '@stu.example'), expected)
        self.assertEqual(core.encode_username('abc', 'raw'), b'abc')
        with self.assertRaises(ValueError):
            core.encode_username('abc', 'srun3')
        self.assertEqual(core.encode_username('abc', 'srun3', True), b'{SRUN3}\r\nefg')
        self.assertEqual(core.encode_username('abc@stu.example', 'srun3', True),
                         b'{SRUN3}\r\nefg@stu.example')


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.runner = FakeRunner()
        self.session = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)

    def test_private_start_authentication_and_public_status_are_isolated(self):
        status = self.session.start()
        self.assertTrue(status['authenticated'])
        self.assertEqual((status['addr'], status['peer'], status['ifname']),
                         ('10.31.1.100', '10.31.0.1', 'ppp10'))
        self.assertEqual((status['ipv4'], status['interface'], status['up']),
                         ('10.31.1.100', 'ppp10', True))
        self.assertEqual(self.runner.spawns, [[core.DEFAULT_PPPD, 'file', self.session.options_path]])
        with open(self.session.options_path) as stream:
            options = stream.read()
        self.assertIn('nodefaultroute\n', options)
        self.assertIn('nopersist\nmaxfail 1\n', options)
        self.assertIn('+ipv6\n', options)
        self.assertNotIn('usepeerdns', options)
        self.assertEqual(options.count('-script /bin/true'), 4)
        for private in ('test-account', 'test-secret.', '{S4}'):
            self.assertNotIn(private, json.dumps(status))
            self.assertNotIn(private, repr(self.runner.spawns))
        self.assertTrue(self.runner.processes[99]['live'])
        self.assertFalse(any(any(word in argv for word in ('killall', 'route', 'uci')) for argv in self.runner.commands))

    def test_start_creates_missing_pppd_pid_dir_before_spawn(self):
        pid_dir = os.path.join(self.temp.name, 'pppd')
        seen = {}
        orig_popen = self.runner.popen

        def recording_popen(argv, **kwargs):
            seen['exists'] = os.path.isdir(pid_dir)
            return orig_popen(argv, **kwargs)

        self.runner.popen = recording_popen
        with mock.patch.object(core, 'DEFAULT_PPPD_PID_DIR', pid_dir):
            status = self.session.start()
        self.assertTrue(status['authenticated'])
        self.assertTrue(seen.get('exists'))

    def test_existing_external_unit_is_never_adopted_or_killed(self):
        self.runner.links['ppp10'] = dict(self.runner.links['ppp0'])
        status = self.session.start()
        self.assertEqual(status['error_code'], 'interface_in_use')
        self.assertEqual(self.runner.spawns, [])
        self.session.stop()
        self.assertEqual(self.runner.signals, [])
        self.assertIn('ppp0', self.runner.links)
        self.assertIn('ppp10', self.runner.links)

    def test_two_profiles_remain_independent_when_one_is_stopped(self):
        first = self.session.start()
        other = core.ProfileSession(profile('second', 11), 'eth0', self.temp.name, self.runner)
        second = other.start()
        self.assertTrue(first['authenticated'] and second['authenticated'])
        self.assertNotEqual(first['device'], second['device'])
        self.assertNotEqual(self.session.profile['mac'], other.profile['mac'])
        self.session.stop()
        self.assertTrue(other.poll()['authenticated'])
        self.assertEqual(self.runner.signals, [(first['pid'], signal.SIGTERM)])
        other.stop()

    def test_owned_process_can_be_adopted_after_manager_restart_and_stopped_only_once(self):
        self.session.start()
        pid = self.session.pid
        replacement = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)
        self.assertTrue(replacement.start()['authenticated'])
        self.assertEqual(len(self.runner.spawns), 1)
        self.assertEqual(replacement.stop()['state'], 'stopped')
        self.assertEqual(self.runner.signals, [(pid, signal.SIGTERM)])
        self.assertTrue(self.runner.processes[99]['live'])
        self.assertEqual(os.listdir(self.temp.name), [])

    def test_restarting_bootstrap_as_s4_stops_only_owned_srun3_before_redial(self):
        temporary = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner,
                                         encode_mode='srun3', allow_srun3=True)
        self.assertEqual(temporary.start()['encoding'], 'srun3')
        pid = temporary.pid
        formal = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)
        state = formal.start()
        self.assertTrue(state['authenticated'])
        self.assertEqual(state['encoding'], 's4')
        self.assertEqual(self.runner.signals, [(pid, signal.SIGTERM)])
        self.assertEqual(len(self.runner.spawns), 2)
        self.assertTrue(self.runner.processes[99]['live'])
        formal.stop()

    def test_encoding_change_stop_failure_never_spawns_another_process(self):
        temporary = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner,
                                         encode_mode='srun3', allow_srun3=True)
        temporary.start()
        formal = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)
        with mock.patch.object(formal, 'stop', return_value={'state': 'failed', 'error_code': 'stop_timeout'}):
            state = formal.start()
        self.assertEqual(state['error_code'], 'stop_timeout')
        self.assertEqual(len(self.runner.spawns), 1)
        temporary.stop()

    def test_old_owner_without_encoding_is_adopted_as_s4(self):
        self.session.start()
        with open(self.session.pid_path) as stream:
            owner = json.load(stream)
        owner.pop('encoding')
        with open(self.session.pid_path, 'w') as stream:
            json.dump(owner, stream)
        restored = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)
        self.assertEqual(restored.start()['encoding'], 's4')
        self.assertEqual(len(self.runner.spawns), 1)
        restored.stop()

    def test_pid_reuse_blocks_signals_and_preserves_other_connection(self):
        self.session.start()
        self.runner.processes[self.session.pid]['ticks'] = 'different-start'
        status = self.session.stop()
        self.assertEqual(status['error_code'], 'ownership_lost')
        self.assertEqual(self.runner.signals, [])
        self.assertIn('ppp0', self.runner.links)

    def test_spawn_failure_cleans_owned_macvlan_and_credentials(self):
        self.runner.fail_spawn = True
        self.assertEqual(self.session.start()['state'], 'failed')
        self.assertNotIn(self.session.device, self.runner.links)
        self.assertEqual(os.listdir(self.temp.name), [])
        self.assertTrue(self.runner.processes[99]['live'])

    def test_starting_without_ip_is_not_reported_authenticated(self):
        self.session.start()
        self.runner.links.pop('ppp10')
        status = self.session.poll()
        self.assertEqual(status['state'], 'starting')
        self.assertFalse(status['authenticated'])
        self.assertIsNone(status['addr'])
        self.session.stop()

    def test_owned_ppp_ra_is_initialized_once_and_only_valid_global_address_is_published(self):
        self.runner.ipv6_output = ('60: ppp10 inet6 fe80::1/64 scope link\n'
                                   '60: ppp10 inet6 fd71::1/64 scope global\n'
                                   '60: ppp10 inet6 2409:1234::1/64 scope global dynamic\n'
                                   '60: ppp10 inet6 2409:1234::2/64 scope global tentative\n')
        status = self.session.start()
        self.assertTrue(status['up'])
        self.assertEqual(status['ipv6'], '2409:1234::1')
        self.assertEqual(status['ipv6_addresses'], ['2409:1234::1'])
        self.assertIsNone(status['ipv6_setup_error'])
        self.session.poll()
        self.assertEqual([argv for argv in self.runner.commands if argv[0] == 'sysctl'], [
            ['sysctl', '-w', 'net.ipv6.conf.ppp10.accept_ra=2'],
            ['sysctl', '-w', 'net.ipv6.conf.ppp10.autoconf=1']])
        restored = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)
        self.assertEqual(restored.start()['ipv6'], '2409:1234::1')
        self.assertEqual(len([argv for argv in self.runner.commands if argv[0] == 'sysctl']), 2)
        restored.stop()

    def test_ipv6_setup_failure_does_not_report_ipv6_ready_or_break_ipv4(self):
        self.runner.fail_sysctl = True
        status = self.session.start()
        self.assertTrue(status['up'])
        self.assertFalse(status['ipv6_setup_complete'])
        self.assertEqual(status['ipv6_setup_error'], 'ipv6_sysctl_failed')
        self.assertIsNone(status['ipv6'])
        self.session.poll()
        self.assertEqual(len([argv for argv in self.runner.commands if argv[0] == 'sysctl']), 1)
        self.session.stop()

    def test_lost_ownership_never_initializes_ipv6_on_that_ppp_interface(self):
        self.session.start()
        self.runner.commands.clear()
        self.runner.processes[self.session.pid]['ticks'] = 'reused'
        status = self.session.poll()
        self.assertFalse(status['up'])
        self.assertIsNone(status['ipv6'])
        self.assertFalse(any(argv[0] == 'sysctl' for argv in self.runner.commands))

    def test_explicit_ipv6_disable_uses_noipv6_and_performs_no_ipv6_kernel_operations(self):
        disabled = profile()
        disabled['ipv6_enabled'] = False
        session = core.ProfileSession(disabled, 'eth0', self.temp.name, self.runner)
        status = session.start()
        with open(session.options_path) as stream:
            options = stream.read().splitlines()
        self.assertIn('noipv6', options)
        self.assertNotIn('+ipv6', options)
        self.assertFalse(status['ipv6_enabled'])
        self.assertFalse(any(argv[0] == 'sysctl' or argv[:2] == ['ip', '-6'] for argv in self.runner.commands))
        session.stop()

    def test_poll_and_stop_reap_zombie_owned_process(self):
        session = core.ProfileSession(profile(), 'eth0', self.temp.name, self.runner)
        status = session.start()
        pid = status['pid']
        orig_read_text = self.runner.read_text

        def zombie_read_text(path):
            if path == '/proc/%d/stat' % pid:
                return '%d (pppd) Z %s' % (pid, ' '.join(['0'] * 18 + [session.start_ticks]))
            return orig_read_text(path)

        self.runner.read_text = zombie_read_text
        reaped = []
        session.process = types.SimpleNamespace(pid=pid, poll=lambda: reaped.append(pid) or 0)
        polled = session.poll()
        self.assertFalse(polled['up'])
        self.assertEqual(polled['state'], 'failed')
        self.assertEqual(polled['error_code'], 'process_exited')
        self.assertIn(pid, reaped)

        session.pid = pid
        session.process = types.SimpleNamespace(pid=pid, poll=lambda: reaped.append(pid) or 0)
        session.stop()
        self.assertGreaterEqual(reaped.count(pid), 2)
        self.assertEqual(self.runner.signals, [])

    def test_resolve_physical_interface_skips_bridge_slaves_and_auto(self):
        with tempfile.TemporaryDirectory() as net_dir:
            for name in ('lo', 'snat_primary', 'eth0', 'eth1'):
                (Path(net_dir) / name).mkdir()
            (Path(net_dir) / 'eth0' / 'master').mkdir()
            (Path(net_dir) / 'eth0' / 'carrier').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'eth1' / 'carrier').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'eth1' / 'operstate').write_text('up', encoding='utf-8')
            resolved = core.resolve_physical_interface('auto', fallback='auto', sys_class=net_dir)
            self.assertEqual(resolved, 'eth1')

            only_virtual = Path(net_dir) / 'only_virtual'
            only_virtual.mkdir()
            (only_virtual / 'snat_primary').mkdir()
            fallback = core.resolve_physical_interface('auto', fallback='auto', sys_class=str(only_virtual))
            self.assertEqual(fallback, 'eth0')

    def test_import_legacy_config_keeps_short_ascii_plaintext(self):
        with tempfile.TemporaryDirectory() as legacy_dir:
            legacy = Path(legacy_dir) / 'srun.conf'
            legacy.write_text('USR=QWER\nPWD=TUVN\n', encoding='utf-8')
            imported = core.import_legacy_config(str(legacy))
            self.assertEqual(imported['profiles'][0]['username'], 'QWER')
            self.assertEqual(imported['profiles'][0]['password'], 'TUVN')

            encoded = base64.b64encode(b'student01').decode('ascii')
            legacy.write_text('USR=%s\nPWD=c2VjcmV0MDE=\n' % encoded, encoding='utf-8')
            imported_b64 = core.import_legacy_config(str(legacy))
            self.assertEqual(imported_b64['profiles'][0]['username'], 'student01')
            self.assertEqual(imported_b64['profiles'][0]['password'], 'secret01')

    def test_usb_rj45_wired_interface_detection_excludes_virtual_and_wireless(self):
        with tempfile.TemporaryDirectory() as net_dir:
            for name in ('eth0', 'usb0', 'enx00e04c360101', 'wifi0', 'sit0'):
                (Path(net_dir) / name).mkdir()
            (Path(net_dir) / 'eth0' / 'carrier').write_text('0', encoding='utf-8')
            (Path(net_dir) / 'eth0' / 'type').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'enx00e04c360101' / 'carrier').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'enx00e04c360101' / 'type').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'enx00e04c360101' / 'speed').write_text('1000', encoding='utf-8')
            (Path(net_dir) / 'wifi0' / 'carrier').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'wifi0' / 'type').write_text('801', encoding='utf-8')
            (Path(net_dir) / 'sit0' / 'carrier').write_text('1', encoding='utf-8')
            (Path(net_dir) / 'sit0' / 'type').write_text('776', encoding='utf-8')
            detected = core.detect_wired_interfaces(sys_class=net_dir)
            names = [item['name'] for item in detected]
            self.assertEqual(names, ['enx00e04c360101', 'eth0', 'usb0'])
            self.assertTrue(detected[0]['is_usb'])
            self.assertEqual(detected[0]['speed'], 1000)
            self.assertEqual(core.resolve_physical_interface('auto', sys_class=net_dir), 'enx00e04c360101')

    def test_validate_config_supports_aggregate_wireless_weight_and_resource_url(self):
        cfg = config()
        cfg['connection_policy'] = {'mode': 'both', 'aggregate': True, 'wired_profile': 'primary', 'wireless_profile': ''}
        cfg['routing'] = {'enabled': True, 'policy': 'round_robin', 'wireless_weight': 2}
        cfg['resource_url'] = 'http://web.nchu.edu.cn/'
        validated = core.validate_config(cfg)
        self.assertTrue(validated['connection_policy']['aggregate'])
        self.assertEqual(validated['routing']['wireless_weight'], 2)
        self.assertEqual(validated['resource_url'], 'http://web.nchu.edu.cn/')


if __name__ == '__main__':
    unittest.main()
