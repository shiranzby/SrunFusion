"""Single-file install/migration behavior; no real system services are touched."""
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import srunfusion_service as service
from srunfusion_core import save_config


class Guard:
    def __init__(self):
        self.finished = False
    def poll(self):
        return 0 if self.finished else None
    def terminate(self):
        self.finished = True
    def wait(self, timeout=None):
        return 0


class Services:
    def __init__(self):
        self.flags = {}
        self.calls = []
        self.guard = Guard()
        self.fail_next_start = False
    def run(self, args, **kwargs):
        self.calls.append(args)
        if args[0] == 'tar':
            if args[1] == '-cf':
                with tarfile.open(args[2], 'w') as archive:
                    for name in args[5:]:
                        archive.add(os.path.join(args[4], name), arcname=name)
            else:
                with tarfile.open(args[2]) as archive:
                    archive.extractall(args[4], filter='data')
            return SimpleNamespace(returncode=0)
        path, action = args
        flags = self.flags.setdefault(path, {'enabled': False, 'running': False})
        if action in ('enabled', 'status'):
            return SimpleNamespace(returncode=0 if flags['enabled' if action == 'enabled' else 'running'] else 1)
        if action == 'start' and self.fail_next_start:
            self.fail_next_start = False
            return SimpleNamespace(returncode=1)
        if action in ('enable', 'disable'):
            flags['enabled'] = action == 'enable'
        if action in ('start', 'stop', 'restart'):
            flags['running'] = action != 'stop'
        return SimpleNamespace(returncode=0)
    def Popen(self, args, **kwargs):
        self.calls.append(args)
        self.guard = Guard()
        return self.guard


class ServiceManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / 'download' / 'SrunFusion_1.0.3_linux_python.py'
        self.source.parent.mkdir()
        self.source.write_text('SRUNFUSION_SINGLE_FILE = True\nprint("standalone")\n')
        self.directory = self.root / 'installed'
        self.directory.mkdir()
        self.init = self.root / 'init.d' / 'srunfusion'
        self.old = self.root / 'init.d' / 'srun-pppoe'
        self.init.parent.mkdir()
        self.init.write_text('# old modular init\n')
        self.old.write_text('# stable old init\n')
        self.configuration = self.root / 'config.json'
        self.config = {'version': '7.1', 'physical_interface': 'eth0',
            'profiles': [{'id': 'primary', 'unit': 10, 'username': 'account@example',
                          'password': 'test-only.', 'enabled': True}],
            'routing': {'enabled': True}, 'ipv6': {'mode': 'auto'}, 'dns': {'enabled': True}}
        save_config(self.config, str(self.configuration))
        self.services = Services()
        self.services.flags[str(self.init)] = {'enabled': True, 'running': True}
        self.services.flags[str(self.old)] = {'enabled': False, 'running': False}
        self.manager = service.ServiceManager(str(self.source), str(self.configuration),
            runtime_dir=str(self.root / 'runtime'), install_dir=str(self.directory),
            service_path=str(self.init), old_service_path=str(self.old), runner=self.services,
            checker=lambda config: {'enabled_profiles': 1}, root_check=lambda: True)
        self.manager._wait_ready = lambda *args: True

    def test_modular_deployment_becomes_one_file_and_previous_modules_are_archived(self):
        originals = {'srunfusion.py': 'old_main = True\n', 'srunfusion_core.py': 'old_core = True\n'}
        for name, content in originals.items():
            (self.directory / name).write_text(content)
        state = self.manager.action('install')
        self.assertEqual(sorted(p.name for p in self.directory.glob('*.py')), ['srunfusion.py'])
        self.assertEqual((self.directory / 'srunfusion.py').read_bytes(), self.source.read_bytes())
        self.assertTrue(self.services.flags[str(self.init)]['running'])
        self.assertTrue(self.services.flags[str(self.init)]['enabled'])
        with tarfile.open(Path(state['backup']) / 'python-files.tar') as archive:
            self.assertEqual(sorted(archive.getnames()), sorted(originals))
        self.assertEqual(list(Path(state['backup']).glob('*.py')), [])
        self.assertTrue(self.services.guard.finished)

    def test_install_failure_restores_previous_files_and_service_flags(self):
        (self.directory / 'srunfusion.py').write_text('old_main = True\n')
        (self.directory / 'srunfusion_core.py').write_text('old_core = True\n')
        original_config = self.configuration.read_bytes()
        self.services.fail_next_start = True
        with self.assertRaises(OSError):
            self.manager.install()
        self.assertEqual((self.directory / 'srunfusion.py').read_text(), 'old_main = True\n')
        self.assertEqual((self.directory / 'srunfusion_core.py').read_text(), 'old_core = True\n')
        self.assertEqual(self.init.read_text(), '# old modular init\n')
        self.assertEqual(self.services.flags[str(self.init)], {'enabled': True, 'running': True})
        self.assertEqual(self.services.flags[str(self.old)], {'enabled': False, 'running': False})
        self.assertEqual(self.configuration.read_bytes(), original_config)

    def test_install_without_now_start_preserves_live_connection_and_enables_boot(self):
        self.services.calls.clear()
        self.manager.action('install', start=False)
        self.assertFalse(any(args[-1] in ('stop', 'start') for args in self.services.calls))
        self.assertTrue(self.services.flags[str(self.init)]['enabled'])
        self.assertTrue(self.services.flags[str(self.init)]['running'])

    def test_upload_inside_install_directory_can_be_renamed_to_the_only_python_file(self):
        upload = self.directory / 'SrunFusion_1.0.3_linux_python.py'
        upload.write_bytes(self.source.read_bytes())
        self.manager.source = str(upload)
        self.manager.install()
        self.assertEqual(sorted(p.name for p in self.directory.glob('*.py')), ['srunfusion.py'])
        guards = [args for args in self.services.calls if 'service-recover' in args]
        self.assertEqual(guards[0][1], str(self.directory / 'srunfusion.py'))

    def test_preflight_failure_happens_before_service_mutation(self):
        def fail(_):
            raise OSError('missing test dependency')
        self.manager.checker = fail
        with self.assertRaisesRegex(OSError, 'missing test dependency'):
            self.manager.install()
        self.assertEqual(self.services.calls, [])
        self.assertEqual(self.init.read_text(), '# old modular init\n')

    def test_modular_entry_is_not_mistaken_for_a_portable_file(self):
        self.source.write_text('from srunfusion_core import load_config\n')
        with self.assertRaisesRegex(ValueError, '单文件版'):
            self.manager.install()
        self.assertEqual(self.services.calls, [])

    def test_uninstall_removes_only_autostart_and_keeps_accounts_and_script(self):
        (self.directory / 'srunfusion.py').write_text('installed = True\n')
        self.manager.action('uninstall')
        self.assertFalse(self.init.exists())
        self.assertTrue((self.directory / 'srunfusion.py').exists())
        self.assertTrue(self.configuration.exists())

    def test_independent_recovery_restores_archive_when_installer_did_not_commit(self):
        (self.directory / 'srunfusion.py').write_text('old_main = True\n')
        (self.directory / 'srunfusion_core.py').write_text('old_core = True\n')
        result = self.manager.install()
        backup = Path(result['backup'])
        (backup / 'committed').unlink()
        with mock.patch.object(service, 'ServiceManager', return_value=self.manager):
            recovered = service.recover_install(str(backup), 0)
        self.assertEqual(recovered['state'], 'recovered')
        self.assertEqual((self.directory / 'srunfusion.py').read_text(), 'old_main = True\n')
        self.assertEqual((self.directory / 'srunfusion_core.py').read_text(), 'old_core = True\n')
        self.assertTrue((backup / 'recovered').exists())

    def test_init_uses_procd_term_without_recursive_stop_command(self):
        body = service.init_script('/root/srunfusion/srunfusion.py')
        self.assertIn('srunfusion.py daemon', body)
        self.assertIn('term_timeout 60', body)
        self.assertNotIn('stop_service()', body)
        self.assertNotIn('killall', body)

    def test_readiness_requires_fresh_live_process_all_profiles_and_requested_ipv6_dns(self):
        state = {'state': 'online', 'pid': 123, 'updated_monotonic': 11,
            'time': {'synchronized': True}, 'sessions': [{'id': 'primary', 'up': True}],
            'routing': {'load_balance': True}, 'ipv6': {'state': 'applied'}, 'dns': {'state': 'applied'}}
        command = lambda pid: [b'python3', os.fsencode(self.manager.target), b'daemon']
        self.assertTrue(service.online_matches(state, self.config, 10, self.manager.target, command))
        state['updated_monotonic'] = 9
        self.assertFalse(service.online_matches(state, self.config, 10, self.manager.target, command))
        state['updated_monotonic'] = 11
        state['ipv6']['state'] = 'pending_upstream_ipv6'
        self.assertFalse(service.online_matches(state, self.config, 10, self.manager.target, command))


if __name__ == '__main__':
    unittest.main()
