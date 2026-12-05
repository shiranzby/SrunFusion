"""Menu operations must keep an existing PPP session intact."""
import contextlib
import io
import sys
from pathlib import Path
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import srunfusion as entry


class MenuActionTests(unittest.TestCase):
    def test_monitor_name_is_read_from_current_config_without_daemon_restart(self):
        profile = {'id': 'primary', 'username': 'student@example', 'alias': '宿舍', 'unit': 10,
                   'label': 'old label', 'enabled': True, 'password': 'must-not-leak'}
        config = {'physical_interface': 'eth0', 'profiles': [profile]}
        state = {'sessions': [{'id': 'primary', 'interface': 'ppp10', 'label': 'old label', 'up': True}]}
        service = mock.Mock()
        service.status.return_value = {'enabled': True, 'running': True}
        with mock.patch.object(entry, 'load_config', return_value=config), \
             mock.patch.object(entry, 'read_json', return_value=state), \
             mock.patch.object(entry, 'ServiceManager', return_value=service):
            read = entry.snapshot_reader('/private/config.json')
            self.assertEqual(read()['sessions'][0]['display_name'], '账号1: student@example（宿舍）')
            profile['alias'] = '新的备注'
            row = read()['sessions'][0]
            self.assertIn('新的备注', row['display_name'])
            self.assertNotIn('password', row)
            self.assertNotIn('username', row)
        self.assertNotIn('display_name', state['sessions'][0])

    def run_autostart_menu(self, installed, enabled, running):
        service = mock.Mock()
        service.status.return_value = dict(installed=installed, enabled=enabled, running=running)
        reader = mock.Mock()
        def menu(actions, snapshot):
            actions['6']()
        with mock.patch.object(entry, 'ServiceManager', return_value=service), \
             mock.patch.object(entry, 'snapshot_reader', return_value=reader), \
             mock.patch.object(entry, 'load_config', return_value={'profiles': [{}]}), \
             mock.patch.object(entry, 'main_menu', side_effect=menu), \
             mock.patch.object(entry, 'read_input', side_effect=AssertionError('Must not ask to restart')), \
             contextlib.redirect_stdout(io.StringIO()) as out:
            entry.management_menu('/private/config.json')
        return service, out.getvalue()

    def test_existing_enabled_autostart_does_not_reinstall_or_start(self):
        service, text = self.run_autostart_menu(True, True, True)
        service.action.assert_not_called()
        self.assertIn('无需重复安装', text)

    def test_existing_disabled_autostart_only_enables_without_reconnecting(self):
        service, text = self.run_autostart_menu(True, False, True)
        service.action.assert_called_once_with('enable')
        self.assertIn('当前连接保持', text)

    def test_stopped_enabled_service_is_not_started_by_autostart_menu(self):
        service, text = self.run_autostart_menu(True, True, False)
        service.action.assert_not_called()
        self.assertIn('菜单 1 启动', text)

    def test_time_snapshot_uses_actual_last_source_and_default_campus_sources(self):
        recent = {'synchronized': True, 'source': 'ntp://10.1.1.1', 'protocol': 'SNTP'}
        with mock.patch.object(entry, 'load_config', return_value={'time': {}}), \
             mock.patch.object(entry, 'read_json', side_effect=[{'time': {}}, recent]):
            value = entry.time_snapshot('/private/config.json')
        self.assertEqual(value['sources'], entry.DEFAULT_SOURCES)
        self.assertEqual(value['mode'], '自动校园取时')
        self.assertEqual(value['time'], recent)

    def test_time_source_editor_shows_current_sources_and_defaults_to_campus(self):
        config = {'time': {'sources': ['ntp://time.example']}}
        current = {'sources': config['time']['sources'], 'mode': '自定义取时',
                   'time': {'source': 'ntp://time.example', 'protocol': 'SNTP'}}
        with mock.patch.object(entry, 'live_time_menu', return_value='2'), \
             mock.patch.object(entry, 'load_config', return_value=config), \
             mock.patch.object(entry, 'time_snapshot', return_value=current), \
             mock.patch.object(entry, 'read_input', return_value=''), \
             mock.patch.object(entry, 'save_config') as save, \
             contextlib.redirect_stdout(io.StringIO()) as out:
            entry.time_menu('/private/config.json')
        self.assertIn('ntp://time.example', out.getvalue())
        self.assertIn('自动校园取时（默认）', out.getvalue())
        self.assertEqual(save.call_args.args[0]['time']['sources'], entry.DEFAULT_SOURCES)


if __name__ == '__main__':
    unittest.main()
