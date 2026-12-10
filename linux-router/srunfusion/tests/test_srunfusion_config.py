"""Exercise numbered configuration flows without changing live networking."""
import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import srunfusion_config as settings
from srunfusion_core import load_config, save_config


class ConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.path = str(Path(self.temporary.name) / 'settings.json')
        self.config = save_config({'version': '7.1', 'physical_interface': 'eth0',
            'profiles': [
                {'id': 'primary', 'label': '主线路', 'unit': 10, 'username': 'private-user-one',
                 'password': 'private-password-one', 'enabled': True, 'weight': 2},
                {'id': 'secondary', 'label': 'secondary account', 'unit': 11, 'username': 'private-user-two',
                 'password': 'private-password-two', 'enabled': True, 'weight': 1}],
            'routing': {'enabled': True, 'policy': 'balanced', 'lan_interface': 'br-home', 'lan_network': '192.168.9.0/24'},
            'time': {'sources': list(settings.DEFAULT_SOURCES)},
            'dns': {'enabled': True, 'servers': ['10.1.1.1', '8.8.8.8']},
            'ipv6': {'mode': 'auto', 'configure_lan': True, 'upstream_profile': 'primary',
                     'lan_interface': 'br-home', 'ula_prefix': 'fd71:7171:1::/64',
                     'devices': [{'label': 'MyPC', 'mac': '02:00:00:00:00:01', 'ipv4': '192.168.9.2', 'allowed': True}]}}, self.path)
        self.devices = [{'label': 'MyPC', 'mac': '02:00:00:00:00:01', 'ipv4': '192.168.9.2'},
                        {'label': 'Phone', 'mac': '02:00:00:00:00:02', 'ipv4': '192.168.9.3'}]

    def run_menu(self, answers, passwords=None, device_provider=None):
        values = iter(answers)
        secrets = iter(passwords or [])
        prompts = []
        def ask(prompt):
            prompts.append(prompt)
            return next(values)
        with contextlib.redirect_stdout(io.StringIO()) as stream:
            settings.configure(self.path, input_fn=ask, password_fn=lambda prompt: next(secrets),
                               device_provider=device_provider or (lambda: self.devices))
        return load_config(self.path), stream.getvalue(), prompts

    def test_numbered_menu_has_current_summary_and_one_option_per_line(self):
        before = Path(self.path).read_bytes()
        config, text, prompts = self.run_menu(['0'])
        self.assertEqual(Path(self.path).read_bytes(), before)
        for label in ('账号连接配置', '账号1', '账号2', '当前配置', '负载均衡:', 'IPv6共享:', 'DNS配置:', '时间源:'):
            self.assertIn(label, text)
        for line in ('1) 添加账号', '2) 修改账号', '3) 停用 / 启用账号', '4) 删除账号'):
            self.assertIn('\n' + line + '\n', text)
        for username in ('private-user-one', 'private-user-two'):
            self.assertIn(username, text)
        for hidden in ('primary', 'secondary', 'private-password', '导入旧账号', 'ppp10', 'ppp11'):
            self.assertNotIn(hidden, text)

    def test_add_account_automatically_assigns_id_and_unused_unit(self):
        config, text, prompts = self.run_menu(['1', 'new-account@example', '', '0'], ['new-password'])
        added = config['profiles'][2]
        self.assertEqual(added['id'], 'account3')
        self.assertEqual(added['label'], '账号3')
        self.assertEqual(added['unit'], 12)
        self.assertEqual(config['profiles'][:2], self.config['profiles'])
        self.assertFalse(any('标识' in prompt for prompt in prompts))

    def test_modify_and_disable_are_separate_preserving_stable_identity(self):
        config, text, prompts = self.run_menu(['2', '2', '', '', '3', '3', '2', 'y', '0'], [''])
        modified = config['profiles'][1]
        self.assertEqual(modified['weight'], 3)
        self.assertFalse(modified['enabled'])
        for field in ('id', 'unit', 'mac', 'username', 'password'):
            self.assertEqual(modified[field], self.config['profiles'][1][field])

    def test_new_account_alias_is_saved_and_shown_with_real_username(self):
        config, text, prompts = self.run_menu(
            ['1', 'new-account@example', '下载专用', '0'], ['new-password'])
        profile = config['profiles'][2]
        self.assertEqual(profile['alias'], '下载专用')
        self.assertIn('账号3: new-account@example（下载专用）', text)
        self.assertNotIn('new-password', text)

    def test_alias_edit_does_not_change_authentication_or_interface(self):
        config, text, prompts = self.run_menu(['2', '1', '', '宿舍主账号', '', '0'], [''])
        profile = config['profiles'][0]
        self.assertEqual(profile['alias'], '宿舍主账号')
        self.assertIn('账号1: private-user-one（宿舍主账号）', text)
        for field in ('id', 'unit', 'mac', 'username', 'password', 'weight', 'enabled'):
            self.assertEqual(profile[field], self.config['profiles'][0][field])

    def test_blank_alias_keeps_existing_remark_and_dash_clears_it(self):
        self.config['profiles'][1]['alias'] = '副账号'
        save_config(self.config, self.path)
        config, text, prompts = self.run_menu(['2', '2', '', '', '', '0'], [''])
        self.assertEqual(config['profiles'][1]['alias'], '副账号')
        config, text, prompts = self.run_menu(['2', '2', '', '-', '', '0'], [''])
        self.assertEqual(config['profiles'][1].get('alias', ''), '')
        last_page = text.rsplit('========== SrunFusion 账号连接配置 ==========', 1)[-1]
        self.assertIn('账号2: private-user-two', last_page)
        self.assertNotIn('（副账号）', last_page)

    def test_disable_confirmation_identifies_actual_account_and_remark(self):
        self.config['profiles'][1]['alias'] = '下载账号'
        save_config(self.config, self.path)
        config, text, prompts = self.run_menu(['3', '2', 'n', '0'])
        confirmation = next(prompt for prompt in prompts if prompt.startswith('确认停用'))
        self.assertIn('private-user-two', confirmation)
        self.assertIn('下载账号', confirmation)
        self.assertEqual(config, self.config)

    def test_delete_uses_number_and_repairs_selected_ipv6_upstream(self):
        config, text, prompts = self.run_menu(['4', '1', 'yes', '0'])
        self.assertEqual(config['profiles'], [self.config['profiles'][1]])
        self.assertEqual(config['ipv6']['upstream_profile'], 'secondary')

    def test_disabling_ipv6_upstream_selects_remaining_enabled_account(self):
        config, text, prompts = self.run_menu(['3', '1', 'y', '0'])
        self.assertFalse(config['profiles'][0]['enabled'])
        self.assertEqual(config['ipv6']['upstream_profile'], 'secondary')
        self.assertEqual(config['ipv6']['mode'], 'auto')

    def test_ipv6_off_does_not_ask_for_devices_or_upstream(self):
        def forbidden():
            raise AssertionError('Off mode must not enumerate devices')
        config, text, prompts = self.run_menu(['6', '4', '0'], device_provider=forbidden)
        self.assertEqual(config['ipv6']['mode'], 'off')
        self.assertFalse(any('设备编号' in prompt or '出口账号编号' in prompt for prompt in prompts))
        self.assertIn('IPv6出口: 账号1', text)

    def test_ipv6_numbered_account_and_device_choices_preserve_advanced_fields(self):
        config, text, prompts = self.run_menu(['6', '1', '2', '2', '', '0'])
        self.assertEqual(config['ipv6']['mode'], 'auto')
        self.assertEqual(config['ipv6']['upstream_profile'], 'secondary')
        self.assertEqual(config['ipv6']['devices'][0]['label'], 'Phone')
        self.assertTrue(config['ipv6']['configure_lan'])
        self.assertEqual(config['ipv6']['lan_interface'], 'br-home')
        self.assertEqual(config['ipv6']['ula_prefix'], 'fd71:7171:1::/64')
        self.assertIn('已选', text)

    def test_ipv6_blank_answers_keep_current_choices(self):
        config, text, prompts = self.run_menu(['6', '', '', '', '', '0'])
        self.assertEqual(config, self.config)

    def test_load_balance_explains_and_stores_round_robin_without_reconnection(self):
        config, text, prompts = self.run_menu(['5', '1', '0'])
        self.assertEqual(config['routing']['policy'], 'round_robin')
        self.assertIn('单条连接不叠加带宽', text)
        self.assertIn('IPv6出口由', text)

    def test_custom_dns_can_put_public_resolver_first(self):
        config, text, prompts = self.run_menu(['8', '3', '8.8.8.8,10.1.1.1', '0'])
        self.assertEqual(config['dns']['servers'], ['8.8.8.8', '10.1.1.1'])
        self.assertIn('当前配置', text)
        self.assertIn('校园DNS保护: 开启 / nchu.edu.cn → 10.1.1.1', text)

    def test_campus_dns_protection_is_separate_from_public_upstreams(self):
        config, text, prompts = self.run_menu(['8', '4', 'n', '8', '5',
            'nchu.edu.cn,internal.example', '10.1.88.4', '0'])
        self.assertFalse(config['dns']['campus_enabled'])
        self.assertEqual(config['dns']['campus_server'], '10.1.88.4')
        self.assertEqual(config['dns']['campus_domains'], ['nchu.edu.cn', 'internal.example'])
        self.assertEqual(config['dns']['servers'], ['10.1.1.1', '8.8.8.8'])

    def test_dns_local_restore_does_not_reset_ipv6_or_accounts(self):
        config, text, prompts = self.run_menu(['8', '6', '0'])
        self.assertEqual(config['dns'], settings.default_dns_config())
        self.assertEqual(config['ipv6'], self.config['ipv6'])
        self.assertEqual(config['profiles'], self.config['profiles'])

    def test_dns_campus_only_toggle_via_menu(self):
        config, text, prompts = self.run_menu(['8', '7', 'y', '0'])
        self.assertTrue(config['dns']['campus_only'])
        self.assertTrue(config['dns']['enabled'])
        self.assertTrue(config['dns']['campus_enabled'])
        self.assertIn('仅校内域名分流', text)
        config2, text2, prompts2 = self.run_menu(['8', '7', 'n', '0'])
        self.assertFalse(config2['dns']['campus_only'])
        config3, text3, prompts3 = self.run_menu(['8', '8', 'y', 'n', 'y', '0'])
        self.assertTrue(config3['dns']['openclash_sync'])
        self.assertFalse(config3['dns']['openclash_direct_rules'])
        self.assertTrue(config3['dns']['openclash_edu_fallback'])
        self.assertIn('OpenClash共存: 开启', text3)
        config4, text4, prompts4 = self.run_menu(['8', '9', 'y', 'y', 'y', '0'])
        self.assertTrue(config4['dns']['openclash_overwrite_sync'])
        self.assertTrue(config4['dns']['openclash_enforce_bootstrap_dns'])
        self.assertTrue(config4['dns']['openclash_strip_geosite_cn'])
        self.assertIn('终态覆写', text4)
        self.assertIn('去geosite:cn', text4)

    def test_invalid_device_number_discards_partial_changes(self):
        config, text, prompts = self.run_menu(['6', '3', '2', '99', '0'])
        self.assertEqual(config, self.config)
        self.assertIn('设置未保存', text)

    def test_restore_defaults_keeps_accounts_and_network_interface_details(self):
        self.config['profiles'][1]['enabled'] = False
        save_config(self.config, self.path)
        config, text, prompts = self.run_menu(['9', 'yes', '0'])
        self.assertEqual(config['profiles'], self.config['profiles'])
        self.assertEqual(config['physical_interface'], self.config['physical_interface'])
        for key in ('lan_interface', 'lan_network'):
            self.assertEqual(config['routing'][key], self.config['routing'][key])
        self.assertEqual(config['routing']['policy'], 'balanced')
        self.assertEqual(config['ipv6']['mode'], 'auto')
        self.assertTrue(config['ipv6']['configure_lan'])
        self.assertEqual(config['ipv6']['devices'], [])
        self.assertEqual(config['time']['sources'], settings.DEFAULT_SOURCES)
        self.assertIn('不立即重拨', text)

    def test_restore_defaults_cancel_does_not_change_configuration(self):
        config, text, prompts = self.run_menu(['9', 'no', '0'])
        self.assertEqual(config, self.config)


if __name__ == '__main__':
    unittest.main()
