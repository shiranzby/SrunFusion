import io
import tempfile
import unittest
import unicodedata
from pathlib import Path
from unittest import mock

from src.srunfusion_terminal import (LineRenderer, TrafficTracker, live_time_menu, main_menu, monitor,
    read_interface_counters, render_menu, render_monitor, render_time_menu)


class TerminalTests(unittest.TestCase):
    def snapshot(self):
        return {'state': 'online', 'service_running': True, 'autostart_enabled': True,
                'physical_interface': 'eth0', 'time': {'synchronized': True, 'protocol': 'HTTP Date'},
                'sessions': [{'id': 'primary', 'label': '主线路', 'interface': 'ppp10',
                              'display_name': '账号1: sample-one@example（主用）',
                              'up': True, 'enabled': True, 'ipv4': '10.31.0.31',
                              'ipv6': '2001:db8::1', 'uptime_seconds': 3723,
                              'username': 'must-not-be-visible', 'password': 'secret-not-visible'},
                             {'id': 'secondary', 'label': '第二账号', 'interface': 'ppp11',
                              'display_name': '账号2: sample-two@example（下载）',
                              'up': False, 'enabled': True}]}

    def test_d_style_menu_retains_operations_and_hides_credentials(self):
        value = render_menu(self.snapshot())
        for text in ('1) 启动连接', '2) 断开连接', '5) 监控面板', '6) 安装开机自启',
                     '7) 卸载服务', '8) 设置时间', '9) 重新连接', '0) 退出'):
            self.assertIn(text, value)
        self.assertIn('在线线路: 1/2', value)
        self.assertNotIn('must-not-be-visible', value)
        self.assertNotIn('secret-not-visible', value)

    def test_monitor_shows_each_session_real_addresses_rates_and_uptime(self):
        value = render_monitor(self.snapshot(), {'ppp10': {'rx': 2097152, 'tx': 1048576,
                                                        'down': 1048576, 'up': 524288}}, '11-09 12:00:00')
        for text in ('账号1: sample-one@example（主用）', '账号2: sample-two@example（下载）',
                     '2001:db8::1', '10.31.0.31',
                     '01:02:03', '1.00 MB/s', '512.00 KB/s', '下载 2.00 MB', '重连中'):
            self.assertIn(text, value)
        self.assertNotIn('secret-not-visible', value)
        self.assertNotIn('must-not-be-visible', value)
        self.assertNotIn('主线路', value)
        self.assertNotIn('第二账号', value)
        self.assertNotIn('ppp10', value)
        self.assertNotIn('ppp11', value)

    def test_monitor_uses_account_number_when_no_explicit_display_name_was_added(self):
        snapshot = self.snapshot()
        for row in snapshot['sessions']:
            row.pop('display_name')
        value = render_monitor(snapshot)
        self.assertIn('账号1', value)
        self.assertIn('账号2', value)
        self.assertNotIn('must-not-be-visible', value)
        self.assertNotIn('secret-not-visible', value)

    def test_two_account_panel_fits_standard_terminal_without_wrapping_or_scroll(self):
        snapshot = self.snapshot()
        snapshot['routing'] = {'policy': 'balanced'}
        snapshot['ipv6'] = {'plan': {'effective_mode': 'nat66'}, 'state': 'pending_upstream_ipv6'}
        for row in snapshot['sessions']:
            row['label'] = '测' * 24
            row['display_name'] = '账号1: sample-account@example（' + '测' * 40 + '）'
            row['ipv6'] = '2409:8738:0cfe:1200:b0fc:0c8f:2248:eb1f'
        lines = render_monitor(snapshot, {}, '11-09 12:00:00').splitlines()
        self.assertLessEqual(len(lines), 24)
        for line in lines:
            width = sum(2 if unicodedata.east_asian_width(char) in ('W', 'F') else 1 for char in line)
            self.assertLessEqual(width, 80, line)

    def test_recreated_interface_and_counter_reset_do_not_generate_negative_or_huge_rate(self):
        tracker = TrafficTracker()
        self.assertEqual(tracker.update({'ppp10': {'ifindex': 10, 'rx': 100, 'tx': 50}}, 1)['ppp10']['down'], 0)
        rate = tracker.update({'ppp10': {'ifindex': 10, 'rx': 2100, 'tx': 1050}}, 3)['ppp10']
        self.assertEqual(rate['down'], 1000)
        self.assertEqual(rate['up'], 500)
        rate = tracker.update({'ppp10': {'ifindex': 11, 'rx': 10000, 'tx': 20000}}, 4)['ppp10']
        self.assertEqual(rate['down'], 0)
        self.assertEqual(rate['up'], 0)
        self.assertEqual(tracker.update({'ppp10': {'ifindex': 11, 'rx': 0, 'tx': 0}}, 5)['ppp10']['down'], 0)

    def test_monitor_returns_on_enter_and_restores_terminal_on_exception(self):
        class Input(io.StringIO):
            def isatty(self): return True
        out = io.StringIO()
        monitor(self.snapshot, input_stream=Input('\n'), out=out, counter_reader=lambda rows: {},
                waiter=lambda stream, delay: True)
        self.assertTrue(out.getvalue().startswith('\033[?1049h\033[?25l'))
        self.assertTrue(out.getvalue().endswith('\033[?25h\033[?1049l'))
        out = io.StringIO()
        def fail(): raise OSError('read failed')
        with self.assertRaises(OSError):
            monitor(fail, input_stream=Input(), out=out)
        self.assertTrue(out.getvalue().endswith('\033[?25h\033[?1049l'))

    def test_menu_only_dispatches_selected_callback_then_returns(self):
        selected = []
        answers = iter(['6', '', '5', '0'])
        main_menu({'6': lambda: selected.append('install'), '5': lambda: selected.append('panel')},
                  self.snapshot, input_fn=lambda prompt: next(answers), out=io.StringIO())
        self.assertEqual(selected, ['install', 'panel'])

    def test_sysfs_counter_collection_and_disappeared_session(self):
        with tempfile.TemporaryDirectory() as root:
            interface = Path(root, 'class/net/ppp10')
            (interface / 'statistics').mkdir(parents=True)
            (interface / 'ifindex').write_text('21')
            (interface / 'statistics/rx_bytes').write_text('12345')
            (interface / 'statistics/tx_bytes').write_text('9876')
            values = read_interface_counters([{'interface': 'ppp10'}, {'interface': 'ppp11'}], root)
            self.assertEqual(values['ppp10'], {'ifindex': 21, 'rx': 12345, 'tx': 9876})
            self.assertEqual(values['ppp11']['rx'], 0)

    def test_second_frame_only_updates_changed_rows_without_screen_clear(self):
        renderer = LineRenderer()
        first = renderer.update('固定标题\n时间: 12:00:00\n固定页脚')
        self.assertIn('\033[2J', first)
        second = renderer.update('固定标题\n时间: 12:00:01\n固定页脚')
        self.assertEqual(second, '\033[2;1H时间: 12:00:01\033[K')
        self.assertNotIn('固定标题', second)
        self.assertNotIn('固定页脚', second)
        self.assertNotIn('J', second)
        self.assertEqual(renderer.update('固定标题\n时间: 12:00:01\n固定页脚'), '')

    def test_shortened_and_removed_rows_are_cleared_after_replacement_text(self):
        renderer = LineRenderer()
        renderer.update('abcdefghi\nremoved row')
        update = renderer.update('abc')
        self.assertEqual(update, '\033[1;1Habc\033[K\033[2;1H\033[K')

    def test_resize_is_the_only_later_reason_to_clear_screen(self):
        renderer = LineRenderer()
        renderer.update('标题\ncontent', (80, 24))
        self.assertEqual(renderer.update('标题\ncontent', (80, 24)), '')
        update = renderer.update('标题\ncontent', (60, 20))
        self.assertIn('\033[2J', update)
        self.assertTrue(renderer.full_redraw)

    def test_monitor_batches_differences_and_never_rewrites_static_rows(self):
        class Input(io.StringIO):
            def isatty(self): return True
        class Output(io.StringIO):
            def __init__(self): super().__init__(); self.writes = []
            def write(self, value): self.writes.append(value); return super().write(value)
        out = Output()
        waits = iter([False, True])
        with mock.patch('src.srunfusion_terminal.time.strftime', side_effect=['11-09 12:00:00', '11-09 12:00:01']):
            monitor(self.snapshot, input_stream=Input('\n'), out=out, counter_reader=lambda rows: {},
                    waiter=lambda stream, delay: next(waits))
        # Alternate-screen setup, one write per frame, and terminal restoration.
        self.assertEqual(len(out.writes), 4)
        self.assertNotIn('监控面板', out.writes[2])
        self.assertNotIn('\033[J', out.writes[2])
        self.assertNotIn('\033[2J', out.writes[2])
        self.assertIn('12:00:01', out.writes[2])

    def test_time_page_uses_recent_result_and_configured_sources(self):
        value = render_time_menu({'time': {'synchronized': True, 'source': 'http://10.1.88.4/',
                                          'protocol': 'HTTP Date'},
                                  'sources': ['ntp://10.1.1.1', 'http://10.1.88.4/']}, '2026-11-09 12:00:00')
        self.assertIn('配置模式: 自动校园取时', value)
        self.assertIn('最近取时来源: http://10.1.88.4/', value)
        self.assertIn('最近取时协议: HTTP Date', value)
        self.assertIn('1. ntp://10.1.1.1', value)
        self.assertIn('2. http://10.1.88.4/', value)
        self.assertIn('校时状态: 已校准', value)

    def test_live_time_page_refreshes_real_result_and_returns_choice(self):
        class Input(io.StringIO):
            def isatty(self): return True
        class Output(io.StringIO):
            def __init__(self): super().__init__(); self.writes = []
            def write(self, value): self.writes.append(value); return super().write(value)
        snapshots = iter([
            {'time': {'source': 'http://old/', 'protocol': 'HTTP Date', 'synchronized': True}, 'sources': ['ntp://custom']},
            {'time': {'source': 'ntp://new', 'protocol': 'SNTP', 'synchronized': True}, 'sources': ['ntp://custom']},
        ])
        waits = iter([False, True])
        out = Output()
        with mock.patch('src.srunfusion_terminal.time.strftime', side_effect=['2026-11-09 12:00:00', '2026-11-09 12:00:01']):
            result = live_time_menu(lambda: next(snapshots), input_stream=Input('2\n'), out=out,
                                    waiter=lambda stream, delay: next(waits))
        self.assertEqual(result, '2')
        self.assertEqual(len(out.writes), 4)
        self.assertIn('12:00:01', out.writes[2])
        self.assertIn('ntp://new', out.writes[2])
        self.assertIn('SNTP', out.writes[2])
        self.assertNotIn('修改时间源', out.writes[2])
        self.assertNotIn('\033[2J', out.writes[2])
        self.assertTrue(out.writes[2].startswith('\0337'))
        self.assertTrue(out.writes[2].endswith('\0338'))
        self.assertTrue(out.getvalue().endswith('\033[?25h\033[?1049l'))

    def test_live_time_page_non_tty_and_ctrl_c_return_safely(self):
        out = io.StringIO()
        self.assertEqual(live_time_menu(lambda: {}, input_stream=io.StringIO('3\n'), out=out), '3')
        self.assertIn('3) 手动时间', out.getvalue())
        class Input(io.StringIO):
            def isatty(self): return True
        def interrupt(stream, delay): raise KeyboardInterrupt()
        out = io.StringIO()
        self.assertEqual(live_time_menu(lambda: {}, input_stream=Input(), out=out, waiter=interrupt), '0')
        self.assertTrue(out.getvalue().endswith('\033[?25h\033[?1049l'))


if __name__ == '__main__':
    unittest.main()
