"""Exercise the unified time manager without changing any host clock/routes."""
import datetime
import importlib.util
import json
import os
import tempfile
import time
import types
import unittest
from unittest import mock

from test_ntp_bootstrap import Clock, UdpResponder

MODULE = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src', 'srunfusion_time.py')
spec = importlib.util.spec_from_file_location('srunfusion_time_under_test', MODULE)
clock_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clock_module)


class TimeManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.setter = mock.Mock()
        self.clock = Clock()
        patch = mock.patch.object(clock_module, 'time', self.clock)
        patch.start()
        self.addCleanup(patch.stop)

    def manager(self, sources=None, **options):
        settings = dict(options)
        if sources is not None:
            settings['sources'] = sources
        return clock_module.TimeManager({'time': settings}, self.temp.name, self.setter)

    def persisted(self):
        with open(os.path.join(self.temp.name, 'time-status.json')) as stream:
            return json.load(stream)

    def test_default_ntp_is_first_and_success_stops_http_fallback(self):
        with mock.patch.object(clock_module, '_query_ntp', return_value=(1794190685, 0)) as ntp, \
                mock.patch.object(clock_module, '_query_http_date') as http:
            result = self.manager().synchronize()
        ntp.assert_called_once_with('10.1.1.1', 2, bind_address=None)
        http.assert_not_called()
        self.setter.assert_called_once_with(1794190685)
        self.assertEqual(result['protocol'], 'SNTP')
        self.assertTrue(result['synchronized'])
        self.assertFalse(result['saved_time_used'])
        self.assertTrue(self.persisted()['synchronized'])

    def test_default_http_fallback_is_source_bound_and_parses_actual_date_headers(self):
        commands = []
        headers = ('HTTP/1.1 302 Found\r\nDate: Mon, 09 Nov 2026 02:18:05 GMT\r\n'
                   'Location: /login\r\n\r\n')
        def run(argv, **kwargs):
            commands.append(argv)
            output = ('10.1.88.4 from 10.31.1.100 dev ppp18\n' if argv[0] == 'ip' else headers)
            return types.SimpleNamespace(returncode=0, stdout=output, stderr='')
        with mock.patch.object(clock_module, '_query_ntp', side_effect=TimeoutError()) as ntp, \
                mock.patch.object(clock_module.subprocess, 'run', side_effect=run):
            result = self.manager().synchronize(bind_address='10.31.1.100', interface='ppp18')
        ntp.assert_called_once_with('10.1.1.1', 2, bind_address='10.31.1.100')
        routes = [argv for argv in commands if argv[0] == 'ip']
        self.assertEqual(routes, [
            ['ip', '-4', 'route', 'get', '10.1.1.1', 'from', '10.31.1.100'],
            ['ip', '-4', 'route', 'get', '10.1.88.4', 'from', '10.31.1.100']])
        curl = [argv for argv in commands if argv[0] == 'curl'][0]
        self.assertEqual(curl[curl.index('--interface') + 1], '10.31.1.100')
        self.assertIn('--noproxy', curl)
        self.assertNotIn('-L', curl)
        expected = datetime.datetime(2026, 11, 9, 2, 18, 5, tzinfo=datetime.timezone.utc).timestamp()
        self.setter.assert_called_once_with(expected)
        self.assertEqual(result['protocol'], 'HTTP Date')
        self.assertEqual((result['interface'], result['source_ipv4']), ('ppp18', '10.31.1.100'))

    def test_wrong_interface_is_rejected_before_query_or_setter(self):
        route = types.SimpleNamespace(returncode=0, stdout='10.1.1.1 from 10.31.1.100 dev ppp0\n')
        with mock.patch.object(clock_module.subprocess, 'run', return_value=route), \
                mock.patch.object(clock_module, '_query_ntp') as query:
            result = self.manager(['ntp://10.1.1.1']).synchronize('10.31.1.100', 'ppp18')
        query.assert_not_called()
        self.setter.assert_not_called()
        self.assertFalse(result['synchronized'])
        self.assertFalse(self.persisted()['synchronized'])

    def test_missing_source_route_is_not_hidden_by_query_success(self):
        route = types.SimpleNamespace(returncode=2, stdout='')
        with mock.patch.object(clock_module.subprocess, 'run', return_value=route), \
                mock.patch.object(clock_module, '_query_http_date', return_value=(1794190685, 0)) as query:
            result = self.manager(['http://10.1.88.4/']).synchronize('10.31.1.100', 'ppp18')
        query.assert_not_called()
        self.setter.assert_not_called()
        self.assertFalse(result['synchronized'])

    def test_apply_false_receives_time_without_claiming_synchronization(self):
        with mock.patch.object(clock_module, '_query_ntp', return_value=(1794190685, 0)):
            result = self.manager(['ntp://10.1.1.1']).synchronize(apply=False)
        self.setter.assert_not_called()
        self.assertTrue(result['queried'])
        self.assertFalse(result['synchronized'])
        self.assertEqual(result['state'], 'time_received_only')
        self.assertFalse(self.persisted()['synchronized'])

    def test_setter_permission_failure_does_not_leave_previous_success_status(self):
        manager = self.manager(['ntp://10.1.1.1'])
        with mock.patch.object(clock_module, '_query_ntp', return_value=(1794190685, 0)):
            self.assertTrue(manager.synchronize()['synchronized'])
            self.setter.side_effect = PermissionError('clock permission denied')
            result = manager.synchronize()
        self.assertFalse(result['synchronized'])
        self.assertEqual(result['errors'], [{'source': 'ntp://10.1.1.1', 'error': 'PermissionError'}])
        self.assertFalse(manager.last_result['synchronized'])
        self.assertFalse(self.persisted()['synchronized'])

    def test_failed_queries_never_load_saved_status_as_current_time(self):
        with open(os.path.join(self.temp.name, 'time-status.json'), 'w') as stream:
            json.dump({'synchronized': True, 'epoch': 1794190685}, stream)
        with mock.patch.object(clock_module, '_query_ntp', side_effect=TimeoutError()), \
                mock.patch.object(clock_module, '_query_http_date', side_effect=OSError()):
            result = self.manager().synchronize()
        self.setter.assert_not_called()
        self.assertFalse(result['synchronized'])
        self.assertFalse(result['saved_time_used'])
        self.assertNotIn('epoch', result)
        self.assertFalse(self.persisted()['synchronized'])

    def test_total_query_budget_stops_after_consumed_time(self):
        def timeout(host, limit, bind_address=None):
            self.clock.elapsed += limit
            raise TimeoutError()
        with mock.patch.object(clock_module, '_query_ntp', side_effect=timeout) as query:
            result = self.manager(['ntp://10.1.1.1'] * 10, total_timeout=5, source_timeout=2).synchronize()
        self.assertEqual([call.args[1] for call in query.call_args_list], [2, 2, 1])
        self.assertEqual(self.clock.elapsed, 5)
        self.setter.assert_not_called()
        self.assertFalse(result['synchronized'])

    def test_real_local_udp_can_correct_large_private_clock_error(self):
        private = Clock(monotonic=time.monotonic, wall=946684800)
        original_query = clock_module._query_ntp
        with UdpResponder() as peer:
            def local_query(host, timeout, bind_address=None):
                return original_query(host, timeout, peer.port, bind_address)
            with mock.patch.object(clock_module, 'time', private), \
                    mock.patch.object(clock_module, '_query_ntp', side_effect=local_query):
                result = self.manager(['ntp://127.0.0.1'], source_timeout=.5).synchronize()
        self.assertTrue(result['synchronized'])
        self.assertAlmostEqual(result['epoch'], 1794190685, delta=.1)
        self.assertGreater(result['offset_seconds'], 800000000)
        self.setter.assert_called_once()


if __name__ == '__main__':
    unittest.main()
