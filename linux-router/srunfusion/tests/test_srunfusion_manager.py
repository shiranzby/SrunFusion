"""Boot and reconnection sequencing of the real Manager with process/network fakes."""
import ast
import json
import os
import tempfile
import time
import types
import unittest
from unittest import mock
from src.srunfusion_dns import DNSManager
from src.srunfusion_routing import RoutingError
from src.srunfusion_core import resolve_physical_interface, resolve_profile_physical_interface


def load_manager():
    """Extract the real manager, avoiding Windows fcntl and WIP backend imports."""
    path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src', 'srunfusion.py')
    with open(path, encoding='utf8') as stream:
        tree = ast.parse(stream.read())
    namespace = {'os': os, 'json': json, 'time': time, 'RoutingError': RoutingError,
                'resolve_physical_interface': resolve_physical_interface,
                'resolve_profile_physical_interface': resolve_profile_physical_interface,
                'signal': types.SimpleNamespace(
        signal=mock.Mock(), SIGTERM=15, SIGINT=2), 'RUNTIME': '/unused', 'VERSION': '7.1'}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in ('read_json', 'write_json', 'Manager'):
            exec(compile(ast.Module([node], []), path, 'exec'), namespace)
    return namespace


class FakeSession:
    def __init__(self, profile, mode, events, up=True):
        self.profile, self.mode, self.events = profile, mode, events
        self.up, self.started, self.stopped = up, False, False

    def start(self):
        self.started = True
        self.events.append(('start', self.profile['id'], self.mode))
        return self.poll()

    def poll(self):
        live = self.started and self.up and not self.stopped
        return {'id': self.profile['id'], 'up': live, 'authenticated': live,
                'state': 'stopped' if self.stopped else 'authenticated' if live else 'failed', 'weight': 1,
                'ipv4': '10.31.1.' + str(self.profile['unit']), 'interface': 'ppp' + str(self.profile['unit'])}

    def stop(self):
        self.stopped = True
        self.events.append(('stop', self.profile['id'], self.mode))
        return self.poll()


class ManagerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ns = load_manager()
        self.events, self.created, self.time_outcomes = [], [], [False, True]
        self.first_bootstrap_up = True
        self.config = {'version': '7.1', 'physical_interface': 'eth0',
                       'profiles': [{'id': 'a', 'enabled': True, 'unit': 10},
                                    {'id': 'b', 'enabled': True, 'unit': 11}],
                       'routing': {'enabled': False}, 'ipv6': {}, 'time': {}}
        owner = self
        class Routing:
            def __init__(self, *_):
                pass
            def apply(self, sessions, load_balance=None):
                owner.events.append(('routing', tuple(item['id'] for item in sessions), load_balance))
                return {'active': [item['id'] for item in sessions]}
            def cleanup(self):
                owner.events.append(('routing_cleanup',))
            def remove(self, key):
                owner.events.append(('routing_remove', key))
        class IPv6:
            def __init__(self, *_):
                pass
            def apply(self, sessions):
                owner.events.append(('ipv6', tuple(item['id'] for item in sessions)))
                return {}
            def cleanup(self):
                owner.events.append(('ipv6_cleanup',))
        class Clock:
            def __init__(self, *_):
                self.last_result = {'synchronized': False}
            def synchronize(self, bind_address=None, interface=None):
                value = owner.time_outcomes.pop(0) if owner.time_outcomes else False
                owner.events.append(('time', bind_address, interface, value))
                self.last_result = {'synchronized': value}
                return self.last_result
        def session(profile, phy, runtime, encode_mode='s4', allow_srun3=False):
            if encode_mode == 'srun3':
                self.assertTrue(allow_srun3)
            item = FakeSession(profile, encode_mode, self.events,
                               self.first_bootstrap_up if encode_mode == 'srun3' else True)
            item.phy = phy
            self.created.append(item)
            return item
        self.ns.update(RoutingManager=Routing, IPv6Manager=IPv6, TimeManager=Clock, DNSManager=DNSManager,
                       ProfileSession=session, command=lambda *args, **kwargs: types.SimpleNamespace(
                           returncode=0, stdout='', stderr=''))
        self.manager = self.ns['Manager'](self.config, self.temp.name)

    def one_daemon_iteration(self):
        self.manager.stop = lambda: self.events.append(('manager_final_cleanup',))
        self.ns['time'] = types.SimpleNamespace(monotonic=lambda: 1000,
                                                sleep=lambda _: setattr(self.manager, 'stop_requested', True))
        self.manager.daemon()

    def test_network_failure_bootstraps_srun3_then_true_time_then_stops_before_s4(self):
        result = self.manager.start()
        events = self.events
        self.assertEqual(events[0], ('time', None, None, False))
        self.assertIn(('start', 'a', 'srun3'), events)
        bound = events.index(('time', '10.31.1.10', 'ppp10', True))
        stop = events.index(('stop', 'a', 'srun3'))
        formal = events.index(('start', 'a', 's4'))
        self.assertLess(bound, stop)
        self.assertLess(stop, formal)
        self.assertLess(events.index(('routing_cleanup',)), stop)
        self.assertIn(('start', 'b', 's4'), events)
        self.assertTrue(self.manager.time_ready)
        self.assertEqual(result['state'], 'online')

    def test_profile_specific_physical_interface_is_passed_to_session_factory(self):
        self.config['profiles'][1]['physical_interface'] = 'eth1'
        second = self.manager._session(self.config['profiles'][1])
        self.assertEqual(second.profile['id'], 'b')
        self.assertEqual(second.phy, 'eth1')

    def test_bootstrap_link_without_real_time_is_never_online_or_formal_s4(self):
        self.time_outcomes[:] = [False, False]
        result = self.manager.start()
        self.assertEqual(result['state'], 'waiting_for_real_time')
        self.assertFalse(self.manager.time_ready)
        self.assertFalse(result['time']['synchronized'])
        self.assertFalse(any(item.mode == 's4' for item in self.created))
        self.assertEqual([item.mode for item in self.created], ['srun3'])

    def test_temporary_stop_failure_does_not_claim_s4_transition_completed(self):
        original_factory = self.ns['ProfileSession']
        def factory(*args, **kwargs):
            item = original_factory(*args, **kwargs)
            if item.mode == 'srun3':
                item.stop = lambda: {'state': 'failed', 'error_code': 'stop_timeout'}
            return item
        self.ns['ProfileSession'] = factory
        result = self.manager.start()
        self.assertNotEqual(result['state'], 'online')
        self.assertFalse(any(item.mode == 's4' for item in self.created))

    def test_failed_profile_reconnect_does_not_stop_healthy_other_profile(self):
        a = FakeSession(self.config['profiles'][0], 's4', self.events, up=False)
        b = FakeSession(self.config['profiles'][1], 's4', self.events)
        a.started = b.started = True
        self.manager.sessions = {'a': a, 'b': b}
        self.manager.time_ready = True
        self.manager.clock.last_result = {'synchronized': True}
        self.manager.last_time_sync = 1000
        self.manager.start = lambda: None
        self.one_daemon_iteration()
        self.assertTrue(a.stopped)
        self.assertFalse(b.stopped)
        self.assertIn(('routing_remove', 'a'), self.events)
        self.assertNotIn(('routing_remove', 'b'), self.events)
        self.assertNotIn(('routing_cleanup',), self.events)
        self.assertNotIn(('ipv6_cleanup',), self.events)

    def test_dead_temporary_bootstrap_session_is_retried_instead_of_waiting_forever(self):
        dead = FakeSession(self.config['profiles'][0], 'srun3', self.events, up=False)
        dead.started = True
        self.manager.sessions = {'a': dead}
        starts = []
        self.manager.start = lambda: starts.append('bootstrap_attempt')
        self.one_daemon_iteration()
        self.assertGreaterEqual(len(starts), 2)  # initial start plus retry after detecting the dead temporary session

    def test_refresh_failure_does_not_reset_established_time_or_kill_profiles(self):
        a = FakeSession(self.config['profiles'][0], 's4', self.events)
        b = FakeSession(self.config['profiles'][1], 's4', self.events)
        a.started = b.started = True
        self.manager.sessions = {'a': a, 'b': b}
        self.manager.time_ready = True
        self.manager.last_time_sync = 0
        self.manager.config['time']['refresh_seconds'] = 10
        self.time_outcomes[:] = [False]
        self.manager.start = lambda: None
        self.one_daemon_iteration()
        self.assertTrue(self.manager.time_ready)
        self.assertFalse(self.manager.clock.last_result['synchronized'])
        self.assertFalse(a.stopped or b.stopped)

    def test_ipv6_without_global_address_stays_pending_and_retries(self):
        self.manager.config['ipv6'] = {'mode': 'nat66', 'upstream_profile': 'a'}
        a = FakeSession(self.config['profiles'][0], 's4', self.events)
        a.started = True
        self.manager.sessions = {'a': a}
        self.manager.reconcile()
        self.assertEqual(self.manager.state['ipv6']['state'], 'pending_upstream_ipv6')
        count = sum(event[0] == 'ipv6' for event in self.events)
        self.manager.last_ipv6_apply -= 11
        self.manager.reconcile()
        self.assertEqual(sum(event[0] == 'ipv6' for event in self.events), count + 1)

    def test_callback_change_reconciles_ipv6_without_rebuilding_ipv4_routing(self):
        a = FakeSession(self.config['profiles'][0], 's4', self.events)
        a.started = True
        self.manager.sessions = {'a': a}
        self.manager.ipv6.pd_token = mock.Mock(return_value=('first',))
        self.manager.reconcile()
        ipv4_count = sum(event[0] == 'routing' for event in self.events)
        ipv6_count = sum(event[0] == 'ipv6' for event in self.events)
        self.manager.ipv6.pd_token.return_value = ('renewed',)
        self.manager.reconcile()
        self.assertEqual(sum(event[0] == 'routing' for event in self.events), ipv4_count)
        self.assertEqual(sum(event[0] == 'ipv6' for event in self.events), ipv6_count + 1)


if __name__ == '__main__':
    unittest.main()
