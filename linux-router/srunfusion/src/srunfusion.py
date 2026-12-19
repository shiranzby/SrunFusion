#!/usr/bin/env python3
"""SrunFusion: isolated multi-account PPP, real time bootstrap and LAN sharing."""
import os
import sys
import json
import time
import signal
import socket
import subprocess
import ipaddress
import re
try:
    import fcntl
except ImportError:
    fcntl = None  # Offline tests also run on Windows; service execution is Linux.

from srunfusion_core import (DEFAULT_CONFIG, load_config, save_config, import_legacy_config,
                         default_config, ProfileSession, account_display,
                         resolve_physical_interface, resolve_profile_physical_interface)
from srunfusion_time import TimeManager, DEFAULT_SOURCES
from srunfusion_routing import RoutingManager, RoutingError
from srunfusion_ipv6 import IPv6Manager, record_pd_event
from srunfusion_dns import DNSManager, resolve_dns_upstreams, campus_rules
from srunfusion_openclash import inspect_openclash
from srunfusion_service import ServiceManager, recover_install
from srunfusion_terminal import main_menu, monitor, read_input, live_time_menu
from srunfusion_config import configure
from srunfusion_portal import PortalClient, PortalError
from srunfusion_wireless import (WIFI_CONFIG, configure_wifi, save_wifi_credentials,
                             save_wifi_settings, probe_wifi_capabilities,
                             load_wifi_runtime_config, wireless_daemon, wireless_status)

VERSION = '1.0.5'
RUNTIME = '/var/run/srunfusion'


def output(value):
    print(json.dumps(value, ensure_ascii=False), flush=True)


def recommended_coexistence_preview(campus_server='10.1.1.1'):
    server = (campus_server or '10.1.1.1').strip() or '10.1.1.1'
    return {
        'dns': {
            'enabled': True,
            'campus_only': True,
            'servers': [],
            'campus_enabled': True,
            'campus_server': server,
            'openclash_sync': True,
            'openclash_direct_rules': True,
            'openclash_overwrite_sync': True,
            'openclash_enforce_bootstrap_dns': True,
            'openclash_strip_geosite_cn': True,
        },
        'routing': {
            'passthrough_marks': ['0x162/0xffff'],
        },
    }


def migrate_srun71_config(source_path='/etc/srun71/config.json', target_path=DEFAULT_CONFIG,
                          dry_run=False, openclash_preset=False, force=False):
    src = os.path.normpath((source_path or '/etc/srun71/config.json').strip() or '/etc/srun71/config.json')
    dst = os.path.normpath((target_path or DEFAULT_CONFIG).strip() or DEFAULT_CONFIG)
    if src == dst:
        raise ValueError('源配置与目标配置路径不能相同，请保留旧配置作为冷备')
    if not os.path.exists(src):
        raise FileNotFoundError('未找到旧版 srun71 配置文件')
    if not dry_run and not force and os.path.exists(dst):
        raise ValueError('目标配置已存在，未覆盖（可先使用 --dry-run 预检或显式传入 --force）')

    migrated = load_config(src)
    changes = []
    source_version = migrated.get('version', '1.0')
    if source_version != '1.0':
        migrated['version'] = '1.0'
        changes.append('version: %s -> 1.0' % source_version)

    dns_cfg = dict(migrated.get('dns') or {})
    routing_cfg = dict(migrated.get('routing') or {})
    campus_server = str(dns_cfg.get('campus_server') or '10.1.1.1').strip() or '10.1.1.1'
    dns_cfg['campus_server'] = campus_server
    dns_cfg.setdefault('campus_enabled', True)
    if not dns_cfg.get('campus_domains'):
        dns_cfg['campus_domains'] = ['nchu.edu.cn']

    if 'servers' in dns_cfg and isinstance(dns_cfg['servers'], list):
        orig_servers = list(dns_cfg['servers'])
        filtered = [s for s in orig_servers if str(s).strip() != '8.8.8.8']
        if len(filtered) != len(orig_servers):
            if not filtered and not dns_cfg.get('campus_only', False):
                filtered = [campus_server]
            dns_cfg['servers'] = filtered
            changes.append('removed legacy 8.8.8.8 from dns.servers')

    if openclash_preset:
        dns_cfg.update({
            'enabled': True,
            'campus_only': True,
            'campus_enabled': True,
            'servers': [],
            'openclash_sync': True,
            'openclash_direct_rules': True,
            'openclash_overwrite_sync': True,
            'openclash_enforce_bootstrap_dns': True,
            'openclash_strip_geosite_cn': True,
        })
        marks = list(routing_cfg.get('passthrough_marks') or [])
        if not any(str(m).strip().lower() == '0x162/0xffff' for m in marks):
            marks.append('0x162/0xffff')
        routing_cfg['passthrough_marks'] = marks
        changes.append('applied OpenClash campus coexistence preset (campus_only + hooks + overwrite + passthrough 0x162/0xffff)')

    migrated['dns'] = dns_cfg
    migrated['routing'] = routing_cfg

    if dns_cfg.get('enabled', False):
        resolve_dns_upstreams(dns_cfg)
        campus_rules(dns_cfg)
    if dns_cfg.get('openclash_sync', False) or dns_cfg.get('openclash_overwrite_sync', False):
        campus_rules(dict(dns_cfg, campus_enabled=True))
    if routing_cfg.get('passthrough_marks'):
        RoutingManager._parse_passthrough_marks(routing_cfg['passthrough_marks'])

    if not dry_run:
        save_config(migrated, dst)

    profiles = migrated.get('profiles') or []
    legacy_wifi = os.path.join(os.path.dirname(src), 'wifi.json')
    return {
        'state': 'dry_run' if dry_run else 'migrated',
        'source': src,
        'target': dst,
        'source_preserved': True,
        'target_exists': os.path.exists(dst),
        'credentials_hidden': True,
        'profile_count': len(profiles),
        'enabled_profiles': sum(1 for p in profiles if p.get('enabled', True)),
        'profile_ids': [p.get('id', '') for p in profiles],
        'openclash_preset': bool(openclash_preset),
        'legacy_wifi_config_detected': os.path.exists(legacy_wifi),
        'changes': changes,
        'recommended_coexistence_preview': recommended_coexistence_preview(campus_server),
        'next_steps': [
            '1. 运行 srunfusion doctor 核查依赖与多插件 DNS 诊断（零中断只读）',
            '2. 切流窗口执行: /etc/init.d/srun71-pppoe stop && /etc/init.d/srun71-pppoe disable && /etc/init.d/srunfusion-pppoe enable && /etc/init.d/srunfusion-pppoe start',
            '3. 保留 /etc/srun71 作为冷备；如需秒级回退: /etc/init.d/srunfusion-pppoe stop && /etc/init.d/srun71-pppoe start',
        ],
    }


def reconcile_firewall_signal(runtime_dir=RUNTIME, proc_root='/proc', killer=None):
    status = read_json(os.path.join(runtime_dir, 'status.json'), {})
    pid = status.get('pid') if isinstance(status, dict) else None
    if not isinstance(pid, int) or pid <= 1:
        return {'state': 'not_running'}
    try:
        with open(os.path.join(proc_root, str(pid), 'cmdline'), 'rb') as stream:
            cmdline = stream.read().decode('utf-8', 'replace').replace('\0', ' ').lower()
    except OSError:
        return {'state': 'not_running', 'pid': pid}
    if 'srunfusion' not in cmdline:
        return {'state': 'not_running', 'pid': pid}
    sig = getattr(signal, 'SIGUSR1', None)
    if sig is None and killer is None:
        return {'state': 'error', 'pid': pid, 'error': 'SIGUSR1 unavailable'}
    try:
        if killer is not None:
            killer(pid, sig)
        else:
            os.kill(pid, sig)
    except OSError as error:
        return {'state': 'error', 'pid': pid, 'error': str(error)}
    return {'state': 'signaled', 'pid': pid}


def command(args, timeout=7):
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def read_json(path, default=None):
    try:
        with open(path, encoding='utf-8') as stream:
            return json.load(stream)
    except (OSError, ValueError):
        return default


def write_json(path, value):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    temporary = os.path.join(parent, '.srunfusion-' + os.urandom(8).hex() + '.tmp')
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.flush()
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def detect_lan_subnet(lan_interface='br-lan'):
    try:
        lan = command(['ip', '-4', '-o', 'addr', 'show', 'dev', lan_interface]).stdout
    except (OSError, subprocess.SubprocessError):
        lan = ''
    return next((str(ipaddress.IPv4Interface(word).network) for word in lan.split()
                 if '/' in word and word.count('.') == 3), '192.168.6.0/24')


def devices():
    """DHCP labels and MACs, no device credentials."""
    rows = {}
    try:
        with open('/tmp/dhcp.leases', encoding='utf-8', errors='replace') as stream:
            for line in stream:
                fields = line.split()
                if len(fields) >= 4:
                    rows[fields[1].lower()] = {'mac': fields[1].lower(), 'ipv4': fields[2],
                                               'label': fields[3] if fields[3] != '*' else fields[2]}
    except OSError:
        pass
    return list(rows.values())


class Manager:
    def __init__(self, config, runtime_dir=RUNTIME):
        self.config = config
        self.runtime = runtime_dir
        os.makedirs(runtime_dir, mode=0o700, exist_ok=True)
        os.chmod(runtime_dir, 0o700)
        self.routing = RoutingManager(config, runtime_dir)
        self.ipv6 = IPv6Manager(config, runtime_dir)
        entry_file = globals().get('__file__')
        if entry_file:
            self.ipv6.entry_script = os.path.realpath(entry_file)
        self.clock = TimeManager(config, runtime_dir)
        self.dns = DNSManager(config, runtime_dir)
        self.sessions = {}
        self.stop_requested = False
        self.last_signature = None
        self.last_routing_signature = None
        self.last_ipv6_signature = None
        self.last_ipv6_apply = 0
        self.last_firewall_check = 0.0
        self.firewall_reload_requested = False
        self.last_resource_check = -60.0
        self.last_resource_state = None
        self.route_owner = read_json(runtime_dir + '/default-route.json')
        self.last_retry = {}
        self.last_time_sync = 0
        self.time_ready = False
        self.state = {'version': VERSION, 'state': 'initializing', 'time': {}, 'sessions': []}

    def _session(self, profile, encoding='s4'):
        resolver = globals().get('resolve_profile_physical_interface')
        if resolver is None:
            resolver = lambda item, config: resolve_physical_interface(
                config['physical_interface'], config['physical_interface'])
        physical_interface = resolver(profile, self.config)
        return ProfileSession(profile, physical_interface, self.runtime,
                              encode_mode=encoding, allow_srun3=encoding == 'srun3')

    def _wait(self, session, timeout=30):
        session.start()
        until = time.monotonic() + timeout
        while time.monotonic() < until and not self.stop_requested:
            state = session.poll()
            if state['up'] or state['state'] == 'failed':
                return state
            time.sleep(.25)
        return session.poll()

    def _active(self):
        active = []
        for session in self.sessions.values():
            item = session.poll()
            if item['up']:
                active.append(item)
        return active

    def _set_default(self, sessions):
        # Explicit routing.enable owns a fallback router route, preserving existing routes.
        if not self.config.get('routing', {}).get('enabled', False):
            return
        desired = sessions[0]['interface'] if sessions else None
        if self.route_owner == desired:
            return
        if self.route_owner:
            command(['ip', '-4', 'route', 'del', 'default', 'dev', self.route_owner, 'metric', '71'])
        self.route_owner = None
        if desired:
            result = command(['ip', '-4', 'route', 'add', 'default', 'dev', desired, 'metric', '71'])
            if result.returncode:
                raise OSError('无法建立本服务的默认出口，原路由保持')
            self.route_owner = desired
        write_json(self.runtime + '/default-route.json', self.route_owner)

    def _publish(self):
        self.state['sessions'] = [session.poll() for session in self.sessions.values()]
        self.state['time'] = self.clock.last_result
        self.state['pid'] = os.getpid()
        self.state['updated_monotonic'] = time.monotonic()
        write_json(self.runtime + '/status.json', self.state)
        return self.state

    def bootstrap(self):
        """Real time first; verified timestamp-free SRUN3 opens a temporary wired path."""
        self.state['state'] = 'getting_network_time'
        if self.clock.synchronize()['synchronized']:
            self.last_time_sync = time.monotonic()
            self.time_ready = True
            return True
        profiles = [profile for profile in self.config['profiles'] if profile['enabled']]
        if not profiles or self.config.get('time', {}).get('bootstrap_protocol', 'srun3') != 'srun3':
            return False
        self.state['state'] = 'wired_srun3_time_bootstrap'
        temporary = self._session(profiles[0], 'srun3')
        self.sessions[profiles[0]['id']] = temporary
        result = self._wait(temporary)
        if not result['up']:
            temporary.stop()
            self.sessions.clear()
            return False
        self.routing.apply([result], load_balance=False)
        synchronized = self.clock.synchronize(result['ipv4'], result['interface'])['synchronized']
        if synchronized:
            self.last_time_sync = time.monotonic()
            self.routing.cleanup()
            stopped = temporary.stop()
            if stopped['state'] != 'stopped':
                self.state['state'] = 'bootstrap_cleanup_failed'
                return False
            self.sessions.clear()
            self.time_ready = True
        return synchronized

    def start(self):
        if not any(profile['enabled'] for profile in self.config['profiles']):
            raise ValueError('请先添加至少一个已启用账号')
        if not self.time_ready and not self.bootstrap():
            self.state['state'] = 'waiting_for_real_time'
            return self._publish()
        for profile in self.config['profiles']:
            if not profile['enabled']:
                continue
            session = self._session(profile, profile.get('encoding', 's4'))
            self.sessions[profile['id']] = session
            self._wait(session)
        self.reconcile()
        return self._publish()

    def _wireless_aggregate_session(self):
        policy = self.config.get('connection_policy') or {}
        if policy.get('mode') != 'both' or not policy.get('aggregate'):
            return None
        status_fn = globals().get('wireless_status')
        if status_fn is None:
            return None
        try:
            w = status_fn()
        except Exception:
            return None
        if not isinstance(w, dict) or w.get('state') != 'online':
            return None
        iface = w.get('interface') or ''
        ipv4 = w.get('ipv4') or ''
        gw = w.get('gateway') or ''
        if not iface or not ipv4 or not gw:
            return None
        import ipaddress as _ipaddr
        try:
            _ipaddr.IPv4Address(ipv4)
            _ipaddr.IPv4Address(gw)
        except ValueError:
            return None
        weight = int((self.config.get('routing') or {}).get('wireless_weight', 1) or 1)
        weight = max(1, min(256, weight))
        return {
            'id': 'wireless',
            'kind': 'wireless',
            'unit': 250,
            'interface': iface,
            'ipv4': ipv4,
            'peer': gw,
            'gateway': gw,
            'weight': weight,
            'up': True,
        }

    def _probe_resource(self, active):
        url = self.config.get('resource_url', 'http://web.nchu.edu.cn/')
        if not url:
            self.state['resource'] = 'disabled'
            self.last_resource_state = 'disabled'
            return
        if not active:
            self.state['resource'] = 'disconnected'
            self.last_resource_state = 'disconnected'
            return
        now = time.monotonic()
        if self.last_resource_state in ('reachable', 'unreachable') and now - self.last_resource_check < 60:
            return
        client_cls = globals().get('PortalClient')
        err_cls = globals().get('PortalError', Exception)
        if client_cls is None:
            return
        try:
            client = client_cls({
                'portal_url': 'http://10.1.88.4',
                'username': '',
                'password': '',
                'ac_id': 'auto',
                'resource_url': url,
                'resource_marker': self.config.get('resource_marker', ''),
            })
            ok = client.resource_ready(active[0])
            self.last_resource_state = 'reachable' if ok else 'unreachable'
        except err_cls:
            self.last_resource_state = 'unreachable'
        except Exception:
            self.last_resource_state = 'unreachable'
        self.last_resource_check = now
        self.state['resource'] = self.last_resource_state

    def reconcile(self):
        active = self._active()
        wireless_link = self._wireless_aggregate_session()
        routing_sessions = list(active) + ([wireless_link] if wireless_link else [])
        signature = tuple((row['id'], row['ipv4'], row.get('ipv6')) for row in active)
        routing_sig = tuple(
            (row['id'], row['ipv4'], row.get('interface'), row.get('peer'), row.get('weight'))
            for row in routing_sessions
        )
        firewall_stale = False
        if active and self.config.get('routing', {}).get('enabled') and routing_sig == self.last_routing_signature:
            if self.firewall_reload_requested or time.monotonic() - self.last_firewall_check >= 15:
                self.last_firewall_check = time.monotonic()
                self.firewall_reload_requested = False
                if hasattr(self.routing, 'firewall_intact') and not self.routing.firewall_intact():
                    firewall_stale = True
        if routing_sig != self.last_routing_signature or firewall_stale:
            self.state['routing'] = self.routing.apply(routing_sessions)
            self.last_firewall_check = time.monotonic()
            self.firewall_reload_requested = False
            self._set_default(active)
            if routing_sig != self.last_routing_signature and active:
                self.state['dns'] = self.dns.apply()
            self.last_signature = signature
            self.last_routing_signature = routing_sig
        self._probe_resource(active)
        pd_token = self.ipv6.pd_token(active) if hasattr(self.ipv6, 'pd_token') else None
        ipv6_signature = (signature, pd_token)
        settings = self.config.get('ipv6', {})
        selected = next((row for row in active if row['id'] == settings.get('upstream_profile')), None)
        selected = selected or (active[0] if active else None)
        ipv6_state = self.state.get('ipv6', {}).get('state')
        retry_states = {'pending', 'partial', 'pending_pd', 'pending_upstream_ipv6', 'waiting_upstream'}
        retry_ipv6 = (
            ipv6_state in retry_states
            and (selected is None or selected.get('ipv6_enabled', True))
            and time.monotonic() - self.last_ipv6_apply >= 10
        )
        if ipv6_signature != self.last_ipv6_signature or retry_ipv6:
            if settings.get('mode', 'off') != 'off' and active:
                write_json(os.path.join(self.runtime, 'ipv6-owner.json'),
                           {'owner': 'wired', 'pid': os.getpid()})
            self.state['ipv6'] = self.ipv6.apply(active)
            self.last_ipv6_signature = ipv6_signature
            self.last_ipv6_apply = time.monotonic()
            if settings.get('mode', 'off') != 'off':
                if selected and not selected.get('ipv6'):
                    self.state['ipv6']['state'] = 'pending_upstream_ipv6'
        enabled_count = sum(profile['enabled'] for profile in self.config['profiles'])
        self.state['state'] = 'online' if len(active) == enabled_count else 'degraded'
        return self._publish()

    def daemon(self):
        def stop(_signal, _frame):
            self.stop_requested = True
        def reload_fw(_signal, _frame):
            self.firewall_reload_requested = True
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        if hasattr(signal, 'SIGUSR1'):
            signal.signal(signal.SIGUSR1, reload_fw)
        try:
            try:
                self.start()
            except (OSError, ValueError, RoutingError, subprocess.SubprocessError) as error:
                self.state['state'] = 'degraded'
                self.state['last_error'] = type(error).__name__
                try:
                    self._publish()
                except OSError:
                    pass
            while not self.stop_requested:
                try:
                    if not self.time_ready:
                        if self.sessions:
                            active = self._active()
                            if active:
                                self.routing.apply(active, load_balance=False)
                                self.clock.synchronize(active[0]['ipv4'], active[0]['interface'])
                            else:
                                self.stop_sessions()
                        if self.clock.last_result.get('synchronized'):
                            self.time_ready = True
                            self.last_time_sync = time.monotonic()
                            self.stop_sessions()
                            self.start()
                        elif not self.sessions:
                            self.start()
                    else:
                        for profile in self.config['profiles']:
                            if not profile['enabled']:
                                continue
                            session = self.sessions.get(profile['id'])
                            if (not session or not session.poll()['up']) and time.monotonic() - self.last_retry.get(profile['id'], 0) > 15:
                                if session:
                                    self.routing.remove(profile['id'])
                                    session.stop()
                                    self._set_default(self._active())
                                session = self._session(profile, profile.get('encoding', 's4'))
                                self.sessions[profile['id']] = session
                                self._wait(session)
                                self.last_retry[profile['id']] = time.monotonic()
                        self.reconcile()
                        if time.monotonic() - self.last_time_sync > self.config.get('time', {}).get('refresh_seconds', 1800):
                            active = self._active()
                            if active:
                                self.clock.synchronize(active[0]['ipv4'], active[0]['interface'])
                                self.last_time_sync = time.monotonic()
                    self.state.pop('last_error', None)
                except (OSError, ValueError, RoutingError, subprocess.SubprocessError) as error:
                    self.state['state'] = 'degraded'
                    self.state['last_error'] = type(error).__name__
                    try:
                        self._publish()
                    except OSError:
                        pass
                time.sleep(2)
        finally:
            self.stop()

    def stop_sessions(self):
        errors = []
        owner_path = os.path.join(self.runtime, 'ipv6-owner.json')
        owner = read_json(owner_path, {})
        if isinstance(owner, dict) and owner.get('owner') == 'wired':
            try:
                os.unlink(owner_path)
            except OSError:
                pass
        for component in (self.ipv6, self.dns, self.routing):
            try:
                component.cleanup()
            except (OSError, ValueError, RoutingError) as error:
                errors.append(type(error).__name__)
        self.last_signature = self.last_routing_signature = self.last_ipv6_signature = None
        if self.route_owner:
            command(['ip', '-4', 'route', 'del', 'default', 'dev', self.route_owner, 'metric', '71'])
            self.route_owner = None
            write_json(self.runtime + '/default-route.json', None)
        failed = {}
        for key, session in self.sessions.items():
            stopped = session.stop()
            if stopped['state'] != 'stopped':
                failed[key] = session
        self.sessions = failed
        self.last_signature = None
        if failed:
            raise OSError('部分自有会话未能停止；保留所有权记录以便继续清理')
        if errors:
            raise OSError('部分网络资源未能清理：' + ', '.join(errors))

    def stop(self):
        # Adopt only our profile ownership records, never external ppp0.
        for profile in self.config['profiles']:
            if profile['id'] not in self.sessions:
                self.sessions[profile['id']] = self._session(profile)
        self.stop_sessions()
        self.state['state'] = 'stopped'
        return self._publish()


def snapshot_reader(config_path):
    service = ServiceManager(os.path.realpath(__file__), config_path=config_path)
    cached = {'at': -10., 'flags': {}}
    def snapshot():
        config = load_config(config_path, missing_ok=True)
        state = read_json(RUNTIME + '/status.json', {'version': VERSION, 'state': 'stopped'})
        if time.monotonic() - cached['at'] >= 5:
            cached.update(at=time.monotonic(), flags=service.status())
        state = dict(state, service_running=cached['flags'].get('running', False),
                     autostart_enabled=cached['flags'].get('enabled', False),
                     physical_interface=config['physical_interface'], runtime_dir=RUNTIME)
        if not state.get('sessions'):
            state['sessions'] = [dict(id=p['id'], label=p['label'], enabled=p['enabled'], up=False,
                interface='ppp' + str(p['unit'])) for p in config['profiles']]
        names = {profile['id']: account_display(profile, index)
                 for index, profile in enumerate(config['profiles'], 1)}
        state['sessions'] = [dict(row, display_name=names.get(row['id'], '未保存账号'))
                             for row in state['sessions']]
        return state
    snapshot.invalidate = lambda: cached.update(at=-10.)
    return snapshot


def show_logs(config_path):
    config = load_config(config_path, missing_ok=True)
    found = False
    for index, profile in enumerate(config['profiles'], 1):
        path = os.path.join(RUNTIME, profile['id'], 'pppd.log')
        try:
            with open(path, encoding='utf8', errors='replace') as stream:
                lines = stream.read().splitlines()[-30:]
        except OSError:
            continue
        print('\n--- %s ---' % account_display(profile, index))
        for line in lines:
            if re.search(r'\b(user|password|passwd|secret|token|challenge|name)\b', line, re.I) or \
                    re.search(r'\[(?:PAP|CHAP|EAP)\b', line, re.I) or \
                    '{S4}' in line or '{SRUN3}' in line:
                line = '[认证字段已隐藏]'
            else:
                secrets = sorted((s for s in (profile['username'], profile['password']) if s),
                                 key=len, reverse=True)
                for secret in secrets:
                    line = line.replace(secret, '[隐藏]')
            print(line)
        found = True
    if not found:
        print('暂无拨号日志。')


def synchronize_now(config_path):
    config = load_config(config_path)
    state = read_json(RUNTIME + '/status.json', {})
    active = next((row for row in state.get('sessions', []) if row.get('up')), None)
    clock = TimeManager(config, RUNTIME)
    return clock.synchronize(active.get('ipv4'), active.get('interface')) if active else clock.synchronize()


def time_snapshot(config_path):
    config = load_config(config_path, missing_ok=True)
    sources = config.get('time', {}).get('sources') or list(DEFAULT_SOURCES)
    if isinstance(sources, str):
        sources = sources.replace(',', ' ').split()
    state = read_json(RUNTIME + '/status.json', {})
    clock = read_json(RUNTIME + '/time-status.json', state.get('time', {}))
    return {'time': clock, 'sources': sources,
            'mode': '自动校园取时' if sources == DEFAULT_SOURCES else '自定义取时'}


def time_menu(config_path):
    option = live_time_menu(lambda: time_snapshot(config_path))
    if option == '1':
        result = synchronize_now(config_path)
        print('校时成功：%s / %s' % (result.get('protocol', ''), result.get('source', ''))
              if result.get('synchronized') else '未取得有效时间，请检查校园时间源。')
    elif option == '2':
        config = load_config(config_path, missing_ok=True)
        current = time_snapshot(config_path)
        recent = current['time'] or {}
        print('\n当前取时方式: ' + current['mode'])
        print('最近实际来源: %s / %s' % (recent.get('source') or '尚未取得', recent.get('protocol') or '-'))
        print('当前配置来源（按优先级）:')
        for index, source in enumerate(current['sources'], 1):
            print('  %d. %s' % (index, source))
        print('1) 自动校园取时（默认）  2) 自定义时间源  0) 返回')
        choice = read_input('请选择 [1]: ') or '1'
        if choice == '1':
            sources = list(DEFAULT_SOURCES)
        elif choice == '2':
            value = read_input('时间源，空格/逗号分隔（留空保留）: ')
            if not value:
                return
            sources = value.replace(',', ' ').split()
        else:
            return
        config.setdefault('time', {})['sources'] = sources
        save_config(config, config_path)
        print('时间源已保存：' + ('自动校园取时' if sources == DEFAULT_SOURCES else '自定义取时'))
    elif option == '3':
        value = read_input('新时间 YYYYMMDDHHMMSS（留空取消）: ')
        if value:
            if not re.fullmatch(r'[0-9]{14}', value):
                raise ValueError('请输入14位年月日时分秒')
            stamp = '%s-%s-%s %s:%s:%s' % (value[:4], value[4:6], value[6:8], value[8:10], value[10:12], value[12:])
            if command(['date', '-s', stamp]).returncode:
                raise OSError('时间设置失败')
            print('时间已设置。')


def management_menu(config_path):
    service = ServiceManager(os.path.realpath(__file__), config_path=config_path)
    reader = snapshot_reader(config_path)
    if not load_config(config_path, missing_ok=True)['profiles']:
        print('\n========== 首次使用 ==========\n尚未配置账号，请先选择菜单 3) 账号连接配置。')
    def service_action(action):
        result = service.action(action)
        print({'start': '连接已启动，请在监控面板查看状态。', 'stop': '连接已断开。',
               'restart': '正在重新连接，请在监控面板查看状态。'}.get(action, result.get('state', '完成')))
    def install():
        current = service.status()
        if current.get('installed'):
            if current.get('enabled'):
                print('开机自启已安装并启用，无需重复安装。')
            else:
                service.action('enable')
                print('服务已安装，现已启用开机自启。')
            print('当前连接保持；' + ('服务运行中。' if current.get('running') else '服务未运行，可用菜单 1 启动。'))
            return
        now = read_input('现在启动服务？[Y/n]: ').lower() not in ('n', 'no')
        service.action('install', start=now)
        print('单文件与开机自启已安装' + ('，服务已启动。' if now else '；当前连接保持，开机后生效。'))
    def uninstall():
        if read_input('确认卸载服务？输入 yes 确认: ') == 'yes':
            service.action('uninstall')
            print('服务已卸载，单文件和账号配置保留。')
        else:
            print('已取消。')
    def guarded(action):
        def call():
            try:
                action()
            except (OSError, ValueError, RoutingError) as error:
                print('操作未完成：' + str(error))
            finally:
                reader.invalidate()
        return call
    actions = {'1': lambda: service_action('start'), '2': lambda: service_action('stop'),
        '3': lambda: configure(config_path), '4': lambda: show_logs(config_path),
        '6': install, '7': uninstall, '8': lambda: time_menu(config_path),
        '9': lambda: service_action('restart')}
    main_menu({key: guarded(action) for key, action in actions.items()}, reader)


def read_settings_input():
    payload = sys.stdin.buffer.read(16385)
    if len(payload) > 16384:
        raise ValueError('配置内容过大')
    try:
        data = json.loads(payload.decode('utf-8'))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError('无效的 JSON 配置') from None
    if not isinstance(data, dict):
        raise ValueError('配置应为 JSON 对象')
    return data


def detect_physical_interface(current='eth0'):
    """Choose a carrier-up physical interface without touching network state."""
    sys_class = '/sys/class/net'
    candidates = []
    try:
        names = os.listdir(sys_class)
    except OSError:
        names = []
    for name in names:
        if (name == 'lo' or name.startswith(('br-', 'br', 'ppp', 'wl', 'wlan',
                                              'docker', 'veth', 'sf_'))):
            continue
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', name):
            continue
        try:
            with open(os.path.join(sys_class, name, 'carrier'), encoding='ascii') as stream:
                if stream.read().strip() == '1':
                    candidates.append((0, name))
                    continue
            with open(os.path.join(sys_class, name, 'operstate'), encoding='ascii') as stream:
                if stream.read().strip() == 'up':
                    candidates.append((1, name))
        except OSError:
            continue
    if candidates:
        candidates.sort()
        return candidates[0][1]
    if isinstance(current, str) and re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', current):
        return current
    return 'eth0'


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    path = None
    if '--config' in args:
        index = args.index('--config')
        if index + 1 >= len(args):
            raise ValueError('--config 需要文件路径')
        path = args[index + 1]
        del args[index:index + 2]
    action = args[0] if args else 'menu'
    if action == 'wifi-config':
        configure_wifi(path or WIFI_CONFIG)
        return 0
    if action == 'wifi-check':
        load_wifi_runtime_config(path or WIFI_CONFIG)
        return 0
    if action == 'wifi-save':
        save_wifi_settings(path or WIFI_CONFIG, read_settings_input())
        return 0
    if action == 'wifi-credential-save':
        save_wifi_credentials(path or WIFI_CONFIG, read_settings_input())
        return 0
    if action == 'wifi-status':
        output(wireless_status())
        return 0
    if action == 'wifi-channels':
        output(probe_wifi_capabilities())
        return 0
    if action == 'wifi-daemon':
        wireless_daemon(path or WIFI_CONFIG)
        return 0
    path = path or DEFAULT_CONFIG
    if action == 'pppoe-check':
        config = load_config(path, missing_ok=True)
        if not any(profile['enabled'] for profile in config['profiles']):
            raise ValueError('请先在有线账号连接配置中启用 PPPoE 账号')
        return 0
    if action == 'pppoe-interface-save':
        config = load_config(path, missing_ok=True)
        config['physical_interface'] = read_settings_input().get('physical_interface')
        save_config(config, path)
        return 0
    if action == 'pppoe-account-save':
        settings = read_settings_input()
        profile_id = settings.get('profile_id')
        if profile_id is None:
            profile_id = ''
        create_profile = profile_id == '__new__'
        if not isinstance(profile_id, str) or (profile_id and not create_profile and
                                               not re.fullmatch(r'[a-zA-Z0-9_]{1,10}', profile_id)):
            raise ValueError('有线账号配置 ID 无效')
        # LuCI may save the first account before the package has created the
        # runtime config file.  Treat that first save as an empty profile set
        # so the command can create the primary profile atomically.
        config = load_config(path, missing_ok=True)
        username = settings.get('username', '')
        password = settings.get('password', '')
        if not isinstance(username, str) or '\x00' in username or len(username) > 200:
            raise ValueError('有线认证账号格式无效')
        if not isinstance(password, str) or '\x00' in password or len(password) > 200:
            raise ValueError('有线认证密码格式无效')
        profile = next((item for item in config['profiles'] if item['id'] == profile_id), None)
        if profile is None and not profile_id and config['profiles']:
            profile = config['profiles'][0]
            profile_id = profile['id']
        if profile is None and profile_id and not create_profile:
            raise ValueError('有线账号配置不存在')
        if profile is None and (not config['profiles'] or create_profile):
            if create_profile and config['profiles']:
                used_ids = {item['id'] for item in config['profiles']}
                number = 2
                while 'account%d' % number in used_ids:
                    number += 1
                profile_id = 'account%d' % number
                label = '账号%d' % (len(config['profiles']) + 1)
            else:
                profile_id = 'primary' if create_profile or not profile_id else profile_id
                label = '主线路'
            used_units = {item['unit'] for item in config['profiles']}
            unit = next((candidate for candidate in range(10, 255) if candidate not in used_units), None)
            if unit is None:
                raise ValueError('没有可用的 PPPoE 会话编号')
            if not username or not password:
                raise ValueError('新建有线账号时必须填写账号和密码')
            profile = {
                'id': profile_id,
                'label': label,
                'username': username,
                'password': password,
                'enabled': True,
                'ipv6_enabled': True,
                'unit': unit,
                'weight': 1,
            }
            config['profiles'].append(profile)
        if username:
            profile['username'] = username
        if password:
            profile['password'] = password
        if 'alias' in settings:
            alias = settings.get('alias')
            if not isinstance(alias, str) or len(alias.strip()) > 64 or any(
                    ord(char) < 32 or ord(char) == 127 for char in alias):
                raise ValueError('有线线路备注格式无效')
            cleaned_alias = alias.strip()
            if cleaned_alias:
                profile['alias'] = cleaned_alias
            else:
                profile.pop('alias', None)
        if 'weight' in settings and str(settings.get('weight')).strip() != '':
            raw_weight = settings.get('weight')
            if isinstance(raw_weight, bool):
                raise ValueError('有线线路权重格式无效')
            try:
                weight = int(raw_weight)
            except (TypeError, ValueError):
                raise ValueError('有线线路权重格式无效') from None
            if not 1 <= weight <= 256:
                raise ValueError('有线线路权重须在 1 到 256 之间')
            profile['weight'] = weight
        if 'enabled' in settings:
            profile['enabled'] = bool(settings.get('enabled'))
        if 'resource_url' in settings:
            resource_url = settings.get('resource_url')
            if not isinstance(resource_url, str) or '\x00' in resource_url or len(resource_url) > 256:
                raise ValueError('校园资源探测地址格式无效')
            cleaned_url = resource_url.strip()
            if cleaned_url and not re.match(
                    r'^https?://[A-Za-z0-9_.:-]+(?::[0-9]{1,5})?(?:/.*)?$', cleaned_url, re.I):
                raise ValueError('校园资源探测地址格式无效')
            config['resource_url'] = cleaned_url
        physical_interface = settings.get('physical_interface')
        if physical_interface is not None:
            if not isinstance(physical_interface, str):
                raise ValueError('有线物理接口格式无效')
            config['physical_interface'] = physical_interface
        profile_physical_interface = settings.get('profile_physical_interface')
        if profile_physical_interface is not None:
            if not isinstance(profile_physical_interface, str):
                raise ValueError('账号物理接口格式无效')
            if profile_physical_interface:
                profile['physical_interface'] = profile_physical_interface
            else:
                profile.pop('physical_interface', None)
        policy_mode = settings.get('connection_policy')
        if policy_mode is not None:
            if policy_mode not in ('single', 'both'):
                raise ValueError('连接策略无效')
            policy = dict(config.get('connection_policy') or {})
            policy['mode'] = policy_mode
            for setting_key, policy_key in (
                    ('wired_profile', 'wired_profile'),
                    ('wireless_profile', 'wireless_profile')):
                value = settings.get(setting_key)
                if value is not None:
                    if not isinstance(value, str) or not re.fullmatch(
                            r'[a-zA-Z0-9_]{0,10}', value):
                        raise ValueError('连接策略账号配置无效')
                    policy[policy_key] = value
            config['connection_policy'] = policy
        routing_cfg = dict(config.get('routing') or {})
        if not routing_cfg:
            config['routing'] = {
                'enabled': True,
                'policy': 'balanced',
                'lan_interface': 'br-lan',
                'lan_network': detect_lan_subnet(),
            }
        else:
            routing_cfg.setdefault('policy', 'balanced')
            lan_iface = routing_cfg.setdefault('lan_interface', 'br-lan')
            if not routing_cfg.get('lan_network'):
                routing_cfg['lan_network'] = detect_lan_subnet(lan_iface)
            config['routing'] = routing_cfg
        if not config.get('ipv6'):
            config['ipv6'] = {
                'mode': 'auto',
                'upstream_profile': profile_id,
                'lan_interface': 'br-lan',
                'lan_uci_section': 'lan',
                'ula_prefix': 'fd71:7171:1::/64',
                'pd_hint': 'auto',
                'pd_timeout': 12,
                'configure_lan': True,
                'devices': [],
            }
        config['connection_mode'] = 'pppoe'
        save_config(config, path)
        return 0
    if action == 'preferences-save':
        settings = read_settings_input()
        config = load_config(path, missing_ok=True)
        policy_mode = settings.get('connection_policy',
                                   (config.get('connection_policy') or {}).get('mode', 'single'))
        if policy_mode not in ('single', 'both'):
            raise ValueError('连接策略无效')
        policy = dict(config.get('connection_policy') or {})
        policy['mode'] = policy_mode
        for setting_key, policy_key in (
                ('wired_profile', 'wired_profile'),
                ('wireless_profile', 'wireless_profile')):
            value = settings.get(setting_key, policy.get(policy_key, ''))
            if not isinstance(value, str) or not re.fullmatch(
                    r'[a-zA-Z0-9_]{0,10}', value):
                raise ValueError('连接策略账号配置无效')
            policy[policy_key] = value
        if 'connection_policy_aggregate' in settings:
            policy['aggregate'] = bool(settings.get('connection_policy_aggregate'))
        config['connection_policy'] = policy
        routing_cfg = dict(config.get('routing') or {})
        if policy.get('aggregate'):
            routing_cfg['enabled'] = True
            lan_iface = routing_cfg.setdefault('lan_interface', 'br-lan')
            if not routing_cfg.get('lan_network'):
                routing_cfg['lan_network'] = detect_lan_subnet(lan_iface)
        if 'routing_policy' in settings and settings['routing_policy']:
            rp = settings['routing_policy']
            if rp not in ('balanced', 'equal', 'round_robin', 'primary'):
                raise ValueError('多链路负载均衡策略无效')
            routing_cfg['policy'] = rp
        if 'routing_wireless_weight' in settings and str(settings['routing_wireless_weight']).strip() != '':
            try:
                ww = int(settings['routing_wireless_weight'])
            except (TypeError, ValueError):
                raise ValueError('无线链路权重格式无效') from None
            if not 1 <= ww <= 256:
                raise ValueError('无线链路权重须在 1 到 256 之间')
            routing_cfg['wireless_weight'] = ww
        if 'routing_extra_excluded_cidrs' in settings:
            raw_cidrs = settings['routing_extra_excluded_cidrs']
            if isinstance(raw_cidrs, str):
                cidr_items = [item.strip() for item in raw_cidrs.replace(',', ' ').split() if item.strip()]
            elif isinstance(raw_cidrs, list) and all(isinstance(item, str) for item in raw_cidrs):
                cidr_items = [item.strip() for item in raw_cidrs if item.strip()]
            else:
                raise ValueError('自定义绕行网段格式无效')
            try:
                routing_cfg['extra_excluded_cidrs'] = list(RoutingManager._parse_extra_excluded(cidr_items))
            except RoutingError as error:
                raise ValueError('自定义绕行网段格式无效：' + str(error)) from None
        if 'routing_passthrough_marks' in settings:
            raw_marks = settings['routing_passthrough_marks']
            if isinstance(raw_marks, str):
                mark_items = [item.strip() for item in raw_marks.replace(',', ' ').split() if item.strip()]
            elif isinstance(raw_marks, list) and all(isinstance(item, str) for item in raw_marks):
                mark_items = [item.strip() for item in raw_marks if item.strip()]
            else:
                raise ValueError('外部代理透传标记格式无效')
            try:
                routing_cfg['passthrough_marks'] = list(RoutingManager._parse_passthrough_marks(mark_items))
            except RoutingError as error:
                raise ValueError('外部代理透传标记格式无效：' + str(error)) from None
        if routing_cfg:
            config['routing'] = routing_cfg
        if 'resource_url' in settings:
            config['resource_url'] = str(settings.get('resource_url') or '').strip()
        current = dict(config.get('ipv6') or {})
        mode = settings.get('ipv6_mode', current.get('mode', 'auto'))
        if mode not in ('off', 'auto', 'pd', 'nat66'):
            raise ValueError('IPv6 模式无效')
        if mode != 'off':
            current['preferred_mode'] = mode
        if 'ipv6_enabled' in settings:
            enabled = bool(settings.get('ipv6_enabled'))
            current['enabled'] = enabled
            if not enabled:
                prev_mode = current.get('mode', '')
                if prev_mode in ('auto', 'pd', 'nat66'):
                    current['preferred_mode'] = prev_mode
                mode = 'off'
            elif mode == 'off':
                pref = current.get('preferred_mode', 'auto')
                mode = pref if pref in ('auto', 'pd', 'nat66') else 'auto'
            for profile in config.get('profiles') or []:
                if isinstance(profile, dict):
                    profile['ipv6_enabled'] = enabled
        else:
            current['enabled'] = (mode != 'off')
        current['mode'] = mode
        current['configure_lan'] = bool(settings.get(
            'ipv6_configure_lan', current.get('configure_lan', True)
        ))
        current['allow_all'] = bool(settings.get(
            'ipv6_allow_all', current.get('allow_all', False)
        ))
        for key, default in (
                ('lan_interface', 'br-lan'),
                ('lan_uci_section', 'lan'),
                ('ula_prefix', 'fd71:7171:1::/64'),
                ('pd_hint', 'auto')):
            value = settings.get(key, current.get(key, default))
            if not isinstance(value, str) or '\0' in value or len(value) > 128:
                raise ValueError('IPv6 配置格式无效')
            if key == 'lan_interface' and not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', value):
                raise ValueError('LAN 接口格式无效')
            if key == 'lan_uci_section' and not re.fullmatch(r'[A-Za-z0-9_]{1,32}', value):
                raise ValueError('LAN UCI 节名格式无效')
            if key == 'ula_prefix':
                try:
                    net = ipaddress.IPv6Network(value, strict=False)
                except ValueError:
                    raise ValueError('ULA 前缀格式无效') from None
                if net.prefixlen > 64:
                    raise ValueError('ULA 前缀长度必须不大于 /64')
                value = str(net)
            if key == 'pd_hint' and value not in ('auto', '60', '64'):
                raise ValueError('IPv6 PD 前缀长度提示无效')
            current[key] = value
        try:
            pd_timeout = int(settings.get('pd_timeout', current.get('pd_timeout', 12)))
        except (TypeError, ValueError):
            raise ValueError('IPv6 PD 超时格式无效') from None
        if not 1 <= pd_timeout <= 3600:
            raise ValueError('IPv6 PD 超时超出范围')
        current['pd_timeout'] = pd_timeout
        current.setdefault('upstream_profile', '')
        current.setdefault('devices', [])
        time_settings = dict(config.get('time') or {})
        sources = settings.get('time_sources', time_settings.get('sources', list(DEFAULT_SOURCES)))
        if isinstance(sources, str):
            sources = sources.replace(',', ' ').split()
            if not sources:
                sources = list(DEFAULT_SOURCES)
        if not isinstance(sources, list) or not sources or any(
                not isinstance(source, str) or not re.fullmatch(
                    r'(?:ntp|https?)://[A-Za-z0-9_.:-]+(?::[0-9]{1,5})?(?:/[^ ]*)?',
                    source
                ) for source in sources):
            raise ValueError('时间源格式无效')
        time_settings['sources'] = sources
        protocol = settings.get('time_bootstrap_protocol',
                                time_settings.get('bootstrap_protocol', 'srun3'))
        if protocol not in ('srun3', 'off'):
            raise ValueError('认证前取时方式无效')
        time_settings['bootstrap_protocol'] = protocol
        time_settings.setdefault('refresh_seconds', 1800)
        dns_keys = ('dns_enabled', 'dns_campus_only', 'dns_servers',
                    'dns_campus_enabled', 'dns_campus_server', 'dns_campus_domains',
                    'dns_hijack_lan_dns',
                    'dns_openclash_sync', 'dns_openclash_direct_rules', 'dns_openclash_edu_fallback',
                    'dns_openclash_overwrite_sync', 'dns_openclash_enforce_bootstrap_dns',
                    'dns_openclash_strip_geosite_cn')
        if any(key in settings for key in dns_keys):
            dns_cfg = dict(config.get('dns') or {})
            if 'dns_enabled' in settings:
                dns_cfg['enabled'] = bool(settings.get('dns_enabled'))
            else:
                dns_cfg.setdefault('enabled', True)
            if 'dns_campus_enabled' in settings:
                dns_cfg['campus_enabled'] = bool(settings.get('dns_campus_enabled'))
            else:
                dns_cfg.setdefault('campus_enabled', True)
            if 'dns_campus_only' in settings:
                campus_only = bool(settings.get('dns_campus_only'))
                dns_cfg['campus_only'] = campus_only
                if campus_only:
                    dns_cfg['campus_enabled'] = True
            if 'dns_servers' in settings:
                raw_servers = settings['dns_servers']
                if isinstance(raw_servers, str):
                    server_list = list(dict.fromkeys(raw_servers.replace(',', ' ').split()))
                elif isinstance(raw_servers, list) and all(isinstance(item, str) for item in raw_servers):
                    server_list = list(dict.fromkeys(item.strip() for item in raw_servers if item.strip()))
                else:
                    raise ValueError('DNS 上游服务器格式无效')
                for server in server_list:
                    try:
                        ipaddress.ip_address(server)
                    except ValueError:
                        raise ValueError('DNS 上游服务器 IP 格式无效') from None
                dns_cfg['servers'] = server_list
            if 'dns_campus_server' in settings:
                campus_server = settings['dns_campus_server']
                if not isinstance(campus_server, str):
                    raise ValueError('校内 DNS 服务器格式无效')
                campus_server = campus_server.strip() or '10.1.1.1'
                try:
                    ipaddress.ip_address(campus_server)
                except ValueError:
                    raise ValueError('校内 DNS 服务器 IP 格式无效') from None
                dns_cfg['campus_server'] = campus_server
            if 'dns_campus_domains' in settings:
                raw_domains = settings['dns_campus_domains']
                if isinstance(raw_domains, str):
                    domain_list = list(dict.fromkeys(
                        value.strip('.').lower() for value in raw_domains.replace(',', ' ').split() if value.strip('.')
                    ))
                elif isinstance(raw_domains, list) and all(isinstance(item, str) for item in raw_domains):
                    domain_list = list(dict.fromkeys(
                        item.strip().strip('.').lower() for item in raw_domains if item.strip().strip('.')
                    ))
                else:
                    raise ValueError('校内域名格式无效')
                if not domain_list:
                    domain_list = ['nchu.edu.cn']
                domain_pattern = r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
                if any(not re.fullmatch(domain_pattern, domain) for domain in domain_list):
                    raise ValueError('校内域名格式无效')
                dns_cfg['campus_domains'] = domain_list
            for setting_key, dns_key in (
                    ('dns_hijack_lan_dns', 'hijack_lan_dns'),
                    ('dns_openclash_sync', 'openclash_sync'),
                    ('dns_openclash_direct_rules', 'openclash_direct_rules'),
                    ('dns_openclash_edu_fallback', 'openclash_edu_fallback'),
                    ('dns_openclash_overwrite_sync', 'openclash_overwrite_sync'),
                    ('dns_openclash_enforce_bootstrap_dns', 'openclash_enforce_bootstrap_dns'),
                    ('dns_openclash_strip_geosite_cn', 'openclash_strip_geosite_cn')):
                if setting_key in settings:
                    dns_cfg[dns_key] = bool(settings.get(setting_key))
            if dns_cfg.get('enabled', False):
                try:
                    resolve_dns_upstreams(dns_cfg)
                    campus_rules(dns_cfg)
                except ValueError as error:
                    raise ValueError('DNS 配置无效：' + str(error)) from None
            elif dns_cfg.get('openclash_sync', False) or dns_cfg.get('openclash_overwrite_sync', False):
                try:
                    campus_rules(dict(dns_cfg, campus_enabled=True))
                except ValueError as error:
                    raise ValueError('OpenClash 校园配置无效：' + str(error)) from None
            config['dns'] = dns_cfg
        config['time'] = time_settings
        config['ipv6'] = current
        save_config(config, path)
        return 0
    if action == 'pd-callback':
        record_pd_event(args[1:])
        return 0
    if action == 'reconcile-firewall':
        output(reconcile_firewall_signal(RUNTIME))
        return 0
    if action == 'doctor':
        cfg = load_config(path, missing_ok=True)
        output({'version': VERSION, 'python_required': True, 'openclash': inspect_openclash(cfg)})
        return 0
    if action == 'service-recover':
        if len(args) != 3:
            raise ValueError('恢复参数无效')
        recover_install(args[1], args[2])
        return 0
    if action in ('help', '-h', '--help'):
        print('SrunFusion v1.0.5 单文件版\n无参数进入交互菜单。\n'
              'menu | config | monitor | logs | doctor | install | uninstall | connect | stop | restart | '
              'daemon | reconcile-firewall | migrate-srun71 | status | time | rollback | devices | ipv6-plan [--config 路径]\n'
              'wifi-config | wifi-daemon [--config 无线配置路径] | wifi-status | wifi-channels\n'
              'wifi-credential-save | pppoe-account-save | preferences-save')
        return 0
    if action == 'menu':
        management_menu(path)
        return 0
    if action in ('config', 'reconfig'):
        configure(path)
        return 0
    if action == 'monitor':
        monitor(snapshot_reader(path))
        return 0
    if action == 'logs':
        show_logs(path)
        return 0
    if action in ('install', 'uninstall', 'connect', 'stop', 'restart', 'enable', 'disable', 'rollback'):
        verb = 'start' if action == 'connect' else action
        output(ServiceManager(os.path.realpath(__file__), config_path=path).action(verb))
        return 0
    if action == 'import-legacy':
        if os.path.exists(path):
            raise ValueError('新配置已存在，未覆盖')
        imported = import_legacy_config()
        lan = command(['ip', '-4', '-o', 'addr', 'show', 'dev', 'br-lan']).stdout
        subnet = next((str(ipaddress.IPv4Interface(word).network) for word in lan.split()
                       if '/' in word and word.count('.') == 3), '192.168.6.0/24')
        imported['routing'] = {'enabled': True, 'policy': 'primary',
                               'lan_interface': 'br-lan', 'lan_network': subnet}
        imported['time'] = dict(imported.get('time', {}), bootstrap_protocol='srun3')
        save_config(imported, path)
        output({'state': 'imported', 'config': path, 'credentials_hidden': True})
        return 0
    if action == 'migrate-srun71':
        source_path = '/etc/srun71/config.json'
        dry_run = False
        openclash_preset = False
        force = False
        idx = 1
        while idx < len(args):
            flag = args[idx]
            if flag == '--source':
                if idx + 1 >= len(args):
                    raise ValueError('缺少 --source 路径参数')
                source_path = args[idx + 1]
                idx += 2
            elif flag == '--dry-run':
                dry_run = True
                idx += 1
            elif flag == '--openclash-preset':
                openclash_preset = True
                idx += 1
            elif flag == '--force':
                force = True
                idx += 1
            else:
                raise ValueError('未知 migrate-srun71 参数：' + flag)
        output(migrate_srun71_config(
            source_path=source_path,
            target_path=path,
            dry_run=dry_run,
            openclash_preset=openclash_preset,
            force=force,
        ))
        return 0
    if action == 'devices':
        output(devices())
        return 0
    if action == 'status':
        output(read_json(RUNTIME + '/status.json', {'version': VERSION, 'state': 'not_running'}))
        return 0
    config = load_config(path)
    if action == 'time':
        output(synchronize_now(path))
        return 0
    if action == 'ipv6-plan':
        state = read_json(RUNTIME + '/status.json', {})
        sessions = [row for row in state.get('sessions', []) if isinstance(row, dict) and row.get('up')]
        output(IPv6Manager(config, RUNTIME).plan(sessions))
        return 0
    if action == 'ipv6-cleanup':
        result = IPv6Manager(config, RUNTIME).cleanup()
        wifi_ipv6_dir = '/var/run/srunfusion-wifi/ipv6'
        if os.path.isdir(wifi_ipv6_dir):
            IPv6Manager(config, wifi_ipv6_dir).cleanup()
        try:
            os.unlink(os.path.join(RUNTIME, 'ipv6-owner.json'))
        except OSError:
            pass
        output({'state': 'cleaned', 'result': result})
        return 0
    os.makedirs(RUNTIME, mode=0o700, exist_ok=True)
    lock = open(RUNTIME + '/manager.lock', 'a')
    if fcntl is None:
        raise OSError('服务运行需要Linux/OpenWrt环境')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        raise OSError('SrunFusion 管理器已运行；停止服务后再执行管理动作')
    manager = Manager(config)
    if action == 'daemon':
        manager.daemon()
    else:
        print('用法: srunfusion.py menu|config|import-legacy|connect|daemon|stop|status|time|devices|ipv6-plan [--config 路径]')
        return 2
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, RoutingError) as error:
        output({'state': 'error', 'message': str(error)})
        sys.exit(1)
