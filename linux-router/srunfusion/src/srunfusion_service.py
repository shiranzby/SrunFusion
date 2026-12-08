"""Single-file Srun service installation, menu actions and reversible migration.

The distributed Python file embeds this module. Installation needs no sibling
Python modules, shell installer or configuration template. Account JSON and
the generated procd init script remain ordinary runtime/configuration files.
"""
import base64
import hashlib
import ipaddress
import json
import os
import shlex
import subprocess
import sys
import time

from srunfusion_core import (DEFAULT_CONFIG, DEFAULT_PPPD, DEFAULT_PLUGIN, load_config,
                         resolve_profile_physical_interface)


OWNED_PYTHON_FILES = ('srunfusion.py', 'srunfusion_core.py', 'srunfusion_config.py', 'srunfusion_time.py',
    'srunfusion_routing.py', 'srunfusion_ipv6.py', 'srunfusion_dns.py',
    'srunfusion_terminal.py', 'srunfusion_service.py', 'srunfusion_portal.py',
    'srunfusion_wifi.py', 'srunfusion_wireless.py')


def _bytes(path):
    with open(path, 'rb') as stream:
        return stream.read()


def _json_file(path):
    with open(path, encoding='utf8') as stream:
        return json.load(stream)


def find_command(name):
    for directory in os.environ.get('PATH', '').split(os.pathsep):
        path = os.path.join(directory, name)
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def active_dnsmasq_configs(proc='/proc'):
    paths = []
    for name in os.listdir(proc):
        if not name.isdigit():
            continue
        try:
            args = _bytes(os.path.join(proc, name, 'cmdline')).decode('utf8', 'replace').rstrip('\0').split('\0')
            if os.path.basename(args[0]) != 'dnsmasq':
                continue
            for index, value in enumerate(args):
                if value in ('-C', '--conf-file') and index + 1 < len(args):
                    paths.append(args[index + 1])
                elif value.startswith('--conf-file='):
                    paths.append(value.split('=', 1)[1])
        except (OSError, IndexError):
            pass
    return paths


def preflight(config, pppd=DEFAULT_PPPD, plugin=DEFAULT_PLUGIN, which=find_command,
              exists=os.path.exists, access=os.access, dnsmasq_configs=None):
    """Check the actual enabled features before stopping any current service."""
    profiles = [p for p in config['profiles'] if p['enabled']]
    if not profiles:
        raise ValueError('请先配置至少一个启用的校园网账号')
    required = {'ip', 'sh', 'tar'}
    if any(p.get('ipv6_enabled', True) for p in profiles):
        required.add('sysctl')
    sources = config.get('time', {}).get('sources') or ['http://10.1.88.4/']
    if isinstance(sources, str):
        sources = sources.replace(',', ' ').split()
    if any(value.startswith(('http://', 'https://')) for value in sources):
        required.add('curl')
    if config.get('routing', {}).get('enabled'):
        required.update(('iptables', 'iptables-restore'))
    ipv6 = config.get('ipv6', {})
    if ipv6.get('mode', 'off') != 'off':
        required.update(('ip6tables', 'odhcp6c', 'ubus'))
        if ipv6.get('configure_lan'):
            required.add('uci')
            if not exists('/etc/init.d/odhcpd'):
                raise OSError('缺少IPv6下发服务 /etc/init.d/odhcpd；现有连接保持')
    dns = config.get('dns', {})
    if dns.get('enabled'):
        required.add('dnsmasq')
        if not exists('/etc/init.d/dnsmasq'):
            raise OSError('缺少DNS服务 /etc/init.d/dnsmasq；现有连接保持')
        campus_enabled = dns.get('campus_enabled', True)
        campus_only = bool(dns.get('campus_only', False))
        if campus_only:
            if not campus_enabled:
                raise ValueError('仅校内域名分流模式需要启用校园DNS保护')
            servers = []
        elif 'servers' in dns and dns['servers'] is not None:
            servers = dns['servers']
            if not servers and not campus_enabled:
                raise ValueError('DNS已启用但未配置上游')
        else:
            servers = ['10.1.1.1']
        for server in servers:
            ipaddress.ip_address(server)
        if campus_enabled:
            ipaddress.ip_address(dns.get('campus_server', '10.1.1.1'))
        configs = active_dnsmasq_configs() if dnsmasq_configs is None else dnsmasq_configs
        configured = []
        seen_configs = set()
        def _collect_snippet_dirs(conf_path):
            clean = os.path.realpath(conf_path)
            if clean in seen_configs:
                return
            seen_configs.add(clean)
            try:
                raw_text = _bytes(conf_path).decode('utf8', 'replace')
            except OSError:
                return
            for line in raw_text.splitlines():
                stripped = line.strip()
                if stripped.startswith('conf-dir='):
                    configured.append(os.path.realpath(stripped.split('=', 1)[1].split(',', 1)[0].strip()))
                elif stripped.startswith('conf-file='):
                    _collect_snippet_dirs(stripped.split('=', 1)[1].strip())
        for path in configs:
            _collect_snippet_dirs(path)
        snippet_dir = dns.get('snippet_dir') or (configured[0] if configured else '/tmp/dnsmasq.d')
        wanted = os.path.realpath(snippet_dir)
        if wanted not in configured:
            raise OSError('DNS片段目录未由当前dnsmasq加载；现有连接保持')
    missing = sorted(name for name in required if not which(name))
    if missing:
        raise OSError('缺少所启用功能依赖：' + ', '.join(missing))
    if not exists(pppd) or not access(pppd, os.X_OK):
        raise OSError('缺少可执行pppd；现有连接保持')
    if not exists(plugin):
        raise OSError('缺少PPPoE插件；现有连接保持')
    interfaces = []
    for profile in profiles:
        physical_interface = resolve_profile_physical_interface(profile, config)
        if physical_interface not in interfaces:
            interfaces.append(physical_interface)
    missing_interfaces = [
        interface for interface in interfaces
        if not exists('/sys/class/net/' + interface)
    ]
    if missing_interfaces:
        raise OSError('配置的物理WAN接口不存在；现有连接保持')
    return {'state': 'preflight_passed', 'enabled_profiles': len(profiles),
            'required_commands': sorted(required)}


def init_script(script_path, config_path=DEFAULT_CONFIG):
    args = shlex.quote(script_path) + ' daemon'
    if config_path != DEFAULT_CONFIG:
        args += ' --config ' + shlex.quote(config_path)
    return '''#!/bin/sh /etc/rc.common
# SrunFusion single-file service; generated by the menu.
START=99
STOP=10
USE_PROCD=1
start_service() {
    local task_python
    task_python=$(command -v python3.9 || command -v python3) || return 1
    procd_open_instance
    procd_set_param command "$task_python" -X utf8 ''' + args + '''
    procd_set_param respawn 10 60 5
    procd_set_param term_timeout 60
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_close_instance
}
'''


def _read_command(pid):
    os.kill(pid, 0)
    return _bytes('/proc/%d/cmdline' % pid).split(b'\0')


def online_matches(state, config, started, script_path, process_command=_read_command):
    """Only a live, fresh daemon with all requested features can commit install."""
    try:
        rows = state.get('sessions', [])
        profiles = [p for p in config['profiles'] if p['enabled']]
        command = process_command(int(state.get('pid', 0)))
        ready = (state.get('state') == 'online' and state.get('time', {}).get('synchronized') is True and
                 float(state.get('updated_monotonic', 0)) >= started and
                 os.fsencode(script_path) in command and b'daemon' in command and
                 len(rows) == len(profiles) and all(p.get('up') for p in rows) and
                 {p['id'] for p in profiles} == {p.get('id') for p in rows})
        if config.get('routing', {}).get('enabled'):
            ready = ready and state.get('routing', {}).get('load_balance') is True
        if config.get('ipv6', {}).get('mode', 'off') != 'off':
            ready = ready and state.get('ipv6', {}).get('state') == 'applied'
        if config.get('dns', {}).get('enabled'):
            ready = ready and state.get('dns', {}).get('state') == 'applied'
        return bool(ready)
    except (OSError, ValueError, TypeError):
        return False


def _write(path, data, mode=0o600):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    temporary = path + '.new-' + str(os.getpid())
    fd = os.open(temporary, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, mode)
    with os.fdopen(fd, 'wb') as stream:
        stream.write(data)
    os.chmod(temporary, mode)
    os.replace(temporary, path)


class ServiceManager:
    def __init__(self, script_path, config_path=DEFAULT_CONFIG, runtime_dir='/var/run/srunfusion',
                 install_dir='/root/srunfusion', service_path='/etc/init.d/srunfusion',
                 old_service_path='/etc/init.d/srun-pppoe', runner=None, checker=None,
                 root_check=None):
        self.source = os.path.realpath(script_path)
        self.config_path = config_path
        self.runtime = runtime_dir
        self.directory = install_dir
        self.target = os.path.join(install_dir, 'srunfusion.py')
        self.service = service_path
        self.old_service = old_service_path
        self.pointer = os.path.join(install_dir, 'service-backup')
        self.runner = runner or subprocess
        self.checker = checker or preflight
        self.root_check = root_check or (lambda: hasattr(os, 'geteuid') and os.geteuid() == 0)

    def _call(self, service, action, check=True, timeout=75):
        result = self.runner.run([service, action], capture_output=True, text=True, timeout=timeout)
        if check and result.returncode:
            raise OSError('服务操作失败：' + action)
        return result.returncode == 0

    def _flags(self, service):
        if not os.path.isfile(service):
            return {'enabled': False, 'running': False}
        return {'enabled': self._call(service, 'enabled', False),
                'running': self._call(service, 'status', False)}

    def status(self):
        flags = self._flags(self.service)
        return dict(flags, installed=os.path.isfile(self.service),
                    script=self.target, config=self.config_path)

    def _python_names(self):
        names = set(OWNED_PYTHON_FILES)
        if os.path.normcase(os.path.realpath(os.path.dirname(self.source))) == os.path.normcase(os.path.realpath(self.directory)):
            names.add(os.path.basename(self.source))
        return names

    def _snapshot(self):
        files = {}
        for name in self._python_names():
            path = os.path.join(self.directory, name)
            if os.path.isfile(path):
                files[name] = {'mode': os.stat(path).st_mode & 0o777}
        service = None
        if os.path.isfile(self.service):
            service = base64.b64encode(_bytes(self.service)).decode('ascii')
        return {'install_dir': self.directory, 'service_path': self.service,
                'old_service_path': self.old_service, 'config_path': self.config_path,
                'files': files, 'init': service, 'current': self._flags(self.service),
                'old': self._flags(self.old_service)}

    def _wait_ready(self, config, started, timeout):
        until = time.monotonic() + timeout
        while time.monotonic() < until:
            try:
                state = _json_file(os.path.join(self.runtime, 'status.json'))
                if online_matches(state, config, started, self.target):
                    return True
            except (OSError, ValueError):
                pass
            time.sleep(.5)
        return False

    def _restore(self, snapshot):
        if os.path.isfile(self.service):
            self._call(self.service, 'stop', False)
        for name in self._python_names().union(snapshot['files']):
            path = os.path.join(self.directory, name)
            if os.path.isfile(path):
                os.unlink(path)
        if snapshot['files']:
            restored = self.runner.run(['tar', '-xf', snapshot['archive'], '-C', self.directory],
                                       capture_output=True, text=True, timeout=20)
            if restored.returncode:
                raise OSError('原脚本归档恢复失败')
            for name, details in snapshot['files'].items():
                os.chmod(os.path.join(self.directory, name), details['mode'])
        if snapshot['init'] is None:
            if os.path.isfile(self.service):
                self._call(self.service, 'disable', False)
                os.unlink(self.service)
        else:
            _write(self.service, base64.b64decode(snapshot['init']), 0o755)
        for service, flags in ((self.service, snapshot['current']), (self.old_service, snapshot['old'])):
            if os.path.isfile(service):
                self._call(service, 'enable' if flags['enabled'] else 'disable')
                if flags['running']:
                    self._call(service, 'start')

    def install(self, start=True):
        if not self.root_check():
            raise OSError('安装自启动需要root权限')
        source = _bytes(self.source)
        compile(source, self.source, 'exec')
        if b'_sfsources' not in source and b'SRUNFUSION_SINGLE_FILE = True' not in source:
            raise ValueError('请运行分发的单文件版，再选择安装自启动')
        config = load_config(self.config_path)
        checked = self.checker(config)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        unexpected = [name for name in os.listdir(self.directory)
                      if name.endswith('.py') and name not in self._python_names()]
        if unexpected:
            raise OSError('安装目录有其他Python文件，请移到独立目录后重试')
        snapshot = self._snapshot()
        backup = os.path.join(os.path.dirname(self.directory), 'srunfusion-single-backup-' +
                              time.strftime('%Y%m%d-%H%M%S') + '-' + os.urandom(4).hex())
        os.makedirs(backup, mode=0o700)
        snapshot['archive'] = os.path.join(backup, 'python-files.tar')
        if snapshot['files']:
            archived = self.runner.run(['tar', '-cf', snapshot['archive'], '-C', self.directory] +
                sorted(snapshot['files']), capture_output=True, text=True, timeout=20)
            if archived.returncode:
                raise OSError('原脚本归档失败；现有连接保持')
        _write(os.path.join(backup, 'snapshot.json'), json.dumps(snapshot).encode('utf8'))
        _write(self.pointer, backup.encode('utf8'))
        profiles = checked['enabled_profiles']
        timeout = 120 + profiles * 35
        guard = None
        try:
            # The currently running daemon already loaded its Python code.
            # Stage the canonical standalone before stopping it; recovery can
            # then execute that file even if the upload source is archived.
            _write(self.target, source, 0o700)
            _write(self.service, init_script(self.target, self.config_path).encode('utf8'), 0o755)
            guard = self.runner.Popen([sys.executable, self.target, 'service-recover', backup, str(timeout + 60)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True)
            if start:
                for service, flags in ((self.service, snapshot['current']), (self.old_service, snapshot['old'])):
                    if flags['running']:
                        self._call(service, 'stop')
            if os.path.isfile(self.old_service):
                self._call(self.old_service, 'disable')
            # Modules are recoverable in snapshot.json, not left beside the
            # installed single script and not copied as extra Python files.
            for name in self._python_names():
                path = os.path.join(self.directory, name)
                if name != 'srunfusion.py' and os.path.isfile(path):
                    os.unlink(path)
            self._call(self.service, 'enable')
            if start:
                started = time.monotonic()
                status = os.path.join(self.runtime, 'status.json')
                if os.path.isfile(status):
                    os.unlink(status)
                self._call(self.service, 'start')
                if not self._wait_ready(config, started, timeout):
                    raise OSError('新版本未完成全部账号、真实校时与已启用功能上线')
            _write(os.path.join(backup, 'committed'), b'1')
            if guard and guard.poll() is None:
                guard.terminate()
                guard.wait(timeout=5)
            return dict(self.status(), state='installed', backup=backup,
                        sha256=hashlib.sha256(source).hexdigest(), python_files=['srunfusion.py'])
        except BaseException:
            restored = False
            try:
                self._restore(snapshot)
                _write(os.path.join(backup, 'recovered'), b'1')
                restored = True
            finally:
                if restored and guard and guard.poll() is None:
                    guard.terminate()
                    guard.wait(timeout=5)
            raise

    def rollback(self, backup=None):
        if not self.root_check():
            raise OSError('恢复服务需要root权限')
        if backup is None:
            backup = _bytes(self.pointer).decode('utf8').strip()
        snapshot = _json_file(os.path.join(backup, 'snapshot.json'))
        self._restore(snapshot)
        _write(os.path.join(backup, 'recovered'), b'1')
        return dict(self.status(), state='rolled_back')

    def action(self, action, start=True):
        if action == 'status':
            return self.status()
        if action == 'install':
            return self.install(start=start)
        if action == 'rollback':
            return self.rollback()
        if action not in ('start', 'stop', 'restart', 'enable', 'disable', 'uninstall'):
            raise ValueError('未知服务操作')
        if not self.root_check():
            raise OSError('服务操作需要root权限')
        if not os.path.isfile(self.service):
            if action == 'start':
                return self.install()
            raise OSError('尚未安装自启动服务')
        if action == 'start' and self._flags(self.old_service)['running']:
            return self.install(start=True)
        if action == 'uninstall':
            self._call(self.service, 'stop')
            self._call(self.service, 'disable')
            os.unlink(self.service)
            return {'state': 'uninstalled', 'script_kept': True, 'config_kept': True}
        self._call(self.service, action)
        return dict(self.status(), state=action)


def recover_install(backup, delay=0):
    """Entry hook: main must dispatch service-recover before taking daemon lock."""
    time.sleep(float(delay))
    if os.path.isfile(os.path.join(backup, 'committed')) or os.path.isfile(os.path.join(backup, 'recovered')):
        return {'state': 'recovery_not_needed'}
    lock = os.path.join(backup, 'recovering')
    try:
        os.mkdir(lock)
    except FileExistsError:
        return {'state': 'recovery_in_progress'}
    try:
        snapshot = _json_file(os.path.join(backup, 'snapshot.json'))
        manager = ServiceManager(sys.argv[0], config_path=snapshot['config_path'],
            install_dir=snapshot['install_dir'], service_path=snapshot['service_path'],
            old_service_path=snapshot['old_service_path'])
        manager._restore(snapshot)
        _write(os.path.join(backup, 'recovered'), b'1')
        return {'state': 'recovered'}
    finally:
        os.rmdir(lock)
