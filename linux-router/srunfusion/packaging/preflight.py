"""Read-only checks before the QWRT installer stops the previous PPP service."""
import ipaddress
import json
import os
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from srunfusion_core import resolve_profile_physical_interface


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
            with open(os.path.join(proc, name, 'cmdline'), 'rb') as stream:
                args = stream.read().decode('utf8', 'replace').rstrip('\0').split('\0')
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


def check(config, pppd, plugin, which=find_command, exists=os.path.exists,
          dnsmasq_configs=None):
    profiles = [profile for profile in config['profiles'] if profile['enabled']]
    if not profiles:
        raise ValueError('请先配置至少一个启用的校园网账号')
    required = {'ip', 'sh', 'nohup'}
    if any(profile.get('ipv6_enabled', True) for profile in profiles):
        required.add('sysctl')
    sources = config.get('time', {}).get('sources') or ['http://10.1.88.4/']
    if isinstance(sources, str):
        sources = sources.replace(',', ' ').split()
    if any(source.startswith(('http://', 'https://')) for source in sources):
        required.add('curl')
    if config.get('routing', {}).get('enabled'):
        required.update(('iptables', 'iptables-restore'))
    ipv6 = config.get('ipv6', {})
    if ipv6.get('mode', 'off') != 'off':
        required.update(('ip6tables', 'odhcp6c', 'ubus'))
        if ipv6.get('configure_lan'):
            required.add('uci')
            if not exists('/etc/init.d/odhcpd'):
                raise OSError('缺少IPv6下发服务 /etc/init.d/odhcpd，未停旧服务')
    dns = config.get('dns', {})
    if dns.get('enabled'):
        required.add('dnsmasq')
        if not exists('/etc/init.d/dnsmasq'):
            raise OSError('缺少DNS服务 /etc/init.d/dnsmasq，未停旧服务')
        campus_enabled = dns.get('campus_enabled', True)
        campus_only = bool(dns.get('campus_only', False))
        if campus_only:
            if not campus_enabled:
                raise ValueError('仅校内域名分流模式需要启用校园DNS保护，未停旧服务')
            servers = []
        elif 'servers' in dns and dns['servers'] is not None:
            servers = dns['servers']
            if not servers and not campus_enabled:
                raise ValueError('DNS已启用但未配置上游，未停旧服务')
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
                with open(conf_path, encoding='utf-8', errors='replace') as stream:
                    for raw_line in stream:
                        line = raw_line.strip()
                        if line.startswith('conf-dir='):
                            configured.append(os.path.realpath(line.split('=', 1)[1].split(',', 1)[0].strip()))
                        elif line.startswith('conf-file='):
                            _collect_snippet_dirs(line.split('=', 1)[1].strip())
            except OSError:
                return
        for path in configs:
            _collect_snippet_dirs(path)
        snippet_dir = dns.get('snippet_dir') or (configured[0] if configured else '/tmp/dnsmasq.d')
        wanted = os.path.realpath(snippet_dir)
        if wanted not in configured:
            raise OSError('DNS片段目录未由运行中的dnsmasq加载，未停旧服务')
    missing = sorted(name for name in required if not which(name))
    if missing:
        raise OSError('缺少所启用模块依赖: ' + ', '.join(missing) + '；未停旧服务')
    if not exists(pppd) or not os.access(pppd, os.X_OK):
        raise OSError('缺少可执行pppd，未停旧服务')
    if not exists(plugin):
        raise OSError('缺少PPPoE插件，未停旧服务')
    interfaces = []
    for profile in profiles:
        physical_interface = resolve_profile_physical_interface(profile, config)
        if physical_interface not in interfaces:
            interfaces.append(physical_interface)
    if any(not exists('/sys/class/net/' + interface) for interface in interfaces):
        raise OSError('配置的物理WAN接口不存在，未停旧服务')
    return {'state': 'preflight_passed', 'enabled_profiles': len(profiles),
            'required_commands': sorted(required)}


if __name__ == '__main__':
    try:
        sys.path.insert(0, '/root/srunfusion')
        import srunfusion  # import all installed dependencies; no service is started
        from srunfusion_core import load_config, DEFAULT_PPPD, DEFAULT_PLUGIN
        result = check(load_config(sys.argv[1]), DEFAULT_PPPD, DEFAULT_PLUGIN)
        print(json.dumps(result))
    except (OSError, ValueError, ImportError) as error:
        print('安装预检未通过: ' + str(error), file=sys.stderr)
        sys.exit(1)
