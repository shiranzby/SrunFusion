"""Numbered account connection settings; saving never changes live networking."""
import getpass
import ipaddress
import json
import re
import subprocess

from srunfusion_core import load_config, save_config, account_display
from srunfusion_time import DEFAULT_SOURCES
from srunfusion_terminal import read_input


DEFAULT_DNS = ['10.1.1.1']
POLICIES = {'round_robin': '轮询', 'equal': '线路均分',
            'balanced': '按权重分配', 'primary': '主线优先 / 故障切换'}
IPV6_MODES = {'off': '关闭', 'auto': '自动选择（优先公网前缀，无前缀时共享出口）',
              'pd': '仅使用可分发公网前缀', 'nat66': '共享路由器的公网 IPv6 出口'}


def default_dns_config():
    return {'enabled': True, 'campus_only': False, 'servers': list(DEFAULT_DNS), 'campus_enabled': True,
            'campus_server': '10.1.1.1', 'campus_domains': ['nchu.edu.cn']}


def _safe(value):
    return ''.join(char for char in str(value) if ord(char) >= 32 and ord(char) != 127)


def account_name(config, identity):
    for index, profile in enumerate(config['profiles'], 1):
        if profile['id'] == identity:
            return account_display(profile, index)
    return '未选择'


def list_devices():
    rows = []
    try:
        with open('/tmp/dhcp.leases', encoding='utf-8', errors='replace') as stream:
            for line in stream:
                fields = line.split()
                if len(fields) >= 4:
                    rows.append({'mac': fields[1].lower(), 'ipv4': fields[2],
                                 'label': fields[3] if fields[3] != '*' else fields[2]})
    except OSError:
        pass
    return rows


def time_sources(config):
    sources = config.get('time', {}).get('sources') or list(DEFAULT_SOURCES)
    return sources.replace(',', ' ').split() if isinstance(sources, str) else sources


def show_current(config, title):
    print('\n========== %s ==========' % title)
    print('当前配置（保存不会立即重拨）:')
    if not config['profiles']:
        print('  账号: 尚未添加')
    for index, profile in enumerate(config['profiles'], 1):
        print('  %s  权重%d  %s' % (account_display(profile, index),
              profile.get('weight', 1), '启用' if profile.get('enabled', True) else '停用'))
    routing = config.get('routing', {})
    print('  负载均衡: %s / %s' % ('开启' if routing.get('enabled') else '关闭',
          POLICIES.get(routing.get('policy', 'balanced'), '按权重分配')))
    ipv6 = config.get('ipv6', {})
    devices = [row for row in ipv6.get('devices', []) if row.get('allowed', True)]
    print('  IPv6共享: %s' % IPV6_MODES.get(ipv6.get('mode', 'off'), '关闭'))
    if ipv6.get('mode', 'off') != 'off':
        print('  IPv6出口: %s / 自动下发%s' % (account_name(config, ipv6.get('upstream_profile')),
              '开启' if ipv6.get('configure_lan') else '关闭'))
    print('  已选设备: ' + ('；'.join(_safe(row.get('label') or row.get('ipv4') or row['mac'])
          for row in devices) if devices else '无'))
    dns = config.get('dns', {})
    campus_only = bool(dns.get('campus_only', False)) or (
        'servers' in dns and dns.get('servers') == [] and dns.get('campus_enabled', True)
    )
    dns_summary = ('仅校内域名分流（兼容 OpenClash/MosDNS）' if campus_only
                   else ', '.join(dns.get('servers') or DEFAULT_DNS))
    print('  DNS配置: %s / %s' % ('开启' if dns.get('enabled', False) else '由原系统管理',
          dns_summary))
    protection = '开启' if dns.get('campus_enabled', True) else '关闭'
    if not dns.get('enabled', False):
        protection = '随本服务DNS配置关闭'
    print('  校园DNS保护: %s / %s → %s' % (protection,
          ', '.join(dns.get('campus_domains', ['nchu.edu.cn'])), dns.get('campus_server', '10.1.1.1')))
    oc_tags = []
    if dns.get('openclash_sync', False):
        oc_tags.append('policy+fake-ip')
        if dns.get('openclash_direct_rules', True):
            oc_tags.append('校内直连')
        if dns.get('openclash_edu_fallback', False):
            oc_tags.append('+.edu.cn')
    if dns.get('openclash_overwrite_sync', False):
        oc_tags.append('终态覆写')
        if dns.get('openclash_enforce_bootstrap_dns', True):
            oc_tags.append('锁引导DNS')
        if dns.get('openclash_strip_geosite_cn', False):
            oc_tags.append('去geosite:cn')
    oc_summary = ('开启（' + ' / '.join(oc_tags) + '）') if oc_tags else '关闭'
    print('  OpenClash共存: ' + oc_summary)
    sources = time_sources(config)
    print('  取时方式: ' + ('自动校园取时' if sources == DEFAULT_SOURCES else '自定义取时'))
    print('  时间源: ' + ', '.join(sources))
    print('----------------------------------------')


def _select_profile(config, ask, prompt='请选择账号编号（0返回）: '):
    if not config['profiles']:
        print('尚未添加账号。')
        return None
    value = ask(prompt)
    if value in ('', '0'):
        return None
    index = int(value)
    if not 1 <= index <= len(config['profiles']):
        raise ValueError('请选择列表中的账号编号')
    return config['profiles'][index - 1]


def _account_upstream(config):
    ipv6 = config.get('ipv6', {})
    current = next((row for row in config['profiles']
                    if row['id'] == ipv6.get('upstream_profile') and row.get('enabled', True)), None)
    if current or not ipv6:
        return
    remaining = next((row for row in config['profiles'] if row.get('enabled', True)), None)
    ipv6['upstream_profile'] = remaining['id'] if remaining else ''
    if not remaining:
        ipv6.update(mode='off', configure_lan=False)


def _account(config, action, ask, password):
    titles = {'1': '添加账号', '2': '修改账号', '3': '停用 / 启用账号', '4': '删除账号'}
    show_current(config, titles[action])
    if action == '1':
        username = ask('校园账号（保留原有域后缀，留空取消）: ')
        if not username:
            return
        alias = ask('备注别名（可留空）: ')
        secret = password('密码（不显示）: ')
        identities = {row['id'] for row in config['profiles']}
        units = {row['unit'] for row in config['profiles']}
        number = len(config['profiles']) + 1
        while 'account%d' % number in identities:
            number += 1
        unit = next((value for value in range(10, 255) if value not in units), None)
        if unit is None:
            raise ValueError('没有可用的账号接口编号')
        config['profiles'].append({'id': 'account%d' % number, 'label': '账号%d' % (len(config['profiles']) + 1),
            'username': username, 'alias': alias, 'password': secret, 'unit': unit, 'weight': 1,
            'enabled': True, 'ipv6_enabled': True})
        return
    profile = _select_profile(config, ask)
    if profile is None:
        return
    name = account_name(config, profile['id'])
    if action == '2':
        print('正在修改%s；密码不回显，留空保留。' % name)
        username = ask('新校园账号（留空保留）: ')
        alias = ask('备注别名（留空保留，输入 - 清除）: ')
        secret = password('新密码（留空保留）: ')
        weight = ask('负载权重 [%d]: ' % profile.get('weight', 1))
        if username:
            profile['username'] = username
        if alias:
            profile['alias'] = '' if alias == '-' else alias
        if secret:
            profile['password'] = secret
        if weight:
            profile['weight'] = int(weight)
    elif action == '3':
        enabling = not profile.get('enabled', True)
        if ask('确认%s%s？[y/N]: ' % ('启用' if enabling else '停用', name)).lower() == 'y':
            profile['enabled'] = enabling
            _account_upstream(config)
    elif ask('确认删除%s？输入 yes 确认: ' % name) == 'yes':
        config['profiles'].remove(profile)
        _account_upstream(config)


def _load_balance(config, ask):
    show_current(config, '负载均衡')
    print('按新连接分配IPv4出口；已经建立的连接保持原出口。')
    print('单条连接不叠加带宽；IPv6出口由“IPv6共享”单独选择。')
    print('1) 轮询：新连接依次分配到在线账号')
    print('2) 线路均分：各在线账号按相同概率分配新连接')
    print('3) 按权重分配：使用各账号设置的负载权重')
    print('4) 主线优先：优先账号1，故障时使用下一在线账号')
    print('5) 开启 / 关闭负载均衡')
    print('6) 高级接口配置')
    print('0) 返回')
    value = ask('请选择: ')
    routing = config.setdefault('routing', {})
    if value in ('1', '2', '3', '4'):
        routing.update(enabled=True, policy={'1': 'round_robin', '2': 'equal',
                       '3': 'balanced', '4': 'primary'}[value])
    elif value == '5':
        routing['enabled'] = ask('启用负载均衡？[Y/n]: ').lower() != 'n'
    elif value == '6':
        print('当前WAN接口: ' + config['physical_interface'])
        print('当前LAN接口: ' + routing.get('lan_interface', 'br-lan'))
        print('当前LAN网段: ' + routing.get('lan_network', '192.168.6.0/24'))
        config['physical_interface'] = ask('物理WAN接口（留空保留）: ') or config['physical_interface']
        routing['lan_interface'] = ask('LAN接口（留空保留）: ') or routing.get('lan_interface', 'br-lan')
        routing['lan_network'] = ask('LAN网段（留空保留）: ') or routing.get('lan_network', '192.168.6.0/24')
        ipaddress.IPv4Network(routing['lan_network'])


def _ipv6(config, ask, device_provider):
    show_current(config, 'IPv6共享')
    print('把指定账号的IPv6网络共享给下方选中的设备。')
    print('1) 自动选择（推荐）：先尝试公网前缀，没有时共享路由器出口')
    print('2) 仅公网前缀：校园网未提供可分发前缀时不共享')
    print('3) 共享出口：选中设备共用该账号的公网IPv6（NAT66）')
    print('4) 关闭共享')
    print('0) 返回')
    ipv6 = config.setdefault('ipv6', {})
    choice = ask('请选择（留空保留当前模式）: ')
    if choice == '0':
        return
    if choice:
        if choice not in ('1', '2', '3', '4'):
            raise ValueError('请选择列表中的IPv6模式')
        ipv6['mode'] = {'1': 'auto', '2': 'pd', '3': 'nat66', '4': 'off'}[choice]
    if ipv6.get('mode', 'off') == 'off':
        print('IPv6共享已设为关闭；保存后重新连接生效。')
        return
    profile = _select_profile(config, ask, '请选择IPv6出口账号编号（留空保留）: ')
    if profile:
        if not profile.get('enabled', True):
            raise ValueError('请选择已启用的账号作为IPv6出口')
        ipv6['upstream_profile'] = profile['id']
    if not ipv6.get('upstream_profile'):
        first = next((row for row in config['profiles'] if row.get('enabled', True)), None)
        if not first:
            raise ValueError('请先添加并启用账号')
        ipv6['upstream_profile'] = first['id']
    rows = device_provider()
    old = {row['mac'].lower() for row in ipv6.get('devices', []) if row.get('allowed', True)}
    print('\n请选择允许使用IPv6的设备:')
    for index, row in enumerate(rows, 1):
        print('%d) %s  %s  %s  %s' % (index, _safe(row.get('label') or row['ipv4']),
              row['ipv4'], row['mac'], '已选' if row['mac'].lower() in old else ''))
    if not rows:
        print('暂无在线DHCP设备；留空可保留原来的设备选择。')
    selected = ask('设备编号，逗号分隔（留空保留，0清空）: ')
    if selected == '0':
        ipv6['devices'] = []
    elif selected:
        numbers = {int(number) for number in selected.replace(',', ' ').split()}
        if not numbers or min(numbers) < 1 or max(numbers) > len(rows):
            raise ValueError('请选择列表中的设备编号')
        ipv6['devices'] = [dict(row, allowed=True) for index, row in enumerate(rows, 1) if index in numbers]
    current = ipv6.get('configure_lan', True)
    answer = ask('自动为选中设备配置IPv6网络？[%s]: ' % ('Y/n' if current else 'y/N'))
    ipv6['configure_lan'] = current if not answer else answer.lower() == 'y'
    ipv6.setdefault('lan_interface', config.get('routing', {}).get('lan_interface', 'br-lan'))
    ipv6.setdefault('ula_prefix', 'fd71:7171:1::/64')


def _time(config, ask):
    show_current(config, '时间源配置')
    print('1) 自动校园取时（默认）')
    print('2) 自定义时间源')
    print('0) 返回')
    value = ask('请选择: ')
    if value == '1':
        config.setdefault('time', {})['sources'] = list(DEFAULT_SOURCES)
    elif value == '2':
        sources = ask('NTP/HTTP来源，逗号或空格分隔（留空保留）: ')
        if sources:
            config.setdefault('time', {})['sources'] = sources.replace(',', ' ').split()
    config.setdefault('time', {}).setdefault('bootstrap_protocol', 'srun3')


def _dns(config, ask):
    show_current(config, 'DNS配置')
    print('普通DNS不要求10.1.1.1排在第一；校园域名由校园DNS定向解析。')
    print('校园网外网53端口常被阻断，默认仅保留10.1.1.1；如使用 OpenClash/MosDNS 建议开启“仅校内域名分流”。')
    print('1) 启用本服务的DNS配置')
    print('2) 由原系统管理DNS')
    print('3) 自定义普通上游DNS服务器')
    print('4) 校园内网保护开关')
    print('5) 校园域名与DNS服务器')
    print('6) 恢复默认DNS')
    print('7) 仅校内域名分流开关（兼容 OpenClash/MosDNS）')
    print('8) OpenClash 共存同步开关（nameserver-policy / fake-ip-filter / 校内直连）')
    print('9) OpenClash 终态覆写开关（openclash_custom_overwrite.sh：锁引导DNS / 去 geosite:cn）')
    print('0) 返回')
    value = ask('请选择: ')
    dns = config.setdefault('dns', {})
    if value == '1':
        dns['enabled'] = True
    elif value == '2':
        dns['enabled'] = False
    elif value == '3':
        servers = ask('DNS服务器IP，逗号或空格分隔（留空保留）: ')
        if servers:
            values = list(dict.fromkeys(servers.replace(',', ' ').split()))
            for server in values:
                ipaddress.ip_address(server)
            dns.update(enabled=True, campus_only=False, servers=values)
    elif value == '4':
        dns['campus_enabled'] = ask('启用校园内网DNS保护？[Y/n]: ').lower() != 'n'
    elif value == '5':
        print('当前校园域名: ' + ', '.join(dns.get('campus_domains', ['nchu.edu.cn'])))
        print('当前校园DNS: ' + dns.get('campus_server', '10.1.1.1'))
        text = ask('校园域名，逗号或空格分隔（留空保留）: ')
        if text:
            domains = list(dict.fromkeys(value.strip('.').lower() for value in text.replace(',', ' ').split()))
            pattern = r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
            if any(not re.fullmatch(pattern, domain) for domain in domains):
                raise ValueError('请输入有效的校园域名，不包含协议或路径')
            dns['campus_domains'] = domains
        server = ask('校园DNS服务器IP（留空保留）: ')
        if server:
            ipaddress.ip_address(server)
            dns['campus_server'] = server
    elif value == '6':
        dns.update(default_dns_config())
    elif value == '7':
        campus_only = ask('启用仅校内域名分流（不覆盖全局上游，兼容 OpenClash/MosDNS）？[Y/n]: ').lower() != 'n'
        dns['campus_only'] = campus_only
        if campus_only:
            dns['enabled'] = True
            dns['campus_enabled'] = True
        elif not dns.get('servers'):
            dns['servers'] = list(DEFAULT_DNS)
    elif value == '8':
        enabled = ask('启用 OpenClash 校园共存同步（受管区块，停用自动回滚）？[y/N]: ').lower() == 'y'
        dns['openclash_sync'] = enabled
        if enabled:
            dns['openclash_direct_rules'] = ask('同时同步校内直连规则（openclash_custom_rules.list）？[Y/n]: ').lower() != 'n'
            dns['openclash_edu_fallback'] = ask('附带 +.edu.cn 教育网兜底分流？[y/N]: ').lower() == 'y'
    elif value == '9':
        enabled = ask('启用 OpenClash 终态覆写同步（openclash_custom_overwrite.sh，sh -n 校验，停用自动回滚）？[y/N]: ').lower() == 'y'
        dns['openclash_overwrite_sync'] = enabled
        if enabled:
            dns['openclash_enforce_bootstrap_dns'] = ask('锁定 default-nameserver 与 proxy-server-nameserver 为校内 DNS？[Y/n]: ').lower() != 'n'
            dns['openclash_strip_geosite_cn'] = ask('从 fake-ip-filter 移除 geosite:cn（建议配合 Meta Sniffer）？[y/N]: ').lower() == 'y'


def _restore(config, ask):
    show_current(config, '恢复默认设置')
    print('将恢复负载均衡、IPv6共享、时间源和DNS偏好；IPv6共享默认启用自动模式。')
    print('保留全部账号、账号启停状态及当前WAN/LAN接口和网段，不立即重拨。')
    if ask('输入 yes 恢复默认设置，其他输入取消: ') != 'yes':
        return
    routing, ipv6 = config.get('routing', {}), config.get('ipv6', {})
    config['routing'] = {'enabled': True, 'policy': 'balanced',
        'lan_interface': routing.get('lan_interface', 'br-lan'),
        'lan_network': routing.get('lan_network', '192.168.6.0/24')}
    config['time'] = {'sources': list(DEFAULT_SOURCES), 'bootstrap_protocol': 'srun3', 'refresh_seconds': 1800}
    config['dns'] = default_dns_config()
    config['ipv6'] = {'mode': 'auto', 'configure_lan': True, 'devices': [],
        'lan_interface': ipv6.get('lan_interface', routing.get('lan_interface', 'br-lan')),
        'lan_uci_section': ipv6.get('lan_uci_section', 'lan'),
        'ula_prefix': ipv6.get('ula_prefix', 'fd71:7171:1::/64'),
        'upstream_profile': config['profiles'][0]['id'] if config['profiles'] else ''}


def configure(config_path, input_fn=None, password_fn=None, device_provider=None):
    ask = read_input if input_fn is None else input_fn
    password = getpass.getpass if password_fn is None else password_fn
    device_provider = list_devices if device_provider is None else device_provider
    config = load_config(config_path, missing_ok=True)
    if not config.get('routing'):
        subnet = '192.168.6.0/24'
        try:
            result = subprocess.run(['ip', '-4', '-o', 'addr', 'show', 'dev', 'br-lan'],
                                    capture_output=True, text=True, timeout=5)
            subnet = next(str(ipaddress.IPv4Interface(word).network) for word in result.stdout.split()
                          if '/' in word and word.count('.') == 3)
        except (OSError, StopIteration):
            pass
        config['routing'] = {'enabled': True, 'policy': 'balanced',
                             'lan_interface': 'br-lan', 'lan_network': subnet}
    while True:
        show_current(config, 'SrunFusion 账号连接配置')
        for value, text in (('1', '添加账号'), ('2', '修改账号'), ('3', '停用 / 启用账号'),
                            ('4', '删除账号'), ('5', '负载均衡'), ('6', 'IPv6共享'),
                            ('7', '时间源配置'), ('8', 'DNS配置'), ('9', '恢复默认设置'), ('0', '保存退出')):
            print('%s) %s' % (value, text))
        option = ask('请选择: ')
        if option == '0':
            print('配置已保存；如有连接设置改动，返回主菜单选择 9) 重新连接后生效。')
            return
        candidate = json.loads(json.dumps(config))
        try:
            if option in ('1', '2', '3', '4'):
                _account(candidate, option, ask, password)
            elif option == '5':
                _load_balance(candidate, ask)
            elif option == '6':
                _ipv6(candidate, ask, device_provider)
            elif option == '7':
                _time(candidate, ask)
            elif option == '8':
                _dns(candidate, ask)
            elif option == '9':
                _restore(candidate, ask)
            else:
                print('请选择列表中的选项。')
                continue
            if candidate != config:
                config = save_config(candidate, config_path)
                print('设置已保存，当前网络保持；连接设置在重新连接后生效。')
        except (ValueError, OSError) as error:
            print('设置未保存：' + str(error))
