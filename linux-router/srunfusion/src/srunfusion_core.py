"""SrunFusion configuration and isolated PPP sessions (no routing or clock writes).

Importing this module has no network or filesystem side effects.  Callers must
explicitly import a legacy configuration and explicitly start each profile.
"""
import base64
import hashlib
import json
import os
import re
import signal
import socket
import subprocess
import time

DEFAULT_CONFIG = '/etc/srunfusion/config.json'
LEGACY_CONFIG = '/root/srun/srun.conf'
DEFAULT_PPPD = '/usr/sbin/pppd'
DEFAULT_PPPD_PID_DIR = '/var/run/pppd'
DEFAULT_PLUGIN = '/usr/lib/pppd/2.4.7/rp-pppoe.so'
SERVICE = 'srun-pppoe'


def default_config():
    return {'version': '1.0', 'physical_interface': 'eth0', 'profiles': [],
            'connection_policy': {
                'mode': 'single',
                'wired_profile': 'primary',
                'wireless_profile': '',
            },
            'time': {}, 'routing': {},
            'ipv6': {
                'mode': 'auto',
                'upstream_profile': '',
                'lan_interface': 'br-lan',
                'lan_uci_section': 'lan',
                'ula_prefix': 'fd71:7171:1::/64',
                'pd_hint': 'auto',
                'pd_timeout': 12,
                'configure_lan': True,
                'allow_all': False,
                'devices': [],
            },
            'dns': {'enabled': True, 'campus_only': False, 'servers': ['10.1.1.1'],
                    'campus_enabled': True, 'campus_server': '10.1.1.1',
                    'campus_domains': ['nchu.edu.cn']}}


_NON_WIRED_PREFIXES = (
    'br-', 'br', 'ppp', 'wl', 'wlan', 'ath', 'wifi', 'soc',
    'sit', 'tunl', 'ip6tnl', 'gre', 'gretap', 'ip6gre', 'erspan',
    'dummy', 'ifb', 'teql', 'bond', 'ipsecdummy', 'ipsec',
    'tun', 'tap', 'docker', 'veth', 'sf_', 'sr71_', 'snat_', 'srtm',
)


def is_wired_interface_name(name, sys_class='/sys/class/net'):
    """Return True for Ethernet/USB-RJ45 uplinks, excluding virtual/wireless interfaces."""
    if not isinstance(name, str) or name == 'lo' or name.startswith(_NON_WIRED_PREFIXES):
        return False
    if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', name):
        return False
    base = os.path.join(sys_class, name)
    if os.path.lexists(os.path.join(base, 'wireless')) or os.path.lexists(os.path.join(base, 'parent')):
        return False
    try:
        with open(os.path.join(base, 'type'), encoding='ascii') as stream:
            if stream.read().strip() != '1':
                return False
    except OSError:
        pass
    return True


def detect_wired_interfaces(sys_class='/sys/class/net'):
    """List physical Ethernet and USB-to-RJ45 interfaces with carrier/speed metadata."""
    rows = []
    try:
        names = sorted(os.listdir(sys_class))
    except OSError:
        names = []
    for name in names:
        if not is_wired_interface_name(name, sys_class=sys_class):
            continue
        base = os.path.join(sys_class, name)
        if os.path.lexists(os.path.join(base, 'master')):
            continue
        has_carrier = False
        operstate = ''
        speed = None
        is_usb = name.startswith(('usb', 'enx'))
        driver = ''
        try:
            with open(os.path.join(base, 'carrier'), encoding='ascii') as stream:
                has_carrier = stream.read().strip() == '1'
        except OSError:
            pass
        try:
            with open(os.path.join(base, 'operstate'), encoding='ascii') as stream:
                operstate = stream.read().strip()
        except OSError:
            pass
        try:
            with open(os.path.join(base, 'speed'), encoding='ascii') as stream:
                val = int(stream.read().strip())
                if val > 0:
                    speed = val
        except (OSError, ValueError):
            pass
        try:
            sub = os.path.basename(os.path.realpath(os.path.join(base, 'device', 'subsystem')))
            if sub == 'usb':
                is_usb = True
        except OSError:
            pass
        try:
            drv_path = os.path.join(base, 'device', 'driver')
            if os.path.exists(drv_path):
                driver = os.path.basename(os.path.realpath(drv_path))
        except OSError:
            pass
        rows.append({
            'name': name,
            'carrier': has_carrier,
            'operstate': operstate,
            'is_usb': is_usb,
            'driver': driver,
            'speed': speed,
        })
    rows.sort(key=lambda item: (0 if item['carrier'] else (1 if item['operstate'] == 'up' else 2), item['name']))
    return rows


def resolve_physical_interface(value='eth0', fallback='eth0', sys_class='/sys/class/net'):
    """Resolve an automatic WAN selection without changing the saved setting."""
    if value != 'auto':
        return value
    detected = detect_wired_interfaces(sys_class=sys_class)
    for item in detected:
        if item['carrier'] or item['operstate'] == 'up':
            return item['name']
    if (isinstance(fallback, str) and fallback != 'auto' and
            re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', fallback)):
        return fallback
    return 'eth0'


def resolve_profile_physical_interface(profile, config, sys_class='/sys/class/net'):
    """Resolve one profile's physical uplink, inheriting the legacy global value.

    Older configurations only have ``physical_interface`` at the top level.
    A profile may now opt into its own interface while ``auto`` keeps the
    existing carrier detection behavior.
    """
    configured = profile.get('physical_interface')
    if configured in (None, ''):
        configured = config.get('physical_interface', 'eth0')
    fallback = config.get('physical_interface', 'eth0')
    return resolve_physical_interface(configured, fallback, sys_class=sys_class)


def account_display(profile, index):
    def clean(value):
        return ''.join(char for char in str(value) if ord(char) >= 32 and ord(char) != 127)
    name = clean(profile.get('username', ''))
    alias = clean(profile.get('alias') or '')
    return '账号%d: %s%s' % (index, name, '（%s）' % alias if alias else '')


def profile_mac(profile_id, physical_interface):
    raw = bytearray(hashlib.sha256((physical_interface + ':' + profile_id).encode('ascii')).digest()[:6])
    raw[0] = (raw[0] | 2) & 254
    return ':'.join('%02x' % value for value in raw)


def validate_config(config):
    """Return a normalized copy; errors never echo credentials or input values."""
    if not isinstance(config, dict) or config.get('version') not in ('1.0', '7.1'):
        raise ValueError('Unsupported configuration version')
    result = dict(config)
    phy = config.get('physical_interface', 'eth0')
    if not isinstance(phy, str) or (
            phy != 'auto' and not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', phy)):
        raise ValueError('Invalid physical interface')
    result['physical_interface'] = phy
    profiles = config.get('profiles', [])
    if not isinstance(profiles, list):
        raise ValueError('Profiles must be a list')
    ids, units, macs, normalized = set(), set(), set(), []
    for item in profiles:
        if not isinstance(item, dict):
            raise ValueError('Invalid profile')
        profile = dict(item)
        key = profile.get('id')
        if not isinstance(key, str) or not re.fullmatch(r'[a-zA-Z0-9_]{1,10}', key) or key in ids:
            raise ValueError('Profile IDs must be unique and contain at most ten letters, digits or underscores')
        unit = profile.get('unit')
        if isinstance(unit, bool) or not isinstance(unit, int) or not 1 <= unit <= 254 or unit in units:
            raise ValueError('PPP units must be unique integers from 1 to 254')
        for field in ('username', 'password'):
            value = profile.get(field)
            if not isinstance(value, str) or not value or '\x00' in value or len(value.encode('utf-8')) > 200:
                raise ValueError('Invalid profile credentials')
        if '\n' in profile['username'] or '\r' in profile['username']:
            raise ValueError('Invalid profile credentials')
        enabled = profile.get('enabled', True)
        ipv6_enabled = profile.get('ipv6_enabled', True)
        weight = profile.get('weight', 1)
        if not isinstance(enabled, bool):
            raise ValueError('Profile enabled must be boolean')
        if not isinstance(ipv6_enabled, bool):
            raise ValueError('Profile ipv6_enabled must be boolean')
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 256:
            raise ValueError('Profile weight must be from 1 to 256')
        profile_phy = profile.get('physical_interface')
        if profile_phy not in (None, ''):
            if not isinstance(profile_phy, str) or (
                    profile_phy != 'auto' and
                    not re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', profile_phy)):
                raise ValueError('Invalid profile physical interface')
        mac_phy = profile_phy if isinstance(profile_phy, str) and profile_phy else phy
        mac = profile.get('mac') or profile_mac(key, mac_phy)
        if not isinstance(mac, str) or not re.fullmatch(r'(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}', mac):
            raise ValueError('Invalid profile MAC')
        mac = mac.lower()
        if int(mac[:2], 16) & 1 or mac == '00:00:00:00:00:00' or mac in macs:
            raise ValueError('Profile MACs must be unique unicast addresses')
        label = profile.get('label', key)
        if not isinstance(label, str) or len(label) > 100:
            raise ValueError('Invalid profile label')
        if 'alias' in profile:
            alias = profile['alias']
            if not isinstance(alias, str) or len(alias) > 64 or any(ord(char) < 32 or ord(char) == 127 for char in alias):
                raise ValueError('备注别名请使用64字以内的单行文字')
        profile.update(id=key, unit=unit, enabled=enabled, ipv6_enabled=ipv6_enabled,
                       weight=weight, mac=mac, label=label)
        ids.add(key)
        units.add(unit)
        macs.add(mac)
        normalized.append(profile)
    result['profiles'] = normalized
    policy = config.get('connection_policy', {})
    if not isinstance(policy, dict):
        raise ValueError('Invalid connection policy')
    policy = dict(policy)
    mode = policy.get('mode', 'single')
    if mode not in ('single', 'both'):
        raise ValueError('Invalid connection policy mode')
    for key in ('wired_profile', 'wireless_profile'):
        value = policy.get(key, '')
        if not isinstance(value, str) or not re.fullmatch(r'[a-zA-Z0-9_]{0,10}', value):
            raise ValueError('Invalid connection policy profile')
        policy[key] = value
    aggregate = policy.get('aggregate', False)
    if not isinstance(aggregate, bool):
        raise ValueError('Invalid connection policy aggregate flag')
    policy['aggregate'] = aggregate
    policy['mode'] = mode
    result['connection_policy'] = policy
    for section in ('time', 'routing', 'ipv6', 'dns'):
        value = config.get(section, {})
        if not isinstance(value, dict):
            raise ValueError('Invalid configuration section')
        result[section] = dict(value)
    if 'wireless_weight' in result['routing']:
        ww = result['routing']['wireless_weight']
        if isinstance(ww, bool) or not isinstance(ww, int) or not 1 <= ww <= 256:
            raise ValueError('Invalid routing wireless weight')
    resource_url = config.get('resource_url', 'http://web.nchu.edu.cn/')
    if not isinstance(resource_url, str) or '\x00' in resource_url or len(resource_url) > 512:
        raise ValueError('Invalid resource_url')
    if resource_url and not re.match(r'^https?://[A-Za-z0-9_.:-]+(?::[0-9]{1,5})?(?:/.*)?$', resource_url, re.I):
        raise ValueError('Invalid resource_url')
    result['resource_url'] = resource_url
    resource_marker = config.get('resource_marker', '')
    if not isinstance(resource_marker, str) or '\x00' in resource_marker or len(resource_marker) > 128:
        raise ValueError('Invalid resource_marker')
    result['resource_marker'] = resource_marker
    return result


def _atomic_json(path, value):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    temporary = os.path.join(parent, '.srunfusion-' + os.urandom(8).hex() + '.tmp')
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def load_config(path=DEFAULT_CONFIG, missing_ok=False):
    if missing_ok and not os.path.exists(path):
        return default_config()
    with open(path, encoding='utf-8') as stream:
        return validate_config(json.load(stream))


def save_config(config, path=DEFAULT_CONFIG):
    value = validate_config(config)
    _atomic_json(path, value)
    return value


def import_legacy_config(legacy_path=LEGACY_CONFIG, destination=None):
    """Read old KEY=VALUE credentials; write only when destination is explicit."""
    fields = {}
    with open(legacy_path, encoding='utf-8') as stream:
        for line in stream:
            line = line.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, value = line.split('=', 1)
            if key not in ('USR', 'PWD', 'PHY', 'NTP_SERVERS', 'DNS1', 'DNS2'):
                continue
            value = value.strip().strip('\"\'')
            try:
                decoded = base64.b64decode(value, validate=True).decode('utf-8')
                if decoded and all(ord(ch) >= 32 and ord(ch) != 127 for ch in decoded) and (
                    '=' in value or base64.b64encode(decoded.encode('utf-8')).decode('ascii') == value and len(value) >= 8
                ):
                    value = decoded
            except (ValueError, UnicodeError):
                pass
            fields[key] = value
    config = default_config()
    config['physical_interface'] = fields.get('PHY') or 'eth0'
    config['profiles'] = [{'id': 'primary', 'label': '主线路', 'username': fields.get('USR'),
                           'password': fields.get('PWD'), 'enabled': True, 'unit': 10, 'weight': 1}]
    if fields.get('NTP_SERVERS'):
        config['time']['sources'] = fields['NTP_SERVERS'].replace(',', ' ').split()
    config['dns'] = {'enabled': True, 'servers': list(dict.fromkeys([
        fields.get('DNS1') or '10.1.1.1', fields.get('DNS2') or '8.8.8.8']))}
    value = validate_config(config)
    return save_config(value, destination) if destination is not None else value


def encode_username(username, mode='s4', allow_srun3=False):
    if mode == 'raw':
        return username.encode('utf-8')
    if mode == 'srun3':
        if not allow_srun3:
            raise ValueError('Srun3 requires explicit authorization')
        account, marker, tail = username.partition('@')
        return ('{SRUN3}\r\n' + ''.join(chr(ord(char) + 4) for char in account) + marker + tail).encode('latin-1')
    if mode != 's4':
        raise ValueError('Unsupported username encoding')
    now = time.localtime()
    seconds = now.tm_hour * 3600 + now.tm_min * 60 + now.tm_sec
    account, marker, tail = username.partition('@')
    total = sum(ord(char) for char in account) + seconds
    shifted = ''.join('%02x' % (ord(char) + 4) for char in account)
    return ('{S4}%x\r\n%s%s' % (total, shifted, marker + tail)).encode('latin-1')


def _ppp_quote(value):
    data = value if isinstance(value, bytes) else value.encode('utf-8')
    return '"' + ''.join(chr(byte) if 32 <= byte <= 126 and byte not in (34, 92)
                         else '\\%03o' % byte for byte in data) + '"'


class SystemRunner:
    """Inject this command/process boundary in offline tests."""
    def run(self, args, **kwargs):
        return subprocess.run(args, capture_output=True, text=True, timeout=kwargs.pop('timeout', 7), **kwargs)

    def popen(self, args, **kwargs):
        return subprocess.Popen(args, **kwargs)

    def exists(self, path):
        return os.path.exists(path)

    def read_text(self, path):
        with open(path, encoding='latin-1') as stream:
            return stream.read()

    def signal(self, pid, number):
        os.kill(pid, number)

    def sleep(self, seconds):
        time.sleep(seconds)


class ProfileSession:
    """One owned macvlan/pppd.  Does not configure routes, DNS, clocks or UCI."""
    def __init__(self, profile, phy, runtime_dir='/var/run/srunfusion', runner=None,
                 encode_mode='s4', allow_srun3=False, pppd=DEFAULT_PPPD, plugin=DEFAULT_PLUGIN):
        self.profile = validate_config({'version': '1.0', 'physical_interface': phy,
                                        'profiles': [profile]})['profiles'][0]
        if encode_mode not in ('s4', 'raw', 'srun3') or (encode_mode == 'srun3' and not allow_srun3):
            raise ValueError('Username encoding is not authorized')
        self.phy, self.runner = phy, runner or SystemRunner()
        self.pppd, self.plugin = pppd, plugin
        self.encode_mode, self.allow_srun3 = encode_mode, allow_srun3
        self.actual_encode_mode = None
        self.actual_ipv6_enabled = None
        self.ipv6_setup_index, self.ipv6_setup_error = None, None
        self.ipv6_setup_complete = False
        self._last_ipv6_sysctl_at = 0.0
        self.ipv6_addresses = []
        self.device = 'sf_' + self.profile['id']
        self.ifname = 'ppp' + str(self.profile['unit'])
        self.directory = os.path.join(runtime_dir, self.profile['id'])
        self.options_path = os.path.join(self.directory, 'options')
        self.log_path = os.path.join(self.directory, 'pppd.log')
        self.pid_path = os.path.join(self.directory, 'owner.json')
        self.pid = None
        self.start_ticks = None
        self.process = None
        self.created = False
        self.state, self.error_code = 'stopped', None
        self.addr, self.peer = None, None

    def _run(self, args):
        result = self.runner.run(args)
        if result.returncode:
            raise OSError('Session command failed')
        return result.stdout

    def _stat_fields(self, pid):
        try:
            return self.runner.read_text('/proc/%d/stat' % pid).rsplit(')', 1)[1].split()
        except (OSError, IndexError):
            return None

    def _ticks(self, pid):
        fields = self._stat_fields(pid)
        if not fields or len(fields) <= 19 or fields[0] == 'Z':
            return None
        return fields[19]

    def _is_zombie(self, pid):
        fields = self._stat_fields(pid)
        return bool(fields and fields[0] == 'Z')

    def _reap_child(self):
        if self.process is not None:
            try:
                self.process.poll()
            except OSError:
                pass

    def _matches(self):
        self._reap_child()
        if not self.pid or self.start_ticks is None or self._ticks(self.pid) != self.start_ticks:
            return False
        try:
            args = self.runner.read_text('/proc/%d/cmdline' % self.pid).split('\x00')
            return bool(args and args[0] == self.pppd and 'file' in args and self.options_path in args)
        except OSError:
            return False

    def _owned_link(self):
        try:
            base = '/sys/class/net/' + self.device + '/'
            return (self.runner.read_text(base + 'address').strip().lower() == self.profile['mac'] and
                    self.runner.read_text(base + 'iflink').strip() ==
                    self.runner.read_text('/sys/class/net/' + self.phy + '/ifindex').strip())
        except OSError:
            return False

    def _restore_owner(self):
        if not os.path.exists(self.pid_path):
            return
        with open(self.pid_path, encoding='utf-8') as stream:
            owner = json.load(stream)
        if owner.get('id') != self.profile['id'] or owner.get('device') != self.device or owner.get('ifname') != self.ifname:
            raise ValueError('Session ownership conflict')
        self.pid, self.start_ticks = owner.get('pid'), owner.get('start_ticks')
        self.actual_encode_mode = owner.get('encoding', 's4')
        self.actual_ipv6_enabled = owner.get('ipv6_enabled', True)
        if not isinstance(self.actual_ipv6_enabled, bool):
            raise ValueError('Session ownership conflict')
        self.ipv6_setup_index = owner.get('ipv6_setup_ifindex')
        self.ipv6_setup_complete = bool(owner.get('ipv6_setup_complete', False))
        self.ipv6_setup_error = owner.get('ipv6_setup_error')
        if self.actual_encode_mode not in ('s4', 'raw', 'srun3'):
            raise ValueError('Session ownership conflict')
        if isinstance(self.pid, bool) or not isinstance(self.pid, int) or self.pid <= 1:
            raise ValueError('Session ownership conflict')
        self.created = self._owned_link()

    def _save_owner(self):
        _atomic_json(self.pid_path, {'id': self.profile['id'], 'pid': self.pid,
                                     'start_ticks': self.start_ticks,
                                     'device': self.device, 'ifname': self.ifname,
                                     'encoding': self.actual_encode_mode,
                                     'ipv6_enabled': self.actual_ipv6_enabled,
                                     'ipv6_setup_ifindex': self.ipv6_setup_index,
                                     'ipv6_setup_complete': self.ipv6_setup_complete,
                                     'ipv6_setup_error': self.ipv6_setup_error})

    def _poll_ipv6(self):
        """Initialize RA on this owned PPP netdev only; never alter global state."""
        if not self.actual_ipv6_enabled:
            return
        if not self._matches() or not self._owned_link():
            self.ipv6_setup_error = 'ipv6_ownership_unverified'
            return
        try:
            index = self.runner.read_text('/sys/class/net/' + self.ifname + '/ifindex').strip()
            if not index.isdigit():
                raise OSError('PPP interface index unavailable')
        except OSError:
            self.ipv6_setup_error = 'ipv6_interface_unavailable'
            return
        now_mono = time.monotonic()
        retry_sysctl = (
            self.ipv6_setup_index == index
            and not self.ipv6_setup_complete
            and now_mono - getattr(self, '_last_ipv6_sysctl_at', 0.0) >= 30.0
        )
        if self.ipv6_setup_index != index or retry_sysctl:
            self.ipv6_setup_index, self.ipv6_setup_complete = index, False
            self.ipv6_setup_error = None
            self._last_ipv6_sysctl_at = now_mono
            try:
                self._run(['sysctl', '-w', 'net.ipv6.conf.' + self.ifname + '.accept_ra=2'])
                self._run(['sysctl', '-w', 'net.ipv6.conf.' + self.ifname + '.autoconf=1'])
                self.ipv6_setup_complete = True
            except (OSError, subprocess.SubprocessError):
                self.ipv6_setup_error = 'ipv6_sysctl_failed'
            try:
                self._save_owner()
            except OSError:
                self.ipv6_setup_error = self.ipv6_setup_error or 'ipv6_state_record_failed'
        try:
            result = self.runner.run(['ip', '-6', '-o', 'addr', 'show', 'dev', self.ifname, 'scope', 'global'])
            if result.returncode:
                raise OSError('PPP IPv6 address query failed')
            for line in result.stdout.splitlines():
                if 'tentative' in line or 'dadfailed' in line or 'scope global' not in line:
                    continue
                match = re.search(r'\binet6 ([0-9a-fA-F:]+)/[0-9]+', line)
                if match:
                    address = match.group(1)
                    try:
                        raw = socket.inet_pton(socket.AF_INET6, address)
                    except OSError:
                        continue
                    if raw[0] & 0xe0 == 0x20 and address not in self.ipv6_addresses:
                        self.ipv6_addresses.append(address)
        except (OSError, subprocess.SubprocessError):
            self.ipv6_setup_error = self.ipv6_setup_error or 'ipv6_address_query_failed'

    def _cleanup(self):
        if self.created and self.runner.exists('/sys/class/net/' + self.device):
            if not self._owned_link() or self.runner.exists('/sys/class/net/' + self.ifname):
                self.error_code = 'cleanup_ownership_conflict'
                return False
            self._run(['ip', 'link', 'delete', self.device])
        self.created = False
        for path in (self.options_path, self.log_path, self.pid_path):
            if os.path.exists(path):
                os.unlink(path)
        if os.path.isdir(self.directory) and not os.listdir(self.directory):
            os.rmdir(self.directory)
        return True

    def start(self):
        if not self.profile['enabled']:
            self.state, self.error_code = 'disabled', None
            return self.status()
        try:
            self._restore_owner()
            if self._matches():
                if (self.actual_encode_mode == self.encode_mode and
                        self.actual_ipv6_enabled == self.profile['ipv6_enabled']):
                    return self.poll()
                stopped = self.stop()
                if stopped['state'] != 'stopped':
                    return stopped
            if self.pid and self.runner.exists('/proc/%d' % self.pid) and not self._is_zombie(self.pid):
                raise ValueError('Session ownership conflict')
            if self.created and not self._cleanup():
                raise ValueError('Session ownership conflict')
            for path in (self.pppd, self.plugin, '/sys/class/net/' + self.phy):
                if not self.runner.exists(path):
                    self.error_code = 'required_component_missing'
                    self.state = 'failed'
                    return self.status()
            if self.runner.exists('/sys/class/net/' + self.ifname) or self.runner.exists('/sys/class/net/' + self.device):
                self.state, self.error_code = 'failed', 'interface_in_use'
                return self.status()
            os.makedirs(self.directory, mode=0o700, exist_ok=True)
            os.chmod(self.directory, 0o700)
            self._run(['ip', 'link', 'add', 'link', self.phy, 'name', self.device,
                       'address', self.profile['mac'], 'type', 'macvlan', 'mode', 'private'])
            self.created = True
            self._run(['ip', 'link', 'set', self.device, 'up'])
            encoded = encode_username(self.profile['username'], self.encode_mode, self.allow_srun3)
            options = ['plugin ' + self.plugin, self.device, 'rp_pppoe_service ' + SERVICE,
                       'noauth', 'hide-password', 'unit ' + str(self.profile['unit']),
                       'linkname srunfusion_' + self.profile['id'], 'nodefaultroute', 'noipdefault',
                       'nopersist', 'maxfail 1', 'mru 1492', 'mtu 1492', 'noaccomp', 'nopcomp',
                       '+ipv6' if self.profile['ipv6_enabled'] else 'noipv6',
                       'ipv6cp-use-ipaddr', 'lcp-echo-interval 10', 'lcp-echo-failure 3',
                       'nodetach', 'ip-up-script /bin/true', 'ip-down-script /bin/true',
                       'ipv6-up-script /bin/true', 'ipv6-down-script /bin/true',
                       'user ' + _ppp_quote(encoded), 'password ' + _ppp_quote(self.profile['password']),
                       'logfile ' + self.log_path]
            fd = os.open(self.options_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w', encoding='ascii') as stream:
                stream.write('\n'.join(options) + '\n')
            os.chmod(self.options_path, 0o600)
            fd = os.open(self.log_path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY, 0o600)
            os.close(fd)
            os.chmod(self.log_path, 0o600)
            pid_parent = os.path.dirname(DEFAULT_PPPD_PID_DIR)
            if pid_parent and os.path.isdir(pid_parent):
                try:
                    os.makedirs(DEFAULT_PPPD_PID_DIR, mode=0o755, exist_ok=True)
                except OSError:
                    pass
            self.process = self.runner.popen([self.pppd, 'file', self.options_path],
                                             stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                             stderr=subprocess.DEVNULL, start_new_session=True)
            self.pid = self.process.pid
            self.start_ticks = self._ticks(self.pid)
            self.actual_encode_mode = self.encode_mode
            self.actual_ipv6_enabled = self.profile['ipv6_enabled']
            self.ipv6_setup_index, self.ipv6_setup_error = None, None
            self.ipv6_setup_complete = False
            self._save_owner()
            self.state, self.error_code = 'starting', None
            return self.poll()
        except (OSError, ValueError, subprocess.SubprocessError):
            self.state, self.error_code = 'failed', self.error_code or 'start_failed'
            if not self.pid or not self.runner.exists('/proc/%d' % self.pid):
                self._cleanup()
            return self.status()

    def poll(self):
        self.addr, self.peer = None, None
        self.ipv6_addresses = []
        self._reap_child()
        if self.pid and self._matches():
            result = self.runner.run(['ip', '-4', '-o', 'addr', 'show', 'dev', self.ifname])
            if result.returncode == 0:
                match = re.search(r'\binet ([0-9.]+)(?:/[0-9]+)?\s+peer ([0-9.]+)', result.stdout)
                if match:
                    self.addr, self.peer = match.groups()
            self.state = 'authenticated' if self.addr else 'starting'
            if self.addr and self.peer:
                self._poll_ipv6()
        elif self.pid:
            self.state = 'failed'
            exited = not self.runner.exists('/proc/%d' % self.pid) or self._is_zombie(self.pid)
            self.error_code = 'process_exited' if exited else 'ownership_lost'
        return self.status()

    def status(self):
        authenticated = self.state == 'authenticated' and bool(self.addr and self.peer)
        return {'id': self.profile['id'], 'label': self.profile['label'], 'enabled': self.profile['enabled'],
                'weight': self.profile['weight'], 'state': self.state, 'error_code': self.error_code,
                'pid': self.pid, 'device': self.device, 'ifname': self.ifname,
                'physical_interface': self.phy,
                'encoding': self.actual_encode_mode, 'requested_encoding': self.encode_mode,
                'ipv6_enabled': self.profile['ipv6_enabled'] if self.actual_ipv6_enabled is None else self.actual_ipv6_enabled,
                'ipv6': self.ipv6_addresses[0] if self.ipv6_addresses else None,
                'ipv6_addresses': list(self.ipv6_addresses),
                'ipv6_setup_complete': self.ipv6_setup_complete,
                'ipv6_setup_error': self.ipv6_setup_error,
                'authenticated': authenticated, 'up': authenticated,
                'addr': self.addr, 'ipv4': self.addr, 'peer': self.peer,
                'interface': self.ifname}

    def stop(self):
        try:
            self._reap_child()
            if not self.pid:
                self._restore_owner()
            if self.pid and self.runner.exists('/proc/%d' % self.pid) and not self._is_zombie(self.pid):
                if not self._matches():
                    self.state, self.error_code = 'failed', 'ownership_lost'
                    return self.status()
                self.runner.signal(self.pid, signal.SIGTERM)
                deadline = time.monotonic() + 5
                while self._matches() and time.monotonic() < deadline:
                    self.runner.sleep(.1)
                if self._matches():
                    self.runner.signal(self.pid, signal.SIGKILL)
                    self.runner.sleep(.1)
                if self._matches():
                    self.state, self.error_code = 'failed', 'stop_timeout'
                    return self.status()
            self._reap_child()
            if self._cleanup():
                self.state, self.error_code = 'stopped', None
                self.pid, self.start_ticks, self.addr, self.peer = None, None, None, None
                self.actual_encode_mode = None
                self.actual_ipv6_enabled = None
                self.ipv6_setup_index, self.ipv6_setup_error = None, None
                self.ipv6_setup_complete, self.ipv6_addresses = False, []
            else:
                self.state, self.addr, self.peer = 'failed', None, None
        except (OSError, ValueError, subprocess.SubprocessError):
            self.state, self.error_code = 'failed', 'cleanup_failed'
        return self.status()
