"""Own a dnsmasq upstream snippet without replacing the router's DNS policy."""
import hashlib
import ipaddress
import json
import os
import re
import subprocess

try:
    from srunfusion_openclash import OpenClashManager
except ImportError:
    from .srunfusion_openclash import OpenClashManager


def resolve_dns_upstreams(options):
    """Return (global_servers, campus_only) while validating DNS mode."""
    campus_enabled = options.get('campus_enabled', True)
    campus_only = bool(options.get('campus_only', False))
    if campus_only:
        if not campus_enabled:
            raise ValueError('campus_only DNS mode requires campus_enabled=true')
        return [], True
    if 'servers' in options and options['servers'] is not None:
        raw_servers = options['servers']
        if not isinstance(raw_servers, list):
            raise ValueError('DNS servers must be a list')
        servers = [str(ipaddress.ip_address(value)) for value in raw_servers]
        if not servers:
            if campus_enabled:
                return [], True
            raise ValueError('Configure at least one DNS upstream or enable campus DNS')
        return servers, False
    return ['10.1.1.1'], False


def campus_rules(options):
    """Keep campus-only names on the campus resolver, independent of order."""
    if not options.get('campus_enabled', True):
        return []
    server = str(ipaddress.ip_address(options.get('campus_server', '10.1.1.1')))
    domains = options.get('campus_domains', ['nchu.edu.cn'])
    if not isinstance(domains, list) or not domains:
        raise ValueError('Configure at least one campus DNS domain')
    rules = []
    for domain in domains:
        if not isinstance(domain, str) or not re.fullmatch(
                r'[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?', domain):
            raise ValueError('Invalid campus DNS domain')
        rules.append('server=/' + domain.lower() + '/' + server + '\n')
        rules.append('rebind-domain-ok=/' + domain.lower() + '/\n')
    return rules


def _dnsmasq_config_paths(proc='/proc'):
    paths = []
    try:
        entries = os.listdir(proc)
    except OSError:
        return paths
    for name in entries:
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc, name, 'cmdline'), 'rb') as stream:
                raw = stream.read()
            args = raw.decode('utf-8', 'replace').rstrip('\0').split('\0')
            if not args or os.path.basename(args[0]) != 'dnsmasq':
                continue
            found = False
            for index, value in enumerate(args):
                if value in ('-C', '--conf-file') and index + 1 < len(args):
                    paths.append(args[index + 1])
                    found = True
                elif value.startswith('--conf-file='):
                    paths.append(value.split('=', 1)[1])
                    found = True
            if not found and os.path.isfile('/etc/dnsmasq.conf'):
                paths.append('/etc/dnsmasq.conf')
        except OSError:
            pass
    return paths


def _dns_config_snippet_dirs(path, seen=None):
    if seen is None:
        seen = set()
    clean = os.path.realpath(path)
    if clean in seen:
        return []
    seen.add(clean)
    dirs = []
    try:
        with open(clean, encoding='utf-8', errors='replace') as stream:
            for raw_line in stream:
                line = raw_line.strip()
                if line.startswith('conf-dir='):
                    value = line.split('=', 1)[1].split(',', 1)[0].strip()
                    if value:
                        dirs.append(os.path.realpath(value))
                elif line.startswith('conf-file='):
                    value = line.split('=', 1)[1].strip()
                    if value:
                        dirs.extend(_dns_config_snippet_dirs(value, seen))
    except OSError:
        pass
    return dirs


def discover_loaded_snippet_dir(proc='/proc'):
    for path in _dnsmasq_config_paths(proc):
        dirs = _dns_config_snippet_dirs(path)
        if dirs:
            return dirs[0]
    return None


class DNSManager:
    def __init__(self, config, runtime_dir='/var/run/srunfusion', runner=None):
        self.full_config = config if isinstance(config, dict) else {}
        self.config = self.full_config.get('dns', {})
        self.runtime = runtime_dir
        snippet_dir = self.config.get('snippet_dir') or discover_loaded_snippet_dir() or '/tmp/dnsmasq.d'
        self.path = os.path.join(snippet_dir, 'srunfusion-dns.conf')
        self.journal = os.path.join(runtime_dir, 'dns.json')
        self.runner = runner or subprocess.run

    def _write_journal(self, value):
        os.makedirs(self.runtime, mode=0o700, exist_ok=True)
        temporary = os.path.join(self.runtime, '.dns-' + os.urandom(8).hex() + '.tmp')
        try:
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump(value, stream)
                stream.flush()
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.journal)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _restart(self):
        result = self.runner(['/etc/init.d/dnsmasq', 'restart'], capture_output=True,
                             text=True, timeout=20)
        if result.returncode:
            raise OSError('dnsmasq could not load the Srun DNS upstreams')

    def _apply_openclash(self):
        return OpenClashManager({'dns': self.config, 'routing': self.full_config.get('routing', {})},
                                self.runtime, self.runner).apply()

    def _cleanup_openclash(self):
        OpenClashManager({'dns': self.config, 'routing': self.full_config.get('routing', {})},
                         self.runtime, self.runner).cleanup()

    def _cleanup_snippet(self):
        if not os.path.exists(self.journal):
            return
        with open(self.journal, encoding='utf-8') as stream:
            owner = json.load(stream)
        if owner.get('path') == self.path and os.path.exists(self.path):
            with open(self.path, 'rb') as stream:
                current = hashlib.sha256(stream.read()).hexdigest()
            if current == owner.get('sha256'):
                os.unlink(self.path)
                self._restart()
        os.unlink(self.journal)

    def apply(self):
        if not self.config.get('enabled', False):
            self._cleanup_snippet()
            oc = self._apply_openclash()
            res = {'state': 'preserved'}
            if oc.get('state') != 'disabled':
                res['openclash'] = oc
            return res
        servers, campus_only = resolve_dns_upstreams(self.config)
        campus_enabled = bool(self.config.get('campus_enabled', True))
        body = ('# srunfusion owned upstreams\n' + ''.join('server=' + value + '\n' for value in servers)
                + ''.join(campus_rules(self.config))).encode('ascii')
        digest = hashlib.sha256(body).hexdigest()
        previous = None
        if os.path.exists(self.journal):
            try:
                with open(self.journal, encoding='utf-8') as stream:
                    previous = json.load(stream)
            except (OSError, ValueError):
                previous = None
        if os.path.exists(self.path):
            with open(self.path, 'rb') as stream:
                existing = stream.read()
            if not previous or previous.get('path') != self.path or hashlib.sha256(existing).hexdigest() != previous.get('sha256'):
                raise OSError('DNS snippet exists without matching Srun ownership')
            if existing == body:
                if not previous.get('loaded'):
                    self._restart()
                    previous['loaded'] = True
                    self._write_journal(previous)
                oc = self._apply_openclash()
                res = {'state': 'applied', 'servers': servers,
                       'campus_enabled': campus_enabled, 'campus_only': campus_only}
                if oc.get('state') != 'disabled':
                    res['openclash'] = oc
                return res
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        os.makedirs(self.runtime, mode=0o700, exist_ok=True)
        tmp_conf = os.path.join(os.path.dirname(self.path), '.srunfusion-dns-' + os.urandom(8).hex() + '.tmp')
        try:
            fd = os.open(tmp_conf, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            with os.fdopen(fd, 'wb') as stream:
                stream.write(body)
                stream.flush()
            os.chmod(tmp_conf, 0o644)
            os.replace(tmp_conf, self.path)
        finally:
            if os.path.exists(tmp_conf):
                os.unlink(tmp_conf)
        self._write_journal({'path': self.path, 'sha256': digest, 'loaded': False})
        self._restart()
        self._write_journal({'path': self.path, 'sha256': digest, 'loaded': True})
        oc = self._apply_openclash()
        res = {'state': 'applied', 'servers': servers,
               'campus_enabled': campus_enabled, 'campus_only': campus_only}
        if oc.get('state') != 'disabled':
            res['openclash'] = oc
        return res

    def cleanup(self):
        first_error = None
        try:
            self._cleanup_snippet()
        except Exception as error:
            first_error = error
        try:
            self._cleanup_openclash()
        except Exception as error:
            if first_error is None:
                first_error = error
        if first_error is not None:
            raise first_error
