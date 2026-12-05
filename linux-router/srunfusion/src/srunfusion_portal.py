"""Srun DHCP Portal requests always use the selected STA and its IPv4."""
import base64
import hashlib
import hmac
import io
import json
import re
import socket
import struct
import subprocess
from threading import Thread
import time


_STANDARD_B64 = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
_SRUN_B64 = b'LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA'
_B64_TABLE = bytes.maketrans(_STANDARD_B64, _SRUN_B64)
_MASK = 0xffffffff
_BODY_LIMIT = 128 * 1024
_HTTP_TIMEOUT = 3
_HEADER_LIMIT = 32 * 1024
_LINE_LIMIT = 8192
_HTTP_URL = re.compile(r'(https?)://([A-Za-z0-9][A-Za-z0-9.-]*)(?::([0-9]{1,5}))?([/?][\x21-\x7e]*)?',
                       re.IGNORECASE | re.ASCII)
_QUERY_SAFE = b'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~'
# These GBK bytes also work when the OpenWrt Python build omits CJK codecs.
_RESTRICTED_PAGE_MARKERS = (
    '访问受限'.encode('utf-8'),
    '该业务仅限校园网内访问'.encode('utf-8'),
    bytes.fromhex('b7c3cecacadccfde'),
    bytes.fromhex('b8c3d2b5cef1bdf6cfded0a3d4b0cdf8c4dab7c3ceca'),
)


class PortalError(RuntimeError):
    """A status code safe to show without exposing response bodies or request URLs."""


class _TimedReader(io.RawIOBase):
    """Give each raw HTTP read only the time remaining for this request."""

    def __init__(self, connection, remaining):
        self.connection = connection
        self.remaining = remaining
        self.stream = connection.makefile('rb', buffering=0)

    def readable(self):
        return True

    def readinto(self, buffer):
        self.connection.settimeout(self.remaining())
        return self.stream.readinto(buffer)

    def close(self):
        try:
            self.stream.close()
        finally:
            super().close()


def _words(data):
    padded = data + bytes(-len(data) % 4)
    return [word[0] for word in struct.iter_unpack('<I', padded)]


def xencode(data, key):
    if not data:
        return ''
    words = _words(data) + [len(data)]
    key_words = _words(key[:16].ljust(16, b'\0'))
    total = 0
    z = words[-1]
    length = len(words)
    for _ in range(6 + 52 // length):
        total = (total + 0x9e3779b9) & _MASK
        e = (total >> 2) & 3
        for index in range(length):
            y = words[(index + 1) % length]
            mixed = (z >> 5) ^ (y << 2)
            mixed += ((y >> 3) ^ (z << 4)) ^ (total ^ y)
            mixed += key_words[(index & 3) ^ e] ^ z
            z = words[index] = (words[index] + mixed) & _MASK
    packed = struct.pack('<' + 'I' * length, *words)
    return base64.b64encode(packed).translate(_B64_TABLE).decode('ascii')


def login_fields(account, password, ip, ac_id, token):
    """Build the same srun_bx1 fields verified by the Windows client."""
    info = json.dumps({
        'username': account, 'password': password, 'ip': ip, 'acid': ac_id,
        'enc_ver': 'srun_bx1',
    }, ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    key = token.encode('utf-8')
    encoded = '{SRBX1}' + xencode(info, key)
    digest = hmac.new(key, password.encode('utf-8'), hashlib.md5).hexdigest()
    checksum = ''.join(token + field for field in (account, digest, ac_id, ip, '200', '1', encoded))
    return {
        'action': 'login', 'username': account, 'password': '{MD5}' + digest,
        'ac_id': ac_id, 'ip': ip, 'info': encoded,
        'chksum': hashlib.sha1(checksum.encode('utf-8')).hexdigest(),
        'n': '200', 'type': '1', 'os': 'Linux', 'name': 'linux', 'double_stack': '0',
    }


def split_http_url(url):
    """Accept explicit ASCII IPv4 or DNS targets and preserve their encoded paths."""
    match = _HTTP_URL.fullmatch(url)
    if not match or any(char in url for char in '#"\\'):
        raise ValueError('invalid_http_url')
    scheme, host, port, path = match.groups()
    port = int(port) if port else None
    if port is not None and not 0 < port <= 65535:
        raise ValueError('invalid_http_url')
    request = path or '/'
    return scheme.lower(), host, port, '/' + request if request.startswith('?') else request


def _encode_query(fields):
    def escape(value):
        return ''.join(chr(byte) if byte in _QUERY_SAFE else '+' if byte == 32 else f'%{byte:02X}'
                       for byte in str(value).encode('utf-8'))
    return '&'.join(escape(key) + '=' + escape(value) for key, value in fields.items())


def _resolve_ipv4(host, port, remaining):
    args = (host.encode('ascii'), port, socket.AF_INET, socket.SOCK_STREAM)
    try:
        socket.inet_pton(socket.AF_INET, host)
    except OSError:
        addresses = []

        def resolve():
            try:
                addresses.extend(socket.getaddrinfo(*args))
            except OSError:
                pass

        worker = Thread(target=resolve, daemon=True)
        worker.start()
        worker.join(remaining())
        if worker.is_alive():
            raise TimeoutError()
        return addresses
    return socket.getaddrinfo(*args, flags=socket.AI_NUMERICHOST)


def _open_bound_socket(host, port, interface, source_ip, remaining):
    saved_error = None
    for family, socktype, proto, _, address in _resolve_ipv4(host, port, remaining):
        budget = remaining()
        connection = socket.socket(family, socktype, proto)
        try:
            connection.settimeout(budget)
            connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE,
                                  interface.encode('ascii') + b'\0')
            connection.bind((source_ip, 0))
            connection.connect(address)
            return connection
        except OSError as error:
            saved_error = error
            connection.close()
        except (AttributeError, ValueError):
            connection.close()
            raise
    raise saved_error or OSError('No IPv4 address')


def _read_header_line(stream):
    line = stream.readline(_LINE_LIMIT + 1)
    if not line.endswith(b'\r\n') or len(line) > _LINE_LIMIT:
        raise ValueError('invalid_http_header')
    return line[:-2]


def _read_http_headers(stream):
    status = re.fullmatch(rb'HTTP/1\.[01] ([1-5][0-9]{2})(?:[ \t].*)?', _read_header_line(stream))
    if not status:
        raise ValueError('invalid_http_status')
    headers = {}
    size = 0
    while line := _read_header_line(stream):
        size += len(line) + 2
        name, colon, value = line.partition(b':')
        if size > _HEADER_LIMIT or not colon or not name or name.strip() != name:
            raise ValueError('invalid_http_header')
        name = name.lower()
        if name in headers and name in (b'transfer-encoding', b'content-length'):
            raise ValueError('ambiguous_http_length')
        headers[name] = value.strip()
    return int(status.group(1)), headers


def _read_http_response(stream):
    status, headers = _read_http_headers(stream)
    while 100 <= status < 200:
        if status == 101:
            raise ValueError('unexpected_http_upgrade')
        status, headers = _read_http_headers(stream)
    location = headers.get(b'location', b'').decode('latin-1')
    if status in (204, 304):
        return status, location, b''
    encoding = headers.get(b'transfer-encoding', b'').lower()
    length = headers.get(b'content-length')
    if encoding:
        if encoding != b'chunked' or length is not None:
            raise ValueError('unexpected_http_encoding')
        body = bytearray()
        while True:
            chunk_size = _read_header_line(stream).split(b';', 1)[0]
            if not re.fullmatch(rb'[0-9A-Fa-f]+', chunk_size):
                raise ValueError('invalid_http_chunk')
            size = int(chunk_size, 16)
            if not size:
                return status, location, bytes(body)
            if len(body) + size > _BODY_LIMIT:
                raise PortalError('response_too_large')
            chunk = stream.read(size + 2)
            if len(chunk) != size + 2 or not chunk.endswith(b'\r\n'):
                raise ValueError('incomplete_http_chunk')
            body.extend(chunk[:-2])
    if length is not None:
        if not re.fullmatch(rb'[0-9]+', length):
            raise ValueError('invalid_http_length')
        size = int(length)
        if size > _BODY_LIMIT:
            raise PortalError('response_too_large')
        body = stream.read(size)
        if len(body) != size:
            raise ValueError('incomplete_http_body')
    else:
        body = stream.read(_BODY_LIMIT + 1)
        if len(body) > _BODY_LIMIT:
            raise PortalError('response_too_large')
    return status, location, body


def _curl_https(url, interface, source_ip, remaining):
    # ifhost! uses both the device and the source IPv4 and fails on older curl.
    # Keep the credential-bearing URL in curl's stdin configuration.
    budget = remaining()
    result = subprocess.run([
        'curl', '-q', '--silent', '--noproxy', '*', '--ipv4', '--proto', '=https',
        '--globoff', '--max-time', str(budget), '--max-filesize', str(_BODY_LIMIT),
        '--interface', 'ifhost!' + interface + '!' + source_ip,
        '--write-out', '\n%{http_code}\n%{redirect_url}', '--config', '-',
    ], input=f'url = "{url}"\n'.encode('ascii'), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
       timeout=budget + 0.25)
    if result.returncode == 63:
        raise PortalError('response_too_large')
    if result.returncode:
        raise OSError('curl_https_unavailable')
    body, status, location = result.stdout.rsplit(b'\n', 2)
    if len(body) > _BODY_LIMIT:
        raise PortalError('response_too_large')
    if not re.fullmatch(rb'[1-5][0-9]{2}', status):
        raise ValueError('invalid_http_status')
    return int(status), location.decode('latin-1'), body


def bound_get(url, interface, source_ip):
    """Use the selected STA and source IPv4. Redirects stay unfollowed."""
    deadline = time.monotonic() + _HTTP_TIMEOUT

    def remaining():
        budget = deadline - time.monotonic()
        if budget <= 0:
            raise TimeoutError()
        return budget

    connection = None
    try:
        scheme, host, port, path = split_http_url(url)
        tls_context = None
        if scheme == 'https':
            try:
                from ssl import create_default_context
            except ImportError:
                return _curl_https(url, interface, source_ip, remaining)
            tls_context = create_default_context()
        connection = _open_bound_socket(host, port or (443 if tls_context else 80),
                                        interface, source_ip, remaining)
        if tls_context:
            connection = tls_context.wrap_socket(connection, server_hostname=host,
                                                 do_handshake_on_connect=False)
            connection.settimeout(remaining())
            connection.do_handshake()
        authority = host if port is None else f'{host}:{port}'
        request = (f'GET {path} HTTP/1.1\r\nHost: {authority}\r\n'
                   'Connection: close\r\nAccept-Encoding: identity\r\n\r\n')
        connection.sendall(request.encode('ascii'))
        with io.BufferedReader(_TimedReader(connection, remaining)) as stream:
            return _read_http_response(stream)
    except (OSError, AttributeError, ValueError, subprocess.TimeoutExpired):
        raise PortalError('transport_unavailable') from None
    finally:
        if connection is not None:
            connection.close()


def _decode_payload(body):
    try:
        text = body.decode('utf-8-sig').strip()
        wrapper = re.fullmatch(r'jsonp\s*\((.*)\)\s*;?', text, re.S)
        data = json.loads(wrapper.group(1) if wrapper else text)
    except (ValueError, UnicodeError, RecursionError):
        raise PortalError('invalid_response') from None
    if not isinstance(data, dict):
        raise PortalError('invalid_response')
    return data


def _same_account(actual, expected):
    actual_name, _, actual_realm = actual.strip().partition('@')
    expected_name, _, expected_realm = expected.partition('@')
    return actual_name == expected_name and (
        not actual_realm or not expected_realm or actual_realm.lower() == expected_realm.lower()
    )


class PortalClient:
    def __init__(self, config, get=bound_get):
        self.origin = config['portal_url'].rstrip('/')
        self.account = config['username'].strip()
        self.password = config['password']
        self.ac_id = config['ac_id']
        self.resource_url = config.get('resource_url', '')
        self.resource_marker = config.get('resource_marker', '')
        self.get = get

    def _get(self, path, link):
        return self.get(self.origin + path, link['interface'], link['ipv4'])

    def _json(self, endpoint, fields, link):
        params = dict(fields, callback='jsonp', _=int(time.time() * 1000))
        code, _, body = self._get('/cgi-bin/' + endpoint + '?' + _encode_query(params), link)
        if code != 200:
            raise PortalError('unexpected_http_status')
        return _decode_payload(body)

    def online(self, link):
        result = self._json('rad_user_info', {'ip': link['ipv4']}, link)
        status = result.get('error')
        if status in ('not_online', 'not_online_error'):
            return False
        if status == 'ok':
            account = result.get('user_name') or result.get('username')
            if isinstance(account, str) and account.strip():
                if _same_account(account, self.account):
                    return True
                raise PortalError('other_account_online')
        raise PortalError('online_status_unknown')

    def _access_controller(self, link):
        if self.ac_id != 'auto':
            return self.ac_id
        for path in ('/', '/srun_portal_pc?theme=pro'):
            try:
                code, location, body = self._get(path, link)
            except PortalError:
                continue
            if code < 400:
                text = location + '\n' + body.decode('utf-8', errors='replace')
                match = re.search(r'\bac_id(?:["\'])?\s*[:=]\s*["\']?([0-9]{1,5})\b', text)
                if match:
                    return match.group(1)
        return '1'

    def authenticate(self, link, still_current):
        ip = link['ipv4']
        ac_id = self._access_controller(link)
        challenge = self._json('get_challenge', {'username': self.account, 'ip': ip}, link)
        token = challenge.get('challenge')
        if not isinstance(token, str) or not token or len(token) > 256:
            raise PortalError('challenge_unavailable')
        if challenge.get('client_ip', ip) != ip:
            raise PortalError('portal_source_mismatch')
        if not still_current():
            raise PortalError('link_changed')
        params = login_fields(self.account, self.password, ip, ac_id, token)
        result = self._json('srun_portal', params, link)
        if result.get('error') != 'ok':
            detail = str(result.get('ecode') or result.get('sysmsg') or result.get('error') or '')
            if detail.startswith('E2553') or 'E2553' in str(result.get('sysmsg') or ''):
                raise PortalError('credentials_rejected')
            if detail.startswith('E2620') or 'E2620' in str(result.get('sysmsg') or ''):
                raise PortalError('account_in_use')
            raise PortalError('login_rejected')
        return ac_id

    def logout(self, link, ac_id):
        result = self._json('srun_portal', {
            'action': 'logout', 'username': self.account, 'ip': link['ipv4'], 'ac_id': ac_id,
        }, link)
        if result.get('error') not in ('ok', 'not_online', 'not_online_error'):
            raise PortalError('logout_unconfirmed')

    def resource_ready(self, link):
        if not self.resource_url:
            return True
        status, _, body = self.get(self.resource_url, link['interface'], link['ipv4'])
        visible = re.sub(rb'<script\b[^>]*>.*?</script\s*>', b'', body,
                         flags=re.IGNORECASE | re.DOTALL)
        if (not 200 <= status < 300 or not body or b'access denied' in visible.lower()
                or any(marker in visible for marker in _RESTRICTED_PAGE_MARKERS)):
            return False
        if not self.resource_marker:
            return True
        for encoding in ('utf-8', 'gbk'):
            try:
                if self.resource_marker.encode(encoding) in body:
                    return True
            except (LookupError, UnicodeEncodeError):
                continue
        return False
