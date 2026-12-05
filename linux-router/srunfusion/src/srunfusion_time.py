"""SrunFusion real network time, using proven SNTP and HTTP Date parsing.

No saved timestamp is reported as synchronization. Wireless is never touched.
"""
import os, json, re, socket, struct, threading, datetime, time, subprocess

DEFAULT_SOURCES = ['ntp://10.1.1.1', 'http://10.1.88.4/', 'ntp://10.1.88.4']

def _resolve_ntp(server, port, timeout):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, server)
            return family, (server, port)
        except OSError:
            pass
    result = []
    errors = []
    def resolve():
        try:
            # Passing an ASCII hostname as bytes avoids a missing optional IDNA
            # codec in python3-light while retaining libc DNS resolution.
            rows = socket.getaddrinfo(server.encode('ascii'), port, 0, socket.SOCK_DGRAM)
            rows.sort(key=lambda row: row[0] != socket.AF_INET)
            result.extend(rows)
        except OSError as error:
            errors.append(error)
    worker = threading.Thread(target=resolve, daemon=True)
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        raise TimeoutError("NTP DNS lookup timed out")
    if not result:
        raise OSError("NTP server could not be resolved") from (errors[0] if errors else None)
    return result[0][0], result[0][4]

def _ntp_timestamp(value):
    seconds, fraction = struct.unpack("!II", value)
    if seconds < 2208988800:
        seconds += 1 << 32  # NTP era rollover in 2036
    return seconds - 2208988800 + fraction / float(1 << 32)

def _reasonable_time(value):
    return 1577836800 <= value < 4102444800

def _query_ntp(server, timeout, port=123, bind_address=None):
    started = time.monotonic()
    family, peer = _resolve_ntp(server, port, timeout)
    remaining = timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise TimeoutError("NTP query budget exhausted")
    with socket.socket(family, socket.SOCK_DGRAM) as udp:
        udp.settimeout(remaining)
        if bind_address:
            udp.bind((bind_address, 0))
        udp.connect(peer)  # connected UDP rejects replies from another IP/port
        t1 = time.time()
        seconds = t1 + 2208988800
        stamp = struct.pack("!II", int(seconds) & 0xffffffff,
                            int((seconds % 1) * (1 << 32)) & 0xffffffff)
        request = b"\x23" + bytes(39) + stamp
        sent = time.monotonic()
        udp.send(request)
        response = udp.recv(4096)
        received = time.monotonic()
    if len(response) < 48:
        raise ValueError("NTP response is shorter than 48 bytes")
    if response[0] & 7 != 4 or (response[0] >> 3) & 7 not in (3, 4):
        raise ValueError("Invalid NTP server mode/version")
    if response[0] >> 6 == 3 or not 1 <= response[1] <= 15:
        raise ValueError("NTP server is not synchronized")
    if response[24:32] != stamp:
        raise ValueError("NTP originate timestamp does not match this request")
    if response[32:40] == bytes(8) or response[40:48] == bytes(8):
        raise ValueError("NTP server timestamp is zero")
    t2 = _ntp_timestamp(response[32:40])
    t3 = _ntp_timestamp(response[40:48])
    if not _reasonable_time(t2) or not _reasonable_time(t3) or t3 < t2:
        raise ValueError("NTP server returned an invalid date")
    t4 = t1 + received - sent
    offset = ((t2 - t1) + (t3 - t4)) / 2
    return t4 + offset, received

def _parse_ntp_source(source):
    target = source[6:] if source.startswith('ntp://') else source
    if not target or '/' in target:
        raise ValueError('invalid NTP source')
    port = 123
    host = target
    if target.startswith('['):
        if ']:' in target:
            host, raw_port = target[1:].rsplit(']:', 1)
            port = int(raw_port)
        elif target.endswith(']'):
            host = target[1:-1]
        else:
            raise ValueError('invalid NTP source')
    elif target.count(':') == 1:
        host, raw_port = target.rsplit(':', 1)
        port = int(raw_port)
    if not host or not 1 <= port <= 65535:
        raise ValueError('invalid NTP source')
    return host, port


def _query_http_date(url, timeout, bind_address=None):
    if not re.fullmatch(r"https?://(?:[A-Za-z0-9][A-Za-z0-9.-]*|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?(?:/[^\s]*)?", url):
        raise ValueError("HTTP time source must be an explicit http:// or https:// URL")
    started = time.monotonic()
    argv = ["curl", "--noproxy", "*", "-sS", "-I", "--connect-timeout", str(timeout),
            "--max-time", str(timeout), "-H", "Cache-Control: no-cache",
            "-H", "Pragma: no-cache"]
    if bind_address:
        argv.extend(["--interface", bind_address])
    result = subprocess.run(argv + [url], capture_output=True, text=True, timeout=timeout + 0.5)
    received = time.monotonic()
    if result.returncode != 0:
        raise OSError("HTTP Date request failed")
    blocks = re.split(r"\r?\n\r?\n", result.stdout.strip())
    headers = blocks[-1].splitlines()
    status = re.match(r"^HTTP/\S+\s+([0-9]{3})(?:\s|$)", headers[0]) if headers else None
    if not status or not 200 <= int(status.group(1)) < 400:
        raise ValueError("HTTP time source did not return a successful/redirect response")
    values = {}
    for line in headers[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            key = key.strip().lower()
            if key in values and key in ("date", "age"):
                raise ValueError("Duplicate HTTP time metadata")
            values[key] = value.strip()
    if "age" in values and (not values["age"].isdigit() or int(values["age"]) != 0):
        raise ValueError("HTTP time source returned cached content")
    cache = " ".join(values.get(key, "") for key in ("x-cache", "cf-cache-status")).lower()
    if "hit" in cache or "stale" in cache:
        raise ValueError("HTTP time source returned cached content")
    match = re.fullmatch(r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) ([A-Za-z]{3}) ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT", values.get("date", ""))
    if not match:
        raise ValueError("HTTP Date header is missing or invalid")
    day, month, year, hour, minute, second = match.groups()
    months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
    if month not in months:
        raise ValueError("Invalid HTTP Date month")
    if not hasattr(datetime, "timezone"):
        raise OSError("UTC datetime support is unavailable")
    epoch = datetime.datetime(int(year), months.index(month) + 1, int(day),
                              int(hour), int(minute), int(second),
                              tzinfo=datetime.timezone.utc).timestamp()
    if not _reasonable_time(epoch):
        raise ValueError("HTTP time source returned an invalid date")
    # Date has one-second precision; this is bootstrap time, not NTP accuracy.
    return epoch + (received - started) / 2, received

class TimeManager:
    def __init__(self, config=None, runtime_dir='/var/run/srunfusion', setter=None):
        self.config = (config or {}).get('time', config or {})
        self.runtime_dir = runtime_dir
        self.setter = setter or (lambda epoch: time.clock_settime(time.CLOCK_REALTIME, epoch))
        self.last_result = {'synchronized': False, 'state': 'not_queried'}

    def synchronize(self, bind_address=None, interface=None, apply=True):
        sources = self.config.get('sources') or DEFAULT_SOURCES
        if isinstance(sources, str):
            sources = sources.replace(',', ' ').split()
        deadline = time.monotonic() + float(self.config.get('total_timeout', 8))
        failures = []
        for source in sources:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            timeout = min(float(self.config.get('source_timeout', 2)), remaining)
            try:
                is_http = source.startswith(('http://', 'https://'))
                if is_http:
                    host = source.split('://', 1)[1].split('/', 1)[0].split(':', 1)[0]
                    port = 123
                else:
                    host, port = _parse_ntp_source(source)
                if bind_address and interface:
                    # Explicit IP sources can be checked without borrowing another route.
                    route_host = host
                    try:
                        socket.inet_pton(socket.AF_INET, route_host)
                    except OSError:
                        family, resolved = _resolve_ntp(route_host, port, timeout)
                        if family != socket.AF_INET:
                            raise OSError('bound IPv4 time path requires an IPv4 source')
                        route_host = resolved[0]
                    route = subprocess.run(['ip', '-4', 'route', 'get', route_host, 'from', bind_address],
                                           capture_output=True, text=True, timeout=timeout)
                    if route.returncode or not re.search(r'\bdev ' + re.escape(interface) + r'(?:\s|$)', route.stdout):
                        raise OSError('time source uses a different interface')
                    timeout = min(timeout, deadline - time.monotonic())
                    if timeout <= 0:
                        raise TimeoutError('time source route query exhausted the budget')
                if is_http:
                    epoch, received = _query_http_date(source, timeout, bind_address)
                    protocol = 'HTTP Date'
                else:
                    if port != 123:
                        epoch, received = _query_ntp(host, timeout, port=port, bind_address=bind_address)
                    else:
                        epoch, received = _query_ntp(host, timeout, bind_address=bind_address)
                    protocol = 'SNTP'
                epoch += time.monotonic() - received
                offset = epoch - time.time()
                if apply:
                    self.setter(epoch)
                self.last_result = {'synchronized': bool(apply), 'queried': True,
                                    'state': 'synchronized' if apply else 'time_received_only',
                                    'source': source, 'protocol': protocol, 'epoch': epoch,
                                    'offset_seconds': offset, 'interface': interface,
                                    'source_ipv4': bind_address, 'saved_time_used': False}
                self._write_status()
                return self.last_result
            except (OSError, ValueError, OverflowError, subprocess.TimeoutExpired) as error:
                failures.append({'source': source, 'error': type(error).__name__})
        self.last_result = {'synchronized': False, 'state': 'network_time_unavailable',
                            'errors': failures, 'saved_time_used': False}
        self._write_status()
        return self.last_result

    def _write_status(self):
        os.makedirs(self.runtime_dir, mode=0o700, exist_ok=True)
        path = os.path.join(self.runtime_dir, 'time-status.json')
        temporary = os.path.join(self.runtime_dir, '.time-status-' + os.urandom(8).hex() + '.tmp')
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                json.dump(self.last_result, stream)
                stream.flush()
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
