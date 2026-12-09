"""7.0d-style terminal menu and live panel for the single-file SrunFusion.

This module reads public status/counters only. Network/service mutations are
delegated to the main script through explicit menu callbacks.
"""
import json
import os
import select
import sys
import time


MENU = (
    ('1', '启动连接'), ('2', '断开连接'), ('3', '账号连接配置'),
    ('4', '查看日志'), ('5', '监控面板'), ('6', '安装开机自启'),
    ('7', '卸载服务'), ('8', '设置时间'), ('9', '重新连接'), ('0', '退出'),
)


def _clean(value, limit=100):
    return ''.join(char for char in str(value) if ord(char) >= 32 and ord(char) != 127)[:limit]


def read_input(prompt=''):
    """Use the d-version UTF-8 input path without readline side effects."""
    sys.stdout.write(prompt)
    sys.stdout.flush()
    stream = getattr(sys.stdin, 'buffer', sys.stdin)
    for _ in range(3):
        value = stream.readline()
        if value in (b'', ''):
            raise EOFError()
        try:
            return value.decode('utf8').strip() if isinstance(value, bytes) else value.strip()
        except UnicodeDecodeError:
            sys.stdout.write('输入包含非UTF-8字符，请重新输入: ')
            sys.stdout.flush()
    return ''


def format_bytes(value):
    number = max(0., float(value or 0))
    for suffix in ('B', 'KB', 'MB', 'GB', 'TB'):
        if number < 1024 or suffix == 'TB':
            return ('%d %s' if suffix == 'B' else '%.2f %s') % (number, suffix)
        number /= 1024


def format_duration(seconds):
    if seconds is None:
        return '-'
    seconds = max(0, int(seconds))
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    text = '%02d:%02d:%02d' % (hours, minutes, seconds)
    return ('%d天 ' % days if days else '') + text


def _service(snapshot):
    running = snapshot.get('service_running')
    if running is False:
        return '停止'
    states = {'online': '运行中', 'degraded': '部分线路重连中',
              'waiting_for_real_time': '等待真实校时', 'initializing': '正在启动',
              'getting_network_time': '正在取时', 'wired_srun3_time_bootstrap': '临时拨号取时',
              'stopped': '停止', 'not_running': '停止'}
    return states.get(snapshot.get('state'), '运行中' if running else '停止')


def _autostart(snapshot):
    value = snapshot.get('autostart_enabled')
    return '开启' if value is True else '关闭' if value is False else '未读取'


def render_menu(snapshot=None):
    snapshot = snapshot or {}
    sessions = snapshot.get('sessions', [])
    online = sum(bool(row.get('up')) for row in sessions)
    lines = ['', '========== SrunFusion 管理 v1.0.3 ==========',
             '  服务: %s    自启: %s    在线线路: %d/%d' % (
                 _service(snapshot), _autostart(snapshot), online, len(sessions)), '']
    lines.extend('  %s) %s' % item for item in MENU)
    lines.append('========================================')
    return '\n'.join(lines)


def read_interface_counters(sessions, sys_root='/sys'):
    values = {}
    for row in sessions or []:
        interface = str(row.get('interface') or row.get('ifname') or '')
        # Kernel netdev names cannot contain slashes; do not follow a status
        # file string outside the intended sysfs directory.
        if not interface or '/' in interface or interface in ('.', '..'):
            continue
        root = os.path.join(sys_root, 'class', 'net', interface)
        try:
            fields = {}
            for name, path in (('ifindex', 'ifindex'), ('rx', 'statistics/rx_bytes'),
                               ('tx', 'statistics/tx_bytes')):
                with open(os.path.join(root, path)) as stream:
                    fields[name] = int(stream.read().strip())
            values[interface] = fields
        except (OSError, ValueError):
            values[interface] = {'ifindex': None, 'rx': 0, 'tx': 0}
    return values


class TrafficTracker:
    def __init__(self):
        self.previous = {}
        self.previous_time = None

    def update(self, counters, now=None):
        now = time.monotonic() if now is None else now
        elapsed = now - self.previous_time if self.previous_time is not None else 0
        result = {}
        for interface, current in counters.items():
            previous = self.previous.get(interface)
            live_sample = previous and elapsed > 0 and previous['ifindex'] == current['ifindex']
            result[interface] = dict(current, down=0., up=0.)
            if live_sample:
                result[interface]['down'] = max(0, current['rx'] - previous['rx']) / elapsed
                result[interface]['up'] = max(0, current['tx'] - previous['tx']) / elapsed
        self.previous = {key: dict(value) for key, value in counters.items()}
        self.previous_time = now
        return result


def _session_uptime(snapshot, row):
    if row.get('uptime_seconds') is not None:
        return row['uptime_seconds']
    if not row.get('up'):
        return None
    identity = str(row.get('id', ''))
    if not identity or '/' in identity or identity in ('.', '..'):
        return None
    root = snapshot.get('runtime_dir', '/var/run/srunfusion')
    try:
        with open(os.path.join(root, identity, 'owner.json')) as stream:
            owner = json.load(stream)
        with open('/proc/uptime') as stream:
            boot_age = float(stream.read().split()[0])
        if owner.get('pid') != row.get('pid'):
            return None
        return max(0, boot_age - int(owner['start_ticks']) / os.sysconf('SC_CLK_TCK'))
    except (OSError, ValueError, KeyError, AttributeError):
        return None


def render_monitor(snapshot, traffic=None, now_text=None):
    traffic = traffic or {}
    clock = snapshot.get('time', {})
    clock_text = '已校准' if clock.get('synchronized') else '尚未校准'
    if clock.get('protocol'):
        clock_text += '/' + _clean(clock['protocol'], 16)
    lines = ['=' * 64, '  SrunFusion 监控面板 v1.0.3  (回车返回)', '-' * 64,
             '  时间: %s  校时: %s' % (now_text or time.strftime('%m-%d %H:%M:%S'), clock_text),
             '  服务: %s    自启: %s' % (_service(snapshot), _autostart(snapshot))]
    summary = '  出口: ' + _clean(snapshot.get('physical_interface') or '-', 15)
    routing = snapshot.get('routing', {})
    if routing:
        summary += '  负载: ' + {'balanced': '权重分配', 'equal': '线路均分',
                              'round_robin': '轮询', 'primary': '主线优先'}.get(routing.get('policy'), '未读取')
    ipv6 = snapshot.get('ipv6', {})
    mode = ipv6.get('plan', {}).get('effective_mode', ipv6.get('plan', {}).get('mode'))
    if mode:
        ipv6_state = {'applied': '生效', 'off': '关闭', 'partial': '未完成',
                      'pending_upstream_ipv6': '等待上游', 'pending_pd': '等待PD'}.get(ipv6.get('state'), '')
        summary += '  IPv6: ' + _clean(mode) + ('/' + ipv6_state if ipv6_state else '')
    lines.append(summary)
    sessions = snapshot.get('sessions', [])
    if not sessions:
        lines.extend(['-' * 64, '  暂无运行线路；请返回菜单配置账号或启动连接。'])
    total_rx = total_tx = total_down = total_up = 0
    for index, row in enumerate(sessions, 1):
        interface = row.get('interface') or row.get('ifname') or '-'
        counters = traffic.get(interface, {})
        rx, tx = counters.get('rx', 0), counters.get('tx', 0)
        down, up = counters.get('down', 0), counters.get('up', 0)
        total_rx += rx
        total_tx += tx
        total_down += down
        total_up += up
        state = '在线' if row.get('up') else '停用' if not row.get('enabled', True) else \
            '重连中' if snapshot.get('service_running', False) else '停止'
        lines.extend(['-' * 64,
            '  %s  %s' % (_clip_line(_clean(row.get('display_name') or '账号%d:' % index), 62), state),
            '  IPv4: %s    在线: %s' % (_clean(row.get('ipv4') or row.get('addr') or '无'),
                                      format_duration(_session_uptime(snapshot, row))),
            '  IPv6: ' + _clean(row.get('ipv6') or '无'),
            '  下行: %s/s    上行: %s/s' % (format_bytes(down), format_bytes(up)),
            '  流量: 下载 %s    上传 %s' % (format_bytes(rx), format_bytes(tx))])
    lines.extend(['-' * 64,
        '  合计: 下行 %s/s    上行 %s/s' % (format_bytes(total_down), format_bytes(total_up)),
        '  本次会话流量: 下载 %s    上传 %s' % (format_bytes(total_rx), format_bytes(total_tx)),
        '=' * 64])
    return '\n'.join(lines)


def _screen_size(out):
    try:
        size = os.get_terminal_size(out.fileno())
        return size.columns, size.lines
    except (AttributeError, OSError, ValueError):
        return None


def _clip_line(line, columns):
    # No optional wcwidth/unicodedata dependency on python3-light. The terminal
    # pages use ASCII and Chinese; keep these within the visible right edge.
    result, used = [], 0
    for char in line:
        width = 2 if ord(char) >= 0x2e80 else 1
        if used + width > columns:
            break
        result.append(char)
        used += width
    return ''.join(result)


class LineRenderer:
    """Build a single write containing only changed terminal rows."""
    def __init__(self):
        self.previous = None
        self.size = None
        self.full_redraw = False

    def update(self, text, size=None, preserve_cursor=False):
        lines = text.splitlines()
        if size:
            columns, rows = size
            lines = [_clip_line(line, max(1, columns - 1)) for line in lines[:max(1, rows)]]
        self.full_redraw = self.previous is None or size != self.size
        previous = [] if self.full_redraw else self.previous
        parts = ['\033[H\033[2J'] if self.full_redraw else []
        for index in range(max(len(lines), len(previous))):
            current = lines[index] if index < len(lines) else ''
            old = previous[index] if index < len(previous) else None
            if current != old:
                # Erase only after writing the replacement, so shortening a
                # line does not expose a blank row before the new text arrives.
                parts.append('\033[%d;1H%s\033[K' % (index + 1, current))
        self.previous, self.size = lines, size
        result = ''.join(parts)
        if result and preserve_cursor and not self.full_redraw:
            result = '\0337' + result + '\0338'
        return result


def monitor(snapshot_provider, interval=1., input_stream=None, out=None,
            counter_reader=None, waiter=None):
    input_stream = sys.stdin if input_stream is None else input_stream
    out = sys.stdout if out is None else out
    if not input_stream.isatty():
        out.write('面板需要交互终端\n')
        out.flush()
        return
    counter_reader = counter_reader or read_interface_counters
    waiter = waiter or (lambda stream, delay: bool(select.select([stream], [], [], delay)[0]))
    tracker = TrafficTracker()
    renderer = LineRenderer()
    # Same alternate-screen/cursor lifecycle as 7.0d. Always return to the
    # caller's shell/menu even on Ctrl+C or a status-reader exception.
    out.write('\033[?1049h\033[?25l')
    out.flush()
    try:
        while True:
            snapshot = snapshot_provider() or {}
            traffic = tracker.update(counter_reader(snapshot.get('sessions', [])))
            update = renderer.update(render_monitor(snapshot, traffic), _screen_size(out))
            if update:
                out.write(update)
                out.flush()
            if waiter(input_stream, interval):
                input_stream.readline()
                break
    except KeyboardInterrupt:
        pass
    finally:
        out.write('\033[?25h\033[?1049l')
        out.flush()


def render_time_menu(snapshot, now_text=None):
    recent = snapshot.get('time') or {}
    synchronized = recent.get('synchronized') is True
    state = '已校准' if synchronized else '已取得时间，尚未应用' if recent.get('queried') else '尚未成功校时'
    lines = ['=' * 64, '  自动校时 / 时间源设置', '-' * 64,
             '  当前时间: ' + (now_text or time.strftime('%Y-%m-%d %H:%M:%S')),
             '  配置模式: ' + _clean(snapshot.get('mode') or '自动校园取时'),
             '  最近取时来源: ' + _clean(recent.get('source') or '暂无有效结果'),
             '  最近取时协议: ' + _clean(recent.get('protocol') or '暂无有效结果'),
             '  校时状态: ' + state, '  当前时间源:']
    sources = snapshot.get('sources') or []
    if isinstance(sources, str):
        sources = sources.replace(',', ' ').split()
    for index, source in enumerate(sources, 1):
        lines.append('    %d. %s' % (index, _clean(source, 200)))
    if not sources:
        lines.append('    校园默认时间源（未提供明细）')
    lines.extend(['-' * 64, '  1) 自动校时', '  2) 修改时间源', '  3) 手动时间',
                  '  0) 返回', '=' * 64, '请选择: '])
    return '\n'.join(lines)


def live_time_menu(snapshot_provider, interval=1., input_stream=None, out=None, waiter=None):
    """Refresh the clock/results in place and return the entered menu option."""
    input_stream = sys.stdin if input_stream is None else input_stream
    out = sys.stdout if out is None else out
    def option():
        value = input_stream.readline()
        if value in ('', b''):
            return '0'
        return value.decode('utf8', 'replace').strip() if isinstance(value, bytes) else value.strip()
    if not input_stream.isatty():
        out.write(render_time_menu(snapshot_provider() or {}) + '\n')
        out.flush()
        return option()
    waiter = waiter or (lambda stream, delay: bool(select.select([stream], [], [], delay)[0]))
    renderer = LineRenderer()
    out.write('\033[?1049h\033[?25h')
    out.flush()
    try:
        while True:
            text = render_time_menu(snapshot_provider() or {})
            size = _screen_size(out)
            update = renderer.update(text, size, preserve_cursor=True)
            if renderer.full_redraw:
                prompt_row = min(len(text.splitlines()), size[1]) if size else len(text.splitlines())
                update += '\033[%d;9H' % prompt_row
            if update:
                out.write(update)
                out.flush()
            if waiter(input_stream, interval):
                return option()
    except (EOFError, KeyboardInterrupt):
        return '0'
    finally:
        out.write('\033[?25h\033[?1049l')
        out.flush()


def main_menu(actions, snapshot_provider, input_fn=None, out=None):
    input_fn = read_input if input_fn is None else input_fn
    out = sys.stdout if out is None else out
    while True:
        out.write(render_menu(snapshot_provider() or {}) + '\n')
        out.flush()
        try:
            option = input_fn('请选择: ')
            if option == '0':
                return
            action = actions.get(option)
            if action is None and option == '5':
                action = lambda: monitor(snapshot_provider, out=out)
            if action:
                action()
            else:
                out.write('无效选项\n')
            if option != '5':
                input_fn('\n按回车继续...')
        except (EOFError, KeyboardInterrupt):
            out.write('\n')
            out.flush()
            return
