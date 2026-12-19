"""Linux/OpenWrt STA supervisor. The system owns the interface and DHCP lease."""
from getpass import getpass
import json
import os
import re
import secrets
from shlex import quote
import signal
import shutil
import socket
import stat
import subprocess
from tempfile import NamedTemporaryFile
from threading import Event
import time

from srunfusion_portal import PortalClient, PortalError, split_http_url
from srunfusion_wifi import (WifiSession, lease_ready, normalize_bssid, parse_iw_link,
                         parse_iw_phy_channels, parse_preferred_channels,
                         wpa_network_block)


WIFI_CONFIG = '/etc/srunfusion/wifi.json'
PPPOE_CONFIG = '/etc/srunfusion/config.json'
WIFI_RUNTIME = '/var/run/srunfusion-wifi'
_DHCP_RUNTIME = WIFI_RUNTIME + '/dhcp'
_ARPHRD_IEEE80211 = '801'  # Linux <linux/if_arp.h>
_INTERFACE = r'[A-Za-z0-9_.:-]{1,15}'
_NETWORK = r'[A-Za-z0-9_]{1,32}'
_SETTLE = 2
_HEALTHY = 20
_ATTEMPT_TIMEOUT = 10
_DHCP_TIMEOUT = 20
_POLL = 1
_SCAN_MAX_WAIT = 8.0
_DEFAULT_RECONNECT_DELAY = 3.0
_DEFAULT_FAILURE_COOLDOWN = 30.0
_DEFAULT_DHCP_TIMEOUT = 20.0


def _valid_url(value, origin=False):
    try:
        _, _, _, request = split_http_url(value)
        return not origin or request == '/'
    except ValueError:
        return False


def _ipv6_rows(value):
    """Normalize an OpenWrt IPv6 address/prefix list for status output."""
    if isinstance(value, dict):
        value = [value]
    if not isinstance(value, list):
        return []
    rows = []
    for item in value:
        if isinstance(item, str):
            address = item.split("/", 1)[0].strip()
            mask = item.split("/", 1)[1] if "/" in item else ""
        elif isinstance(item, dict):
            address = str(item.get("address", item.get("ip", ""))).strip()
            mask = str(item.get("mask", item.get("prefix-length", ""))).strip()
        else:
            continue
        if not address or ":" not in address:
            continue
        rows.append(address + ("/" + mask if mask else ""))
    return rows


def _ipv6_snapshot(net):
    """Return observable IPv6 state from a netifd interface status object.

    This is deliberately an observation helper.  It never enables IPv6,
    changes routes, or claims that NAT66 is active.
    """
    if not isinstance(net, dict):
        return {
            "ipv6": "",
            "ipv6_addresses": [],
            "ipv6_prefixes": [],
            "ipv6_gateway": "",
            "ipv6_default_route": False,
            "ipv6_state": "unavailable",
        }
    addresses = _ipv6_rows(net.get("ipv6-address", net.get("ipv6_address", [])))
    prefixes = _ipv6_rows(net.get("ipv6-prefix", net.get("ipv6_prefix", [])))
    routes = net.get("route6", net.get("ipv6-route", net.get("ipv6_route", [])))
    if not routes:
        routes = net.get("route", [])
    if isinstance(routes, dict):
        routes = [routes]
    if not isinstance(routes, list):
        routes = []
    default_route = False
    gateway = ""
    for route in routes:
        if not isinstance(route, dict):
            continue
        target = str(route.get("target", route.get("address", ""))).strip()
        mask = str(route.get("mask", route.get("prefix-length", ""))).strip()
        if target in ("", "::", "0:0:0:0:0:0:0:0") and mask in ("", "0"):
            default_route = True
            gateway = str(route.get("nexthop", route.get("next-hop", ""))).strip()
            break
    globals_only = [item for item in addresses if not item.lower().startswith("fe80:")]
    selected = globals_only[0] if globals_only else (addresses[0] if addresses else "")
    state = "ready" if selected and default_route else ("address_only" if selected else "unavailable")
    return {
        "ipv6": selected.split("/", 1)[0],
        "ipv6_addresses": addresses,
        "ipv6_prefixes": prefixes,
        "ipv6_gateway": gateway,
        "ipv6_default_route": default_route,
        "ipv6_state": state,
    }


def _wired_ipv6_service_active(path="/var/run/srunfusion/status.json"):
    """Return whether the wired manager currently owns IPv6 sharing.

    The wireless daemon and the wired daemon share the LAN firewall and
    odhcpd configuration.  A stale status file is ignored unless it explicitly
    reports a running service and at least one live PPP session.
    """
    lock_path = os.path.join(os.path.dirname(os.path.abspath(path)), "manager.lock")
    if os.name == "posix" and os.path.exists(lock_path):
        import fcntl
        try:
            with open(lock_path, "r") as lock:
                fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False  # Unlocked lockfile means wired daemon is not running.
        except BlockingIOError:
            pass
        except OSError:
            return False
    try:
        with open(path, encoding="utf-8") as stream:
            state = json.load(stream)
    except (OSError, ValueError):
        return False
    if not isinstance(state, dict) or state.get("state") not in ("online", "degraded"):
        return False
    return any(isinstance(item, dict) and item.get("up") is True
               for item in state.get("sessions", []) or [])


def _read_ipv6_owner(owner_path):
    try:
        with open(owner_path, encoding="utf-8") as stream:
            data = json.load(stream)
        return data.get("owner") if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write_ipv6_owner(owner_path, owner):
    try:
        if owner is None:
            if os.path.exists(owner_path):
                os.unlink(owner_path)
        else:
            _write_wifi_json(owner_path, {"owner": owner, "pid": os.getpid()})
    except OSError:
        pass


class WirelessIPv6Bridge:
    """Apply the shared IPv6/NAT66 manager for a wireless-only uplink.

    Wired PPP sessions remain the preferred owner.  When they are active this
    bridge only reports that ownership and avoids tearing down rules that
    the wired daemon already took over.
    """
    def __init__(self, config, runtime_dir, pppoe_status="/var/run/srunfusion/status.json", clock=time.monotonic):
        from srunfusion_core import load_config
        from srunfusion_ipv6 import IPv6Manager

        self.config = config
        self.runtime_dir = os.path.join(runtime_dir, "ipv6")
        self.pppoe_status = pppoe_status
        self.owner_path = os.path.join(os.path.dirname(os.path.abspath(pppoe_status)), "ipv6-owner.json")
        self.clock = clock
        pppoe = load_config(PPPOE_CONFIG, missing_ok=True)
        ipv6 = dict(pppoe.get("ipv6") or {})
        if not ipv6:
            ipv6 = {"mode": "auto", "configure_lan": True}
        self.manager = IPv6Manager({"ipv6": ipv6}, self.runtime_dir)
        self.active = False
        self._last_signature = None
        self._last_apply_at = 0.0
        self._last_result = None

    def _release_wireless_only(self):
        if not self.active:
            return
        if _read_ipv6_owner(self.owner_path) == "wired":
            try:
                self.manager.stop_upstream("wireless")
            except OSError:
                pass
        else:
            self.manager.cleanup()
            if _read_ipv6_owner(self.owner_path) == "wireless":
                _write_ipv6_owner(self.owner_path, None)
        self.active = False
        self._last_signature = None
        self._last_result = None

    def update(self, status):
        if _wired_ipv6_service_active(self.pppoe_status):
            self._release_wireless_only()
            return {"state": "owned_by_wired", "mode": "wired"}

        if not isinstance(status, dict) or status.get("state") != "online":
            self._release_wireless_only()
            return {"state": "waiting_wireless", "mode": "wireless"}

        if status.get("ipv6_state") != "ready":
            self._release_wireless_only()
            return {"state": "waiting_ipv6", "mode": "wireless"}

        session = {
            "id": "wireless",
            "interface": status.get("interface") or "",
            "ipv6": status.get("ipv6") or "",
            "ipv6_gateway": status.get("ipv6_gateway") or "",
            "ipv6_enabled": True,
            "up": True,
        }
        if not session["interface"]:
            return {"state": "waiting_interface", "mode": "wireless"}
        pd_token = self.manager.pd_token([session]) if hasattr(self.manager, "pd_token") else None
        signature = (session["interface"], session["ipv6"], session["ipv6_gateway"], pd_token)
        now = self.clock()
        needs_retry = (
            self._last_result is not None
            and self._last_result.get("state") != "applied"
            and now - self._last_apply_at >= 10.0
        )
        if signature == self._last_signature and self._last_result is not None and not needs_retry:
            result = self._last_result
        else:
            _write_ipv6_owner(self.owner_path, "wireless")
            result = self.manager.apply([session])
            self._last_signature = signature
            self._last_apply_at = now
            self._last_result = result
        self.active = result.get("state") in ("applied", "partial")
        plan = result.get("plan") or {}
        return {
            "state": result.get("state", "pending"),
            "mode": plan.get("effective_mode") or plan.get("mode", "auto"),
            "errors": result.get("errors", []),
        }

    def stop(self):
        self._release_wireless_only()


def load_wifi_config(path, missing_ok=False):
    try:
        with open(path, encoding='utf-8') as stream:
            data = json.load(stream)
    except FileNotFoundError:
        if missing_ok:
            return {}
        raise ValueError('请先执行 wifi-config 配置无线接入') from None
    except (ValueError, UnicodeError):
        raise ValueError('无线配置格式错误') from None
    return normalize_wifi_config(data)


def normalize_wifi_config(data):
    if not isinstance(data, dict):
        raise ValueError('无线配置应为 JSON 对象')
    config = {}
    for key, default in {
        'interface': '', 'network': '', 'ssid': 'NCHU_Wireless', 'preferred_bssid': '',
        'preferred_channel': '',
        'runtime_dir': '/var/run/srunfusion-wifi',
        'portal_url': 'http://10.1.88.4', 'ac_id': 'auto', 'username': '', 'password': '',
        'credential_source': 'independent', 'credential_profile': '',
        'connection_mode': 'wifi',
        # IPv6 is observed from the selected netifd interface.  NAT66
        # policy remains owned by the shared IPv6 manager.
        'ipv6_enabled': True,
        'reconnect_enabled': True,
        'channel_strict': False,
        'allow_shared_radio': False,
        'resource_url': 'http://web.nchu.edu.cn/', 'resource_marker': '',
        'reconnect_delay': _DEFAULT_RECONNECT_DELAY,
        'failure_cooldown': _DEFAULT_FAILURE_COOLDOWN,
        'dhcp_timeout': _DEFAULT_DHCP_TIMEOUT,
    }.items():
        value = data.get(key, default)
        if key in ('reconnect_enabled', 'ipv6_enabled', 'channel_strict', 'allow_shared_radio'):
            if not isinstance(value, bool):
                raise ValueError('无线布尔配置格式错误: ' + key)
            config[key] = value
            continue
        if key in {'reconnect_delay', 'failure_cooldown', 'dhcp_timeout'}:
            try:
                value = float(value)
            except (TypeError, ValueError):
                raise ValueError('无线重连参数格式错误') from None
            if not 0.0 < value <= 3600.0:
                raise ValueError('无线重连参数超出范围') from None
            config[key] = value
            continue
        if not isinstance(value, str) or '\0' in value or len(value) > 1024:
            raise ValueError('无效的无线配置字段 ' + key)
        config[key] = value
    interface, network, ssid = config['interface'], config['network'], config['ssid']
    if (not interface and not network) or (interface and not re.fullmatch(_INTERFACE, interface)):
        raise ValueError('请设置专用 STA 接口或 OpenWrt DHCP 逻辑接口')
    if network and not re.fullmatch(_NETWORK, network):
        raise ValueError('无效的 OpenWrt DHCP 逻辑接口名')
    if not ssid or len(ssid.encode('utf-8')) > 32 or any(ord(char) < 32 for char in ssid):
        raise ValueError('无线 SSID 应为 1 至 32 字节')
    preferred = config['preferred_bssid']
    if preferred and not normalize_bssid(preferred):
        raise ValueError('无效的首选 BSSID')
    channels, _ = parse_preferred_channels(config.get('preferred_channel', ''))
    config['preferred_channel'] = ','.join(str(ch) for ch in channels) if channels else ''
    runtime_dir = config['runtime_dir']
    absolute_runtime = runtime_dir.startswith('/') or os.path.isabs(runtime_dir)
    path_parts = re.split(r'[/\\]', runtime_dir)
    if (not absolute_runtime or any(ord(char) < 32 for char in runtime_dir)
            or any(part in ('.', '..') for part in path_parts)):
        raise ValueError('无线运行目录必须是绝对路径')
    if not _valid_url(config['portal_url'], origin=True):
        raise ValueError('请填写 HTTP 或 HTTPS Portal 源地址')
    if not re.fullmatch(r'auto|[0-9]{1,5}', config['ac_id']):
        raise ValueError('AC ID 应为 auto 或数字')
    source = config['credential_source']
    profile = config['credential_profile']
    if config['connection_mode'] not in ('wifi', 'pppoe'):
        raise ValueError('无线接入方式无效')
    if source not in ('independent', 'pppoe_profile'):
        raise ValueError('无线认证账号来源无效')
    if source == 'pppoe_profile':
        if not re.fullmatch(r'[a-zA-Z0-9_]{1,10}', profile):
            raise ValueError('请指定有效的有线账号配置')
    elif not config['username'].strip() or not config['password']:
        raise ValueError('请填写无线认证账号和密码')
    if config['resource_url'] and not _valid_url(config['resource_url']):
        raise ValueError('请填写有效的校园资源 HTTP 或 HTTPS 地址')
    return config


def _write_private_file(path, text, encoding='utf-8'):
    directory = os.path.dirname(path) or '.'
    os.makedirs(directory, mode=0o700, exist_ok=True)
    with NamedTemporaryFile(mode='w', encoding=encoding, dir=directory, delete=False) as stream:
        temporary = stream.name
        try:
            stream.write(text)
            stream.close()
            os.replace(temporary, path)
        finally:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass


def _write_wifi_json(path, data):
    _write_private_file(path, json.dumps(data, ensure_ascii=False, indent=2) + '\n')


def probe_wifi_capabilities(run=None):
    """Probe physical radios and wireless interfaces supported channels via iw."""
    if run is None:
        run = _system_command
    radios = {}
    interfaces = {}
    try:
        dev_out = run(['iw', 'dev'])
    except StationError:
        return {'radios': radios, 'interfaces': interfaces}
    current_phy = ''
    current_iface = ''
    for raw in dev_out.splitlines():
        line = raw.strip()
        if line.startswith('phy#'):
            current_phy = 'phy' + line[4:].strip()
            radios.setdefault(current_phy, {
                'phy': current_phy,
                'interfaces': [],
                'bands': [],
                'channels': [],
                'frequencies': [],
                'channel_list': [],
            })
            current_iface = ''
        elif line.startswith('Interface ') and current_phy:
            current_iface = line.split(None, 1)[1].strip()
            iface_info = {'name': current_iface, 'phy': current_phy, 'type': '', 'ssid': ''}
            radios[current_phy]['interfaces'].append(iface_info)
            interfaces[current_iface] = iface_info
        elif current_iface:
            if line.startswith('type '):
                interfaces[current_iface]['type'] = line.split(None, 1)[1].strip()
            elif line.startswith('ssid '):
                interfaces[current_iface]['ssid'] = line.split(None, 1)[1].strip()
    for phy_name, radio in radios.items():
        try:
            info_out = run(['iw', 'phy', phy_name, 'info'])
        except StationError:
            info_out = ''
        rows = parse_iw_phy_channels(info_out)
        radio['channel_list'] = rows
        radio['channels'] = [item['channel'] for item in rows]
        radio['frequencies'] = [item['freq'] for item in rows]
        bands = []
        for item in rows:
            if item['band'] not in bands:
                bands.append(item['band'])
        radio['bands'] = bands
    for iface_info in interfaces.values():
        radio = radios.get(iface_info['phy'], {})
        iface_info['bands'] = list(radio.get('bands', []))
        iface_info['channels'] = list(radio.get('channels', []))
        iface_info['frequencies'] = list(radio.get('frequencies', []))
        iface_info['channel_list'] = list(radio.get('channel_list', []))
    return {'radios': radios, 'interfaces': interfaces}


def _band_rank(band):
    text = str(band or '').strip().lower()
    if text in ('2.4 ghz', '2.4g', '2g', '11g', '11ng', '11axg'):
        return 0
    if text in ('5 ghz', '5g', '11a', '11na', '11ac', '11axa'):
        return 1
    if text in ('6 ghz', '6g'):
        return 2
    return 3


def probe_ssid_visibility(interfaces, ssid='NCHU_Wireless', run=None):
    """Non-disruptively check cached link/scan visibility of target SSID per interface."""
    if run is None:
        run = _system_command
    results = {}
    for raw_name in interfaces or ():
        ifname = str(raw_name or '').strip()
        if not ifname or not re.fullmatch(_INTERFACE, ifname):
            continue
        best_signal = None
        can_scan = False
        scanned = False
        try:
            link_out = run(['iw', 'dev', ifname, 'link'])
            link = parse_iw_link(link_out)
            if link and link.get('ssid') == ssid:
                can_scan = True
                scanned = True
                if link.get('signal_dbm') is not None:
                    best_signal = link['signal_dbm']
        except StationError:
            pass
        for ctrl_dir in ('/var/run/wpa_supplicant-' + ifname, '/var/run/wpa_supplicant/' + ifname):
            try:
                scan_out = run(['wpa_cli', '-p', ctrl_dir, '-i', ifname, 'scan_results'])
            except StationError:
                continue
            lines = scan_out.splitlines()[1:]
            if lines:
                scanned = True
            for line in lines:
                parts = line.split('\t', 4)
                if len(parts) == 5 and parts[4] == ssid:
                    can_scan = True
                    try:
                        sig = float(parts[2])
                        if best_signal is None or sig > best_signal:
                            best_signal = sig
                    except ValueError:
                        pass
            break
        try:
            dump_out = run(['iw', 'dev', ifname, 'scan', 'dump'])
        except StationError:
            dump_out = ''
        if dump_out:
            cur_sig = None
            cur_ssid = None
            for line in dump_out.splitlines():
                stripped = line.strip()
                if line.startswith('BSS '):
                    if cur_ssid == ssid:
                        can_scan = True
                        if cur_sig is not None and (best_signal is None or cur_sig > best_signal):
                            best_signal = cur_sig
                    cur_sig = None
                    cur_ssid = None
                elif stripped.startswith('signal:'):
                    m = re.search(r'(-?[0-9]+(?:\.[0-9]+)?)\s*dBm', stripped)
                    if m:
                        cur_sig = float(m.group(1))
                elif stripped.startswith('SSID:'):
                    scanned = True
                    cur_ssid = stripped[5:].strip()
            if cur_ssid == ssid:
                can_scan = True
                if cur_sig is not None and (best_signal is None or cur_sig > best_signal):
                    best_signal = cur_sig
        results[ifname] = {
            'can_scan_ssid': can_scan,
            'signal_dbm': best_signal,
            'scanned': scanned,
        }
    return results


def select_default_wifi_interface(candidates, ssid='NCHU_Wireless'):
    """Select the best default Wi-Fi interface: scannable SSID first, then 2.4 GHz."""
    rows = [dict(item) for item in (candidates or ()) if isinstance(item, dict) and item.get('name')]
    if not rows:
        return None

    def key(item):
        bands = item.get('bands') or []
        band = item.get('band') or (bands[0] if bands else '')
        if not band and item.get('channels'):
            first_ch = item['channels'][0]
            band = '2.4 GHz' if first_ch <= 14 else ('5 GHz' if first_ch < 200 else '6 GHz')
        can_scan = bool(item.get('can_scan_ssid'))
        if not can_scan and ssid and item.get('ssid') == ssid and item.get('runtime'):
            can_scan = True
        conflicts = bool(item.get('conflicts'))
        dhcp_bound = bool(item.get('network')) and item.get('proto', 'dhcp') == 'dhcp'
        sig = item.get('signal_dbm')
        sig_val = float(sig) if sig is not None else -999.0
        return (
            0 if can_scan else 1,
            _band_rank(band),
            1 if conflicts else 0,
            0 if dhcp_bound else 1,
            -sig_val,
            0 if item.get('runtime') else 1,
            str(item.get('name', '')),
        )

    return min(rows, key=key)


def validate_wifi_channel_capability(config, caps=None):
    """Validate preferred_channel against probed radio hardware channels."""
    channels, _ = parse_preferred_channels(config.get('preferred_channel', ''))
    if not channels:
        return
    if caps is None:
        if os.name != 'posix':
            return
        caps = probe_wifi_capabilities()
    if not isinstance(caps, dict):
        return
    interfaces = caps.get('interfaces') or {}
    iface = config.get('interface', '')
    if iface and iface in interfaces and interfaces[iface].get('channels'):
        supported = interfaces[iface]['channels']
        unsupported = [str(ch) for ch in channels if ch not in supported]
        if unsupported:
            phy = interfaces[iface].get('phy', iface)
            raise ValueError(
                '接口 %s（%s）不支持指定信道 %s；当前支持信道：%s' % (
                    iface, phy, ','.join(unsupported), ','.join(str(c) for c in supported)
                )
            )


def save_wifi_settings(path, settings, probe=None, selector=None):
    settings = dict(settings)
    try:
        existing = load_wifi_config(path, missing_ok=True)
    except ValueError:
        existing = {}
    if existing:
        merged = dict(existing)
        merged.update(settings)
        settings = merged
    source = settings.get('credential_source') or existing.get(
        'credential_source', 'independent'
    )
    mode = settings.get('connection_mode') or existing.get(
        'connection_mode', 'wifi'
    )
    if mode not in ('wifi', 'pppoe'):
        raise ValueError('无线接入方式无效')
    settings['credential_source'] = source
    settings.setdefault('credential_profile', existing.get('credential_profile', ''))
    settings['connection_mode'] = mode
    if source == 'pppoe_profile':
        # Referenced credentials live in config.json. Never duplicate the
        # password into wifi.json when the user selects a PPPoE profile.
        settings['username'] = ''
        settings['password'] = ''
    elif settings.get('username') == '' or settings.get('password') == '':
        for key in ('username', 'password'):
            if settings.get(key) == '':
                settings[key] = existing.get(key, '')
    caps = None
    raw_iface = str(settings.get('interface') or '').strip()
    raw_network = str(settings.get('network') or '').strip()
    if raw_iface == 'auto' or (not raw_iface and not raw_network):
        target_ssid = str(settings.get('ssid') or 'NCHU_Wireless').strip() or 'NCHU_Wireless'
        chosen = selector() if selector is not None else None
        if chosen is None and os.name == 'posix':
            caps = probe() if probe is not None else probe_wifi_capabilities()
            ifaces = (caps or {}).get('interfaces') or {}
            managed = [info for info in ifaces.values() if info.get('type') == 'managed']
            vis = probe_ssid_visibility([item['name'] for item in managed], ssid=target_ssid)
            cands = []
            for item in managed:
                entry = dict(item)
                v = vis.get(item['name'], {})
                entry['can_scan_ssid'] = bool(v.get('can_scan_ssid'))
                entry['signal_dbm'] = v.get('signal_dbm')
                cands.append(entry)
            chosen = select_default_wifi_interface(cands, ssid=target_ssid)
        if isinstance(chosen, dict) and chosen.get('name'):
            settings['interface'] = str(chosen['name'])
            if not raw_network and chosen.get('network'):
                settings['network'] = str(chosen['network'])
        elif raw_iface == 'auto':
            settings['interface'] = ''
            if not raw_network:
                raise ValueError('当前未发现可用于校园认证的 Wi-Fi STA 接口，请先在「网络 → 无线」创建校园 STA 或手动填写接口名')
    normalized = normalize_wifi_config(settings)
    if normalized.get('preferred_channel'):
        if caps is None:
            caps = probe() if probe is not None else (probe_wifi_capabilities() if os.name == 'posix' else None)
        validate_wifi_channel_capability(normalized, caps)
    _write_wifi_json(path, normalized)


def save_wifi_credentials(path, settings):
    """Update only wireless credential ownership and values.

    The rest of wifi.json remains intact. Referenced PPPoE credentials are
    resolved at runtime and are never copied into the wireless file.
    """
    if not isinstance(settings, dict):
        raise ValueError('无线认证设置应为 JSON 对象')
    existing = load_wifi_config(path, missing_ok=False)
    merged = dict(existing)
    source = settings.get('credential_source', existing.get('credential_source', 'independent'))
    profile = settings.get('credential_profile', existing.get('credential_profile', ''))
    username = settings.get('username', '')
    password = settings.get('password', '')
    if not isinstance(source, str) or source not in ('independent', 'pppoe_profile'):
        raise ValueError('无线认证账号来源无效')
    if not isinstance(profile, str) or '\x00' in profile or len(profile) > 1024:
        raise ValueError('无线引用的有线账号配置无效')
    if not isinstance(username, str) or '\x00' in username or len(username) > 1024:
        raise ValueError('无线认证账号格式无效')
    if not isinstance(password, str) or '\x00' in password or len(password) > 1024:
        raise ValueError('无线认证密码格式无效')
    merged['credential_source'] = source
    merged['credential_profile'] = profile
    merged['connection_mode'] = 'wifi'
    if source == 'pppoe_profile':
        merged['username'] = ''
        merged['password'] = ''
    else:
        if username:
            merged['username'] = username
        if password:
            merged['password'] = password
    _write_wifi_json(path, normalize_wifi_config(merged))


def resolve_wifi_credentials(config, pppoe_path=PPPOE_CONFIG):
    """Resolve a wireless credential reference without writing secrets back."""
    if config.get('credential_source', 'independent') != 'pppoe_profile':
        return dict(config)
    profile_id = config.get('credential_profile', '')
    try:
        from srunfusion_core import load_config
        pppoe = load_config(pppoe_path, missing_ok=True)
    except (OSError, ValueError):
        raise ValueError('无法读取无线引用的有线账号配置') from None
    profile = next((item for item in pppoe.get('profiles', [])
                    if item.get('id') == profile_id), None)
    if profile is None:
        raise ValueError('无线引用的有线账号配置不存在')
    if not profile.get('enabled', True):
        raise ValueError('无线引用的有线账号配置未启用')
    username, password = profile.get('username'), profile.get('password')
    if not isinstance(username, str) or not username.strip() or not isinstance(password, str) or not password:
        raise ValueError('无线引用的有线账号凭据不完整')
    resolved = dict(config)
    resolved['username'] = username
    resolved['password'] = password
    return resolved


def load_wifi_runtime_config(path, pppoe_path=PPPOE_CONFIG):
    """Load wireless settings and resolve a referenced PPPoE profile."""
    return resolve_wifi_credentials(load_wifi_config(path), pppoe_path)


def configure_wifi(path):
    existing = load_wifi_config(path, missing_ok=True)
    config = {}
    for key, label, default in (
        ('network', 'OpenWrt DHCP 逻辑接口，普通 Linux 留空', ''),
        ('interface', '专用 STA 设备名，OpenWrt 可留空自动识别', ''),
        ('ssid', '校园 Wi-Fi SSID', 'NCHU_Wireless'),
        ('preferred_bssid', '首选 BSSID，可留空', ''),
        ('runtime_dir', '普通 Linux 运行目录', '/var/run/srunfusion-wifi'),
        ('portal_url', 'Portal 源地址', 'http://10.1.88.4'),
        ('ac_id', 'AC ID', 'auto'),
        ('resource_url', '校园资源探测地址，可留空', ''),
        ('resource_marker', '校园资源页面应包含的文字，可留空', ''),
        ('reconnect_delay', '断线后重连间隔（秒）', str(_DEFAULT_RECONNECT_DELAY)),
        ('failure_cooldown', '失败 BSSID 冷却时间（秒）', str(_DEFAULT_FAILURE_COOLDOWN)),
        ('dhcp_timeout', '关联后等待 DHCP（秒）', str(_DEFAULT_DHCP_TIMEOUT)),
    ):
        current = existing.get(key, default)
        entered = input(f'{label} [{current}]：')
        config[key] = '' if entered == '-' else entered or current
    config['credential_source'] = input(
        '认证账号来源（independent/pppoe_profile，回车保留原值）：'
    ).strip() or existing.get('credential_source', 'independent')
    config['credential_profile'] = input(
        '引用的有线账号 ID（引用模式必填，回车保留原值）：'
    ).strip() or existing.get('credential_profile', '')
    if config['credential_source'] == 'pppoe_profile':
        config['username'] = ''
        config['password'] = ''
    else:
        config['username'] = input('认证账号（独立模式，回车保留原值）：').strip() or existing.get('username', '')
        config['password'] = getpass('认证密码（独立模式，回车保留原值）：') or existing.get('password', '')
    if 'reconnect_enabled' in existing:
        config['reconnect_enabled'] = existing['reconnect_enabled']
    if 'ipv6_enabled' in existing:
        config['ipv6_enabled'] = existing['ipv6_enabled']
    _write_wifi_json(path, normalize_wifi_config(config))


class StationError(RuntimeError):
    """A safe status code from the local system."""


def _system_command(args):
    try:
        result = subprocess.run(args, capture_output=True, text=True, encoding='utf-8',
                                errors='replace', timeout=3)
    except FileNotFoundError:
        raise StationError('missing_' + args[0]) from None
    except (OSError, subprocess.TimeoutExpired):
        raise StationError('failed_' + args[0]) from None
    if result.returncode:
        raise StationError('failed_' + args[0])
    return result.stdout


def _prepare_wpa_client_socket(local_path, target_stat, euid=None, egid=None, chown=None, chmod=os.chmod):
    target_uid = getattr(target_stat, 'st_uid', None)
    target_gid = getattr(target_stat, 'st_gid', None)
    if euid is None:
        euid = os.geteuid() if hasattr(os, 'geteuid') else None
    if egid is None:
        egid = os.getegid() if hasattr(os, 'getegid') else None
    if chown is None:
        chown = getattr(os, 'chown', None)
    if (target_uid is not None and target_gid is not None
            and euid is not None and egid is not None
            and (target_uid != euid or target_gid != egid)):
        if callable(chown):
            try:
                chown(local_path, target_uid, target_gid)
                chmod(local_path, 0o600)
                return
            except OSError:
                pass
        chmod(local_path, 0o666)
        return
    chmod(local_path, 0o600)


def _wpa_ctrl_socket(ctrl_dir, iface, args):
    if not iface or not args or not hasattr(socket, 'AF_UNIX'):
        raise StationError('wpa_control_unavailable')
    if not ctrl_dir:
        sock_path = os.path.join('/var/run/wpa_supplicant', iface)
    else:
        try:
            st = os.stat(ctrl_dir)
            sock_path = ctrl_dir if stat.S_ISSOCK(st.st_mode) else os.path.join(ctrl_dir, iface)
        except OSError:
            sock_path = os.path.join(ctrl_dir, iface)
    try:
        target_stat = os.stat(sock_path)
        if not stat.S_ISSOCK(target_stat.st_mode):
            raise StationError('wpa_control_unavailable')
    except OSError:
        raise StationError('wpa_control_unavailable') from None
    local_path = os.path.join('/tmp', 'sf-wpa-%d-%s.sock' % (os.getpid(), secrets.token_hex(4)))
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        sock.settimeout(2.0)
        sock.bind(local_path)
        _prepare_wpa_client_socket(local_path, target_stat)
        sock.connect(sock_path)
        payload = ' '.join([args[0].upper()] + list(args[1:]))
        sock.sendall(payload.encode('utf-8'))
        data = sock.recv(16384)
        return data.decode('utf-8', 'replace').rstrip('\r\n')
    except OSError:
        raise StationError('wpa_control_unavailable') from None
    finally:
        sock.close()
        try:
            os.unlink(local_path)
        except OSError:
            pass


class LinuxStation:
    def __init__(self, config, run=_system_command, ifindex=socket.if_nametoindex,
                 pause=time.sleep, popen=subprocess.Popen, which=shutil.which,
                 monotonic=time.monotonic, dhcp_runtime=_DHCP_RUNTIME, *,
                 sys_class='/sys/class/net', wpa_ctrl=_wpa_ctrl_socket):
        self.config = config
        self.run = run
        self.wpa_ctrl = wpa_ctrl
        self.ifindex = ifindex
        self.pause = pause
        self.popen = popen
        self.which = which
        self.monotonic = monotonic
        self.interface = ''
        self.index = 0
        self.profile = ''
        self.control_dir = ''
        self.passive_control = False
        self.original_pin = ''
        self.pin = ''
        self.sticky_pin = ''
        self.dhcp_runtime = dhcp_runtime
        self.sys_class = sys_class
        self.dhcp_request = None
        self.runtime = None
        self.owned_supplicant = None
        self.external_supplicant = False
        self.ipv6_status = _ipv6_snapshot(None)
        self.owned_dhcp = None
        self.owned_dhcp_kind = ''
        self.original_link_up = None
        self.scan_started_at = None
        self.scan_baseline = None
        _, self.preferred_freqs = parse_preferred_channels(config.get('preferred_channel', ''))
        self.channel_strict = bool(config.get('channel_strict', False))

    def _linux_runtime(self):
        if self.runtime is None:
            root = self.config.get('runtime_dir', WIFI_RUNTIME)
            self.runtime = os.path.join(root, self.interface)
            os.makedirs(self.runtime, mode=0o700, exist_ok=True)
        return self.runtime

    def _link_was_up(self):
        output = self.run(['ip', 'link', 'show', 'dev', self.interface])
        return bool(re.search(r'<[^>]*\bUP\b[^>]*>', output))

    def _write_linux_supplicant_config(self):
        runtime = self._linux_runtime()
        control = os.path.join(runtime, 'ctrl')
        os.makedirs(control, mode=0o700, exist_ok=True)
        path = os.path.join(runtime, 'wpa_supplicant.conf')
        freqs = self.preferred_freqs if (self.channel_strict and self.preferred_freqs) else ()
        block = wpa_network_block(self.config['ssid'], frequencies=freqs)
        _write_private_file(
            path,
            'ctrl_interface=' + control + '\n'
            'update_config=0\n'
            'ap_scan=1\n' + block,
        )
        os.chmod(path, 0o600)
        return path, control

    def _start_linux_supplicant(self):
        if self.config['network'] or self.owned_supplicant is not None:
            return
        self._assert_dedicated(self.interface)
        self.original_link_up = self._link_was_up()
        if not self.original_link_up:
            self.run(['ip', 'link', 'set', 'dev', self.interface, 'up'])
        config, control = self._write_linux_supplicant_config()
        try:
            self.owned_supplicant = self.popen(
                ['wpa_supplicant', '-Dnl80211', '-i', self.interface, '-c', str(config)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            raise StationError('missing_wpa_supplicant') from None
        self.control_dir = str(control)
        deadline = self.monotonic() + 10
        while self.monotonic() < deadline:
            if self.owned_supplicant.poll() is not None:
                self._stop_linux_processes()
                raise StationError('wpa_supplicant_exited')
            if self._control_ready():
                return
            self.pause(.1)
        self._stop_linux_processes()
        raise StationError('wpa_control_timeout')

    def _dhcp_script(self):
        runtime = self._linux_runtime()
        script = os.path.join(runtime, 'udhcpc.script')
        lease = os.path.join(runtime, 'lease')
        default_script = '/usr/share/udhcpc/default.script'
        _write_private_file(
            script,
            '#!/bin/sh\n'
            'mask_to_prefix() {\n'
            '  case "$1" in\n'
            '    255.255.255.255) echo 32 ;; 255.255.255.254) echo 31 ;; 255.255.255.252) echo 30 ;;\n'
            '    255.255.255.248) echo 29 ;; 255.255.255.240) echo 28 ;; 255.255.255.224) echo 27 ;;\n'
            '    255.255.255.192) echo 26 ;; 255.255.255.128) echo 25 ;; 255.255.255.0) echo 24 ;;\n'
            '    255.255.254.0) echo 23 ;; 255.255.252.0) echo 22 ;; 255.255.248.0) echo 21 ;;\n'
            '    255.255.240.0) echo 20 ;; 255.255.224.0) echo 19 ;; 255.255.192.0) echo 18 ;;\n'
            '    255.255.128.0) echo 17 ;; 255.255.0.0) echo 16 ;; 255.254.0.0) echo 15 ;;\n'
            '    255.252.0.0) echo 14 ;; 255.248.0.0) echo 13 ;; 255.240.0.0) echo 12 ;;\n'
            '    255.224.0.0) echo 11 ;; 255.192.0.0) echo 10 ;; 255.128.0.0) echo 9 ;;\n'
            '    255.0.0.0) echo 8 ;; *) echo 24 ;;\n'
            '  esac\n'
            '}\n'
            'case "$1" in\n'
            '  deconfig)\n'
            '    ip -4 addr flush dev "$interface" scope global 2>/dev/null || true\n'
            '    rm -f ' + quote(lease) + '\n'
            '    ;;\n'
            '  bound|renew)\n'
            '    printf "%s\\n" "$ip" "$subnet" "$router" > ' + quote(lease) + '\n'
            '    other_default=$(ip -4 route show default 2>/dev/null | grep -v " dev $interface " | head -n 1)\n'
            '    if [ -n "$other_default" ] || [ ! -x "' + default_script + '" ]; then\n'
            '      prefix="${mask:-}"\n'
            '      case "$prefix" in ""|*[!0-9]*) prefix=$(mask_to_prefix "$subnet") ;; esac\n'
            '      ip -4 addr replace "$ip/$prefix" dev "$interface"\n'
            '      gw="${router%% *}"\n'
            '      if [ -n "$gw" ]; then\n'
            '        ip -4 route replace default via "$gw" dev "$interface" metric 600\n'
            '      fi\n'
            '    else\n'
            '      "' + default_script + '" "$@"\n'
            '    fi\n'
            '    ;;\n'
            'esac\n',
        )
        os.chmod(script, 0o700)
        return script

    def _start_linux_dhcp(self):
        if self.config['network']:
            return
        # An existing control socket normally belongs to NetworkManager,
        # iwd, or another system service.  Do not start a second DHCP client
        # against an interface that we do not own.
        if self.external_supplicant and self.owned_supplicant is None:
            return
        if self.owned_dhcp is not None and self.owned_dhcp.poll() is None:
            return
        self.owned_dhcp = None
        runtime = self._linux_runtime()
        pid_path = os.path.join(runtime, 'dhcp.pid')
        lease_path = os.path.join(runtime, 'dhclient.leases')
        if self.which('dhclient'):
            command = ['dhclient', '-4', '-d', '-pf', str(pid_path),
                       '-lf', str(lease_path), self.interface]
            kind = 'dhclient'
        elif self.which('udhcpc'):
            command = ['udhcpc', '-f', '-i', self.interface,
                       '-p', str(pid_path), '-s', str(self._dhcp_script())]
            kind = 'udhcpc'
        else:
            raise StationError('missing_dhcp_client')
        try:
            self.owned_dhcp = self.popen(
                command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
        except FileNotFoundError:
            raise StationError('missing_' + kind) from None
        self.owned_dhcp_kind = kind

    def ensure_dhcp(self, interface, link):
        if self.config['network']:
            return False
        if interface != self.interface or not link or not link.get('bssid'):
            raise StationError('dedicated_dhcp_interface_changed')
        self._assert_dedicated(interface)
        self._start_linux_dhcp()
        return True

    def _stop_owned_dhcp(self):
        process = self.owned_dhcp
        kind = self.owned_dhcp_kind
        owned = process is not None or bool(kind)
        self.owned_dhcp = None
        self.owned_dhcp_kind = ''
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if self.interface and kind == 'dhclient':
            try:
                self.run(['dhclient', '-r', '-pf',
                          os.path.join(self._linux_runtime(), 'dhcp.pid'), self.interface])
            except StationError:
                pass
        if self.interface and owned:
            try:
                self.run(['ip', '-4', 'addr', 'flush', 'dev', self.interface, 'scope', 'global'])
                return True
            except StationError:
                pass
        return False

    def _stop_linux_processes(self):
        if self.config['network']:
            return
        self._stop_owned_dhcp()
        process = self.owned_supplicant
        self.owned_supplicant = None
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        if self.original_link_up is False and self.interface:
            try:
                self.run(['ip', 'link', 'set', 'dev', self.interface, 'down'])
            except StationError:
                pass
        self.original_link_up = None
        self.external_supplicant = False
        self.scan_started_at = None
        self.scan_baseline = None
        if self.runtime is not None:
            for name in ('wpa_supplicant.conf', 'udhcpc.script', 'lease',
                         'dhclient.leases', 'dhcp.pid'):
                try:
                    os.unlink(os.path.join(self.runtime, name))
                except FileNotFoundError:
                    pass
            try:
                os.rmdir(os.path.join(self.runtime, 'ctrl'))
            except OSError:
                pass
            try:
                os.rmdir(self.runtime)
            except OSError:
                pass
        self.runtime = None

    def _ubus(self, object_name):
        try:
            result = json.loads(self.run(['ubus', 'call', object_name, 'status']))
            if not isinstance(result, dict):
                raise ValueError
            return result
        except (StationError, ValueError):
            raise StationError('openwrt_network_unavailable') from None

    def _uci_wireless_matches(self, name, net):
        try:
            raw = self.run(['uci', 'show', 'wireless'])
        except StationError:
            return []
        sections = {}
        order = []
        for line in raw.splitlines():
            line = line.strip()
            if not line or '=' not in line:
                continue
            key, value = line.split('=', 1)
            parts = key.split('.')
            if len(parts) < 2 or parts[0] != 'wireless':
                continue
            sec = parts[1]
            if sec not in sections:
                sections[sec] = {'_type': '', '_opts': {}}
                order.append(sec)
            val = value.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
                val = val[1:-1]
            if len(parts) == 2:
                sections[sec]['_type'] = val
            else:
                sections[sec]['_opts'][parts[2]] = val
        matches = []
        for sec in order:
            entry = sections[sec]
            if entry['_type'] != 'wifi-iface':
                continue
            opts = entry['_opts']
            if opts.get('disabled') == '1':
                continue
            raw_nets = opts.get('network', '')
            networks = [tok.strip('\'"') for tok in raw_nets.split() if tok.strip('\'"')]
            if name in networks:
                if (opts.get('mode') not in ('sta', 'station')
                        or opts.get('ssid') != self.config['ssid']
                        or networks != [name]):
                    raise StationError('openwrt_station_mismatch')
                candidate = opts.get('ifname') or net.get('l3_device') or net.get('device') or ''
                matches.append(candidate)
        return matches

    def _managed_device(self):
        name = self.config['network']
        if not name:
            return self.config['interface'], None
        net = self._ubus('network.interface.' + name)
        if net.get('proto') != 'dhcp':
            raise StationError('openwrt_network_not_dhcp')
        radios = self._ubus('network.wireless')
        matches = []
        if not radios:
            matches = self._uci_wireless_matches(name, net)
        else:
            for radio in radios.values():
                for item in radio.get('interfaces', []):
                    config = item.get('config', {})
                    networks = config.get('network', [])
                    if isinstance(networks, str):
                        networks = networks.split()
                    if name in networks:
                        if (config.get('mode') != 'sta' or config.get('ssid') != self.config['ssid']
                                or networks != [name]):
                            raise StationError('openwrt_station_mismatch')
                        matches.append(item.get('ifname', ''))
        if len(matches) != 1 or not re.fullmatch(_INTERFACE, matches[0] or ''):
            raise StationError('openwrt_station_unavailable')
        interface = matches[0]
        if self.config['interface'] and self.config['interface'] != interface:
            raise StationError('openwrt_station_mismatch')
        return interface, net

    def _assert_dedicated(self, interface):
        current_phy = []
        for line in self.run(['iw', 'dev']).splitlines():
            if line.startswith('phy#'):
                if interface in current_phy:
                    break
                current_phy = []
            elif line.strip().startswith('Interface '):
                current_phy.append(line.split(maxsplit=1)[1])
        if interface not in current_phy:
            raise StationError('station_interface_unavailable')
        if not self.config.get('allow_shared_radio', False) and current_phy != [interface]:
            siblings = [name for name in current_phy if name != interface]
            if len(siblings) != 1 or not self._is_qsdk_parent(interface, siblings[0]):
                raise StationError('radio_shared_with_other_interface')
        info = self.run(['iw', 'dev', interface, 'info'])
        if not re.search(r'^\s*type managed\s*$', info, re.M):
            raise StationError('station_interface_not_managed')

    def _is_qsdk_parent(self, interface, candidate):
        # QSDK lists its physical radio as an AP interface alongside the STA VAP.
        if not re.fullmatch(_INTERFACE, candidate):
            return False
        parent_dir = os.path.join(self.sys_class, candidate)
        try:
            with open(os.path.join(self.sys_class, interface, 'parent'), encoding='ascii') as stream:
                if stream.read().strip() != candidate:
                    return False
            with open(os.path.join(parent_dir, 'type'), encoding='ascii') as stream:
                if stream.read().strip() != _ARPHRD_IEEE80211:
                    return False
            return not os.path.lexists(os.path.join(parent_dir, 'parent'))
        except (OSError, UnicodeError):
            return False

    def _wpa(self, *args):
        if self.wpa_ctrl is not None:
            try:
                return self.wpa_ctrl(self.control_dir, self.interface, list(args)).rstrip('\r\n')
            except StationError:
                pass
        command = ['wpa_cli', '-i', self.interface]
        if self.control_dir:
            command.extend(('-p', self.control_dir))
        return self.run(command + list(args)).rstrip('\r\n')

    def _find_control(self):
        hyphen_directory = '/var/run/wpa_supplicant-' + self.interface
        nested_directory = '/var/run/wpa_supplicant/' + self.interface
        default_directory = '/var/run/wpa_supplicant'
        owned_ctrl = os.path.join(self.runtime, 'ctrl') if self.owned_supplicant is not None and self.runtime else None
        if self.config['network']:
            candidates = (nested_directory, default_directory, hyphen_directory, '')
        elif owned_ctrl:
            candidates = (owned_ctrl, '', default_directory, nested_directory, hyphen_directory)
        else:
            candidates = ('', default_directory, nested_directory, hyphen_directory)
        previous = self.control_dir
        missing_error = None
        for candidate in candidates:
            self.control_dir = candidate
            try:
                if self._control_ready():
                    return
            except StationError as error:
                missing_error = error
        self.control_dir = previous
        if missing_error is not None:
            raise missing_error
        raise StationError('wpa_control_unavailable')

    def _control_ready(self):
        try:
            return self._wpa('ping') == 'PONG'
        except StationError as error:
            if str(error) == 'missing_wpa_cli':
                raise
            return False

    def _select(self, interface, index):
        self.restore_pin()
        self._assert_dedicated(interface)
        self.interface, self.index = interface, index
        self.scan_started_at = None
        self.scan_baseline = None
        self.external_supplicant = False
        self.passive_control = False
        try:
            self._find_control()
            if not self.config['network']:
                self.external_supplicant = True
        except StationError as error:
            if self.config['network'] and str(error) in ('wpa_control_unavailable', 'missing_wpa_cli'):
                self.passive_control = True
                self.profile = 'passive'
                self.original_pin = self.pin = self.sticky_pin = ''
                return
            if self.config['network'] or str(error) != 'wpa_control_unavailable':
                raise
            self._start_linux_supplicant()
        self.profile, self.original_pin = self._profile_state()
        self.pin = self.original_pin
        self.sticky_pin = self.original_pin

    def _profile_state(self):
        rows = [line.split('\t') for line in self._wpa('list_networks').splitlines()[1:]]
        matching = [
            row for row in rows
            if len(row) >= 4 and row[0].isdigit()
            and row[1] == self.config['ssid']
            and '[DISABLED]' not in row[3]
        ]
        current = [row for row in matching if '[CURRENT]' in row[3]]
        if len(current) == 1:
            row = current[0]
        elif len(matching) == 1:
            row = matching[0]
        else:
            raise StationError('station_requires_one_enabled_ssid')
        return row[0], normalize_bssid(row[2])

    def _verify_profile(self):
        if self.passive_control:
            try:
                self._find_control()
                profile, pin = self._profile_state()
                self.passive_control = False
                self.profile = profile
                self.original_pin = self.pin = self.sticky_pin = pin
            except StationError:
                pass
            return
        profile, pin = self._profile_state()
        if profile != self.profile:
            self.profile = ''
            raise StationError('station_profile_changed')
        if self.pin != pin:
            # netifd can reload the profile and clear the runtime BSSID pin.
            # Keep the AP selected by this service instead of accepting a
            # wildcard profile that lets wpa_supplicant roam again.
            if self.sticky_pin:
                if self._wpa('bssid', self.profile, self.sticky_pin) != 'OK':
                    raise StationError('bssid_pin_failed')
                self.pin = self.sticky_pin
            else:
                self.pin = pin

    def snapshot(self):
        interface, net = self._managed_device()
        try:
            index = self.ifindex(interface)
        except OSError:
            raise StationError('station_interface_unavailable') from None
        if (interface, index) != (self.interface, self.index) or not self.profile:
            self._select(interface, index)
        else:
            self._verify_profile()
        observed = self.run(['iw', 'dev', interface, 'link'])
        link = parse_iw_link(observed)
        if not link and 'Not connected.' not in observed:
            raise StationError('association_observation_pending')
        if not link or link.get('ssid') != self.config['ssid']:
            return interface, None, {}
        if not self.passive_control:
            try:
                status = self._wpa('status')
            except StationError:
                try:
                    self._find_control()
                    status = self._wpa('status')
                except StationError as error:
                    if self.config['network'] and str(error) in ('wpa_control_unavailable', 'missing_wpa_cli'):
                        self.passive_control = True
                        self.profile = 'passive'
                    else:
                        raise
            if not self.passive_control:
                supplicant = dict(line.split('=', 1) for line in status.splitlines() if '=' in line)
                if supplicant.get('id', self.profile) != self.profile:
                    # An external reload may have reassigned the profile number.
                    self._select(interface, index)
                if not self.passive_control and (supplicant.get('wpa_state') != 'COMPLETED' or supplicant.get('id') != self.profile
                        or normalize_bssid(supplicant.get('bssid')) != link['bssid']):
                    raise StationError('association_observation_pending')
        link.update(interface=interface, ifindex=index)
        if net is not None:
            if not net.get('up') or net.get('l3_device') != interface:
                self.ipv6_status = _ipv6_snapshot(net) if self.config.get('ipv6_enabled', True) \
                    else _ipv6_snapshot(None)
                return interface, link, {}
            rows = net.get('ipv4-address', [])
            ipv4 = rows[0].get('address', '') if rows else ''
            gateway = next((route.get('nexthop', '') for route in net.get('route', [])
                            if route.get('target') == '0.0.0.0' and route.get('mask') == 0), '')
            self.ipv6_status = _ipv6_snapshot(net) if self.config.get('ipv6_enabled', True) \
                else _ipv6_snapshot(None)
        else:
            self.ensure_dhcp(interface, link)
            addresses = self.run(['ip', '-4', '-o', 'addr', 'show', 'dev', interface, 'scope', 'global', 'dynamic'])
            ip = re.search(r'\binet ([0-9.]+)/', addresses)
            if not ip and self.owned_dhcp_kind == 'udhcpc':
                addresses = self.run(['ip', '-4', '-o', 'addr', 'show', 'dev', interface, 'scope', 'global'])
                ip = re.search(r'\binet ([0-9.]+)/', addresses)
            routes = self.run(['ip', '-4', 'route', 'show', 'table', 'all', 'dev', interface])
            via = re.search(r'^default via ([0-9.]+)\b', routes, re.M)
            ipv4, gateway = ip.group(1) if ip else '', via.group(1) if via else ''
            if not self.config.get('ipv6_enabled', True):
                self.ipv6_status = _ipv6_snapshot(None)
            else:
                try:
                    ipv6_addresses = self.run([
                        'ip', '-6', '-o', 'addr', 'show', 'dev', interface, 'scope', 'global'
                    ])
                    ipv6_routes = self.run([
                        'ip', '-6', 'route', 'show', 'table', 'all', 'dev', interface
                    ])
                    address_rows = []
                    for row in ipv6_addresses.splitlines():
                        if 'tentative' in row or 'dadfailed' in row:
                            continue
                        match = re.search(r'\binet6\s+([0-9a-f:]+/\d+)', row, re.I)
                        if match:
                            address_rows.append(match.group(1))
                    default_route = False
                    ipv6_gateway = ''
                    for row in ipv6_routes.splitlines():
                        if re.match(r'^\s*default(?:\s|$)', row, re.I):
                            default_route = True
                            gw_match = re.search(r'\bvia\s+([0-9a-f:]+)\b', row, re.I)
                            if gw_match:
                                ipv6_gateway = gw_match.group(1)
                            break
                    selected = next((row for row in address_rows
                                     if not row.lower().startswith('fe80:')), '')
                    self.ipv6_status = {
                        'ipv6': selected.split('/', 1)[0],
                        'ipv6_addresses': address_rows,
                        'ipv6_prefixes': [],
                        'ipv6_gateway': ipv6_gateway,
                        'ipv6_default_route': default_route,
                        'ipv6_state': 'ready' if selected and default_route
                        else ('address_only' if selected else 'unavailable'),
                    }
                except (StationError, AssertionError):
                    self.ipv6_status = _ipv6_snapshot(None)
        lease = {'ipv4': ipv4, 'gateway': gateway}
        return interface, link, lease if lease_ready(lease) else {}

    def candidates(self):
        self._verify_profile()
        if self.passive_control:
            return []
        items = []
        for line in self._wpa('scan_results').splitlines()[1:]:
            row = line.split('\t', 4)
            if len(row) != 5 or row[4] != self.config['ssid'] or not normalize_bssid(row[0]):
                continue
            try:
                frequency, signal_dbm = int(row[1]), int(row[2])
            except ValueError:
                continue
            if not self.original_pin or self.original_pin == normalize_bssid(row[0]):
                items.append({'bssid': normalize_bssid(row[0]), 'freq': frequency, 'signal_dbm': signal_dbm})
        return items

    def scan(self):
        self._verify_profile()
        if self.passive_control:
            return
        self._assert_dedicated(self.interface)
        try:
            self.scan_baseline = self._wpa('scan_results')
        except StationError:
            self.scan_baseline = None
        if self.channel_strict and self.preferred_freqs:
            result = self._wpa('scan', 'freq=' + ','.join(str(f) for f in self.preferred_freqs))
        else:
            result = self._wpa('scan')
        if result.startswith('FAIL') and result != 'FAIL-BUSY':
            raise StationError('scan_failed')
        self.scan_started_at = self.monotonic()

    def scan_ready(self):
        """Wait for a new scan result instead of immediately trusting old cache."""
        if self.scan_started_at is None:
            return True
        try:
            current = self._wpa('scan_results')
        except StationError:
            # A missing result is handled by the normal candidate retry path.
            return True
        if self.scan_baseline is None or current != self.scan_baseline:
            self.scan_started_at = None
            self.scan_baseline = None
            return True
        if self.monotonic() - self.scan_started_at >= _SCAN_MAX_WAIT:
            self.scan_started_at = None
            self.scan_baseline = None
            return True
        return False

    def pin_ap(self, bssid, reconnect=False, freq=None):
        self._verify_profile()
        if self.passive_control:
            return
        if self.original_pin and self.original_pin != bssid:
            raise StationError('station_has_fixed_bssid')
        # Do not enable or reconfigure any other wireless profile or network device.
        if self.pin != bssid or reconnect:
            self._assert_dedicated(self.interface)
        if self.pin != bssid:
            if self._wpa('bssid', self.profile, bssid) != 'OK':
                raise StationError('bssid_pin_failed')
            self.pin = bssid
            self.sticky_pin = bssid
        if reconnect and freq is not None:
            try:
                frequency = int(freq)
            except (TypeError, ValueError):
                raise StationError('scan_frequency_invalid') from None
            if frequency <= 0:
                raise StationError('scan_frequency_invalid')
            scan = self._wpa('scan', 'freq=' + str(frequency))
            if scan.startswith('FAIL') and scan != 'FAIL-BUSY':
                raise StationError('scan_failed')
            if scan == 'OK':
                for _ in range(8):
                    try:
                        status_text = self._wpa('status')
                    except StationError:
                        break
                    if 'wpa_state=SCANNING' not in status_text:
                        break
                    self.pause(0.25)
        if reconnect:
            try:
                status_text = self._wpa('status')
            except StationError:
                status_text = ''
            supplicant = dict(line.split('=', 1) for line in status_text.splitlines() if '=' in line)
            if (supplicant.get('wpa_state') == 'COMPLETED'
                    and normalize_bssid(supplicant.get('bssid')) == bssid):
                return
            if self._wpa('reassociate') != 'OK':
                raise StationError('reassociate_failed')

    def _record_dhcp_request(self, identity):
        nonce = os.urandom(12).hex()
        path = os.path.join(self.dhcp_runtime, self.config['network'] + '.request')
        interface, index, bssid = identity
        _write_private_file(path, f'{nonce} {interface} {index} {bssid}\n', encoding='ascii')
        return nonce

    def refresh_dhcp(self, interface, link):
        """Request a lease for this association without cycling netifd's device."""
        identity = interface, link['ifindex'], link['bssid']
        if not self.config['network']:
            if self.external_supplicant:
                return
            self._assert_dedicated(interface)
            cleared = self._stop_owned_dhcp()
            self._start_linux_dhcp()
            if cleared:
                # With the previous address removed, the dedicated client's next
                # dynamic address can only come from the new DHCP process.
                self.dhcp_request = identity, None
            return
        observed, net = self._managed_device()
        try:
            index = self.ifindex(interface)
        except OSError:
            raise StationError('dedicated_dhcp_interface_changed') from None
        actual = parse_iw_link(self.run(['iw', 'dev', interface, 'link']))
        if (not net or observed != interface or net.get('l3_device') != interface
                or net.get('device', interface) != interface or index != link['ifindex']
                or not actual or actual.get('ssid') != self.config['ssid']
                or actual.get('bssid') != link['bssid']):
            raise StationError('dedicated_dhcp_interface_changed')
        self._assert_dedicated(interface)
        try:
            nonce = self._record_dhcp_request(identity)
            self.dhcp_request = identity, nonce
        except OSError:
            raise StationError('dhcp_observation_unavailable') from None
        try:
            self.run(['ubus', 'call', 'network.interface.' + self.config['network'], 'renew'])
        except StationError:
            self.clear_dhcp_request()
            raise

    def dhcp_confirmed(self, interface, link, lease):
        identity = interface, link['ifindex'], link['bssid']
        if not self.dhcp_request or self.dhcp_request[0] != identity:
            return False
        _, nonce = self.dhcp_request
        if nonce is None:
            return True
        path = os.path.join(self.dhcp_runtime, self.config['network'] + '.lease')
        try:
            with open(path, encoding='ascii') as stream:
                fields = stream.read(256).split()
        except (OSError, UnicodeError):
            return False
        return fields == [nonce, interface, str(link['ifindex']), link['bssid'], lease['ipv4']]

    def clear_dhcp_request(self):
        request, self.dhcp_request = self.dhcp_request, None
        if request and request[1] is not None:
            for suffix in ('.request', '.lease'):
                try:
                    os.unlink(os.path.join(self.dhcp_runtime, self.config['network'] + suffix))
                except OSError:
                    pass  # A stale nonce cannot validate a later association.

    def restore_pin(self):
        if self.profile and self.pin != self.original_pin:
            try:
                if self.ifindex(self.interface) != self.index:
                    self.profile = ''
                    return
            except OSError:
                self.profile = ''
                return  # The system removed the old Wi-Fi interface.
            profile, pin = self._profile_state()
            if (profile, pin) == (self.profile, self.pin):
                original = self.original_pin or '00:00:00:00:00:00'
                if self._wpa('bssid', self.profile, original) != 'OK':
                    raise StationError('bssid_restore_failed')
                self.pin = self.original_pin
                self.sticky_pin = self.original_pin
        self.profile = ''

    def stop(self):
        """Restore the profile and clean only processes/files created by this station."""
        try:
            self.restore_pin()
        finally:
            self.clear_dhcp_request()
            self._stop_linux_processes()


class WirelessManager:
    def __init__(self, config, station=None, portal=None, clock=time.monotonic):
        self.config = config
        self.station = station or LinuxStation(config)
        self.portal = portal or PortalClient(config)
        self.clock = clock
        self.reconnect_delay = float(config.get('reconnect_delay', _DEFAULT_RECONNECT_DELAY))
        self.reconnect_enabled = bool(config.get('reconnect_enabled', True))
        self.failure_cooldown = float(config.get('failure_cooldown', _DEFAULT_FAILURE_COOLDOWN))
        self.dhcp_timeout = float(config.get('dhcp_timeout', _DEFAULT_DHCP_TIMEOUT))
        _, self.preferred_freqs = parse_preferred_channels(config.get('preferred_channel', ''))
        self.channel_strict = bool(config.get('channel_strict', False))
        self.session = None
        self.association = None
        self.association_started = 0
        self.association_generation = 0
        self.lease_deadline = 0
        self.last_lease = None
        self.lease_gap = False
        self.refresh_requested = False
        self.dhcp_error = ''
        self.pin_set = False
        self.pin_retry_at = 0
        self.pin_error = ''
        self.observation_failed_at = None
        self.previous_ap = None
        self.attempt = None
        self.scan_requested_at = None
        self.reconnect_at = 0
        self.portal_at = 0
        self.owned_login = None
        self.detail = 'starting'
        self.resource = 'waiting' if config.get('resource_url') else 'disabled'

    @staticmethod
    def _identity(interface, link, lease):
        if not link:
            return None
        return interface, link['ifindex'], link['bssid'], lease.get('ipv4'), lease.get('gateway')

    def _current(self, identity):
        try:
            return identity == self._identity(*self.station.snapshot())
        except StationError:
            return False

    def _request_scan(self, now):
        if self.scan_requested_at is not None:
            return True
        try:
            self.station.scan()
        except StationError as error:
            # A failed scan must still respect the fixed reconnect interval.
            # Without this guard each one-second poll retries immediately and
            # can hammer wpa_supplicant while the radio is unavailable.
            self.detail = str(error)
            self.reconnect_at = now + (self.session.reconnect_delay if self.session else self.reconnect_delay)
            return False
        self.scan_requested_at = now
        self.reconnect_at = now + (self.session.reconnect_delay if self.session else self.reconnect_delay)
        return True

    def _recover(self, now):
        session = self.session
        if not self.config.get('reconnect_enabled', True):
            self.detail = 'reconnect_disabled'
            return
        if not self.reconnect_enabled:
            self.detail = 'reconnect_disabled'
            return
        if self.attempt:
            bssid, deadline = self.attempt
            if now < deadline:
                self.detail = 'associating'
                return
            session.mark_attempt(bssid, now)
            self.attempt = None
            self.scan_requested_at = None
            self.reconnect_at = now + session.reconnect_delay
        self.detail = 'waiting_to_reconnect'
        if now < self.reconnect_at or not session.reconnect_due(now):
            return
        if self.scan_requested_at is None:
            if self._request_scan(now):
                self.detail = 'scanning_same_ssid'
            return
        scan_ready = getattr(self.station, 'scan_ready', None)
        if scan_ready is not None and not scan_ready():
            self.detail = 'scanning_same_ssid'
            self.reconnect_at = now + session.reconnect_delay
            return
        blocked = session.blocked_bssids(now)
        candidates = self.station.candidates()
        if self.previous_ap and self.previous_ap['bssid'] not in blocked:
            previous_bssid = self.previous_ap['bssid']
            previous_visible = next(
                (item for item in candidates if item.get('bssid') == previous_bssid),
                None,
            )
            if previous_visible:
                # Keep the sticky AP while it is still visible, but refresh its
                # frequency and signal from the latest scan (skip if out of preferred_freqs).
                refreshed = dict(self.previous_ap, **previous_visible)
                if not self.preferred_freqs or refreshed.get('freq') in self.preferred_freqs:
                    candidates = [refreshed]
        plan = session.reconnect_plan(candidates, now)
        if plan['action'] == 'scan':
            self.scan_requested_at = None
            if self._request_scan(now):
                self.detail = 'scanning_same_ssid'
        else:
            try:
                self.station.pin_ap(plan['bssid'], reconnect=True, freq=plan.get('freq'))
            except StationError:
                session.mark_attempt(plan['bssid'], now)
                self.scan_requested_at = None
                self.reconnect_at = now + session.reconnect_delay
                raise
            self.attempt = plan['bssid'], now + _ATTEMPT_TIMEOUT
            self.detail = 'associating'

    def _check_portal(self, link, identity):
        session = self.session
        generation = session.generation
        result = False
        try:
            result = self.portal.online(link)
            if not result:
                ac_id = self.portal.authenticate(link, lambda: self._current(identity))
                # Keep ownership separate from status, including a slow post-login status check.
                self.owned_login = (self.association_generation, identity, dict(link), ac_id)
                result = self.portal.online(link)
            self.detail = 'authenticated' if result else 'portal_pending'
        except PortalError as error:
            self.detail = str(error)
        retry_delay = 60 if self.detail in ('credentials_rejected', 'account_in_use') else 12
        self.portal_at = self.clock() + (30 if result else retry_delay)
        if not self._current(identity):
            session.observe_loss(self.clock(), 'link_changed')
            self.detail = 'link_changed'
            self.portal_at = 0
            if self.resource != 'disabled':
                self.resource = 'waiting'
            return
        session.observe_portal(generation, result, self.clock())
        if not result and self.resource != 'disabled':
            self.resource = 'waiting'
        elif self.config.get('resource_url'):
            try:
                reachable = self.portal.resource_ready(link)
                self.resource = 'reachable' if reachable else 'unreachable'
            except PortalError:
                self.resource = 'unreachable'
            if not self._current(identity):
                session.observe_loss(self.clock(), 'link_changed')
                self.resource = 'waiting'
                self.detail = 'link_changed'

    def _set_association(self, association, now):
        if self.association == association:
            return
        if self.association and not self.attempt and now - self.association_started < _HEALTHY:
            self.session.mark_attempt(self.association[2], now)
        self.station.clear_dhcp_request()
        self.association = association
        self.association_generation += 1
        self.association_started = now
        self.scan_requested_at = None
        if (association is None and self.session is not None
                and self.reconnect_enabled
                and self.config.get('reconnect_enabled', True)):
            self._request_scan(now)
        self.lease_deadline = now + self.dhcp_timeout
        self.lease_gap = self.refresh_requested = self.pin_set = False
        self.dhcp_error = self.pin_error = ''
        self.pin_retry_at = self.portal_at = 0
        if self.resource != 'disabled':
            self.resource = 'waiting'

    def _hold_ap(self, bssid, now):
        if self.pin_set or now < self.pin_retry_at:
            return
        try:
            self.station.pin_ap(bssid)
        except StationError as error:
            self.pin_retry_at = now + _HEALTHY
            self.pin_error = str(error)
        else:
            self.pin_set = True
            self.pin_error = ''

    def _fresh_lease(self, interface, link, lease):
        if not lease:
            self.lease_gap = True
            return lease
        hardware = interface, link['ifindex']
        address = hardware, lease['ipv4']
        generation = self.association_generation
        if self.last_lease and self.last_lease[0] != generation and self.last_lease[1] == address:
            if not self.lease_gap and not self.station.dhcp_confirmed(interface, link, lease):
                if not self.refresh_requested:
                    self.refresh_requested = True
                    try:
                        self.station.refresh_dhcp(interface, link)
                    except StationError as error:
                        self.dhcp_error = str(error)
                return {}
        self.station.clear_dhcp_request()
        self.last_lease = generation, address
        self.dhcp_error = ''
        return lease

    def poll(self):
        now = self.clock()
        try:
            interface, link, lease = self.station.snapshot()
        except StationError as error:
            if self.observation_failed_at is None:
                self.observation_failed_at = now
            if self.session and now - self.observation_failed_at >= self.reconnect_delay:
                self._set_association(None, now)
                self.session.observe_loss(self.observation_failed_at)
            self.detail = str(error)
            return self.status()
        if self.observation_failed_at is not None and self.session and self.session.state == 'online':
            self.detail = self.pin_error or 'authenticated'
        self.observation_failed_at = None
        if not self.session or self.session.interface != interface:
            self._set_association(None, now)
            self.session = WifiSession(
                self.config['ssid'], interface, self.config['preferred_bssid'],
                reconnect_delay=self.reconnect_delay,
                failure_cooldown=self.failure_cooldown,
                clock=self.clock,
                preferred_freqs=self.preferred_freqs,
                strict_freqs=self.channel_strict,
            )
            self.previous_ap = self.attempt = self.last_lease = None
            self.reconnect_at = 0
        session = self.session
        identity = self._identity(interface, link, lease)
        blocked = link and link['bssid'] in session.blocked_bssids(now)
        expected = not self.attempt or (link and link['bssid'] == self.attempt[0])
        self._set_association(identity[:3] if identity and not blocked and expected else None, now)
        if not self.association:
            session.observe_loss(now)
            try:
                self._recover(now)
            except StationError as error:
                self.detail = str(error)
            return self.status()
        if not lease:
            self.lease_gap = True
        if now - self.association_started < _SETTLE:
            self._hold_ap(link['bssid'], now)
            session.observe_link(link, now=now)
            self.detail = 'stabilizing_association'
            return self.status()
        self._hold_ap(link['bssid'], now)
        observed_lease = lease
        lease = self._fresh_lease(interface, link, lease)
        generation = session.generation
        if session.lease and not lease:
            self.lease_deadline = now + self.dhcp_timeout
        session.observe_link(link, lease, now)
        if session.generation != generation:
            self.portal_at = 0
            if self.resource != 'disabled':
                self.resource = 'waiting'
        self.previous_ap = link
        self.attempt = None
        if lease and now - self.association_started >= _HEALTHY:
            session.mark_success(link['bssid'])
        if not lease:
            self.detail = self.dhcp_error or ('awaiting_fresh_dhcp' if observed_lease else 'awaiting_dhcp')
            if now >= self.lease_deadline:
                self._set_association(None, now)
                session.cool_down(link['bssid'], now)
                session.observe_loss(now)
                self.reconnect_at = now + session.reconnect_delay
                self.detail = 'dhcp_timeout'
        elif now >= self.portal_at:
            self._check_portal(dict(link, **lease), identity)
        if session.state == 'online' and self.pin_error:
            self.detail = self.pin_error
        return self.status()

    def status(self):
        session = self.session
        ipv6 = getattr(self.station, 'ipv6_status', None) or _ipv6_snapshot(None)
        return dict({
            'state': session.state if session else 'waiting',
            'detail': self.detail,
            'interface': session.interface if session else self.config['interface'],
            'network': self.config['network'],
            'ssid': self.config['ssid'],
            'bssid': session.bssid if session and session.identity else '',
            'frequency': session.freq if session and session.identity else None,
            'signal_dbm': session.signal_dbm if session and session.identity else None,
            'ipv4': session.lease.get('ipv4', '') if session else '',
            'gateway': session.lease.get('gateway', '') if session else '',
            'resource': self.resource,
        }, ipv6=ipv6.get('ipv6', ''), ipv6_addresses=ipv6.get('ipv6_addresses', []),
           ipv6_prefixes=ipv6.get('ipv6_prefixes', []),
           ipv6_gateway=ipv6.get('ipv6_gateway', ''),
           ipv6_default_route=ipv6.get('ipv6_default_route', False),
           ipv6_state=ipv6.get('ipv6_state', 'unavailable'))

    def stop(self):
        self.detail = 'stopped'
        try:
            if self.owned_login:
                generation, identity, link, ac_id = self.owned_login
                if generation == self.association_generation and self._current(identity):
                    self.portal.logout(link, ac_id)
                else:
                    self.detail = 'link_changed_before_logout'
        except PortalError:
            self.detail = 'logout_unconfirmed'
        try:
            cleanup = getattr(self.station, 'stop', self.station.restore_pin)
            cleanup()
        except StationError:
            self.detail = 'bssid_restore_failed'
        return dict(self.status(), state='stopped', ipv4='', bssid='', signal_dbm=None,
                    frequency=None, gateway='', resource='disabled',
                    ipv6='', ipv6_addresses=[], ipv6_prefixes=[],
                    ipv6_gateway='', ipv6_default_route=False,
                    ipv6_state='unavailable')


def wireless_status(runtime=WIFI_RUNTIME):
    stopped = {'state': 'stopped', 'detail': 'stopped'}
    try:
        with open(os.path.join(runtime, 'status.json'), encoding='utf-8') as stream:
            status = json.load(stream)
    except (OSError, ValueError):
        return stopped
    if not isinstance(status, dict):
        return stopped
    if status.get('state') == 'stopped' or os.name != 'posix':
        return status
    import fcntl

    try:
        with open(os.path.join(runtime, 'manager.lock'), 'r') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
    except BlockingIOError:
        return status
    except OSError:
        return stopped
    return dict(stopped, detail='service_inactive')


def wireless_daemon(config_path, runtime=WIFI_RUNTIME):
    if os.name != 'posix' or not hasattr(socket, 'SO_BINDTODEVICE'):
        raise OSError('无线服务需要 Linux / OpenWrt')
    import fcntl

    config = load_wifi_runtime_config(config_path)
    os.makedirs(runtime, mode=0o700, exist_ok=True)
    status = os.path.join(runtime, 'status.json')
    with open(os.path.join(runtime, 'manager.lock'), 'a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise OSError('无线服务已经运行') from None
        stopping = Event()
        signal.signal(signal.SIGINT, lambda *_: stopping.set())
        signal.signal(signal.SIGTERM, lambda *_: stopping.set())
        manager = WirelessManager(config)
        ipv6_bridge = WirelessIPv6Bridge(config, runtime)
        def safe_ipv6_update(snapshot):
            try:
                return ipv6_bridge.update(snapshot)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                return {'state': 'error', 'mode': 'wireless', 'errors': [str(error)]}

        pid = os.getpid()
        previous = dict(manager.status(), ipv6_share=safe_ipv6_update(manager.status()))
        _write_wifi_json(status, dict(previous, pid=pid))
        try:
            while not stopping.is_set():
                current = manager.poll()
                current = dict(current, ipv6_share=safe_ipv6_update(current))
                if current != previous:
                    _write_wifi_json(status, dict(current, pid=pid))
                    previous = current
                stopping.wait(_POLL)
        finally:
            try:
                ipv6_bridge.stop()
            except Exception:
                pass
            _write_wifi_json(status, dict(manager.stop(), pid=pid))
