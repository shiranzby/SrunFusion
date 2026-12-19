"""Small, opt-in IPv6 distribution manager for SrunFusion.

The module is deliberately independent from the legacy Srun process.  It does
not kill odhcp6c, rewrite the LAN DHCP configuration, or remove existing NAT66
rules.  ``plan`` is side-effect free; ``apply`` only executes commands owned by
the ``SF_NAT6`` chain (and, for an explicitly selected PD, the requested
addresses/routes).
"""

import hashlib
import ipaddress
import json
import os
import re
import shlex
import signal
import stat
import subprocess
import sys
import time


CHAIN = "SF_NAT6"
FORWARD_CHAIN = "SF_FWD6"
MSS_CHAIN = "SF_MSS6"
IPV6_TABLE = "17160"
IPV6_LOCAL_RULE_PRIORITY = "10650"
IPV6_RULE_PRIORITY = "10660"
DEFAULT_ULA = "fd71:7171:1::/64"
MODES = {"off", "auto", "pd", "nat66"}


def _atomic_write_json(path, value):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    temporary = os.path.join(parent, ".srunfusion-ipv6-" + os.urandom(8).hex() + ".tmp")
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(value, stream, ensure_ascii=False)
            stream.flush()
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def record_pd_event(arguments, environment=None):
    """The distributed main file also handles odhcp6c callbacks."""
    environment = os.environ if environment is None else environment
    path = environment.get('SRUNFUSION_PD_STATE')
    if not path:
        raise ValueError('Missing owned IPv6 callback state path')
    payload = {'updated': int(time.time()), 'monotonic': time.monotonic(),
               'interface': arguments[0] if arguments else '',
               'reason': arguments[1] if len(arguments) > 1 else environment.get('RAA_STATUS', ''),
               'prefixes': environment.get('PREFIXES', ''), 'address': environment.get('ADDRESSES', ''),
               'valid': environment.get('VALID', environment.get('VALID_LIFETIME', '')),
               'preferred': environment.get('PREFERRED', environment.get('PREFERRED_LIFETIME', ''))}
    _atomic_write_json(path, payload)
    return payload


def _run_default(argv, **kwargs):
    return subprocess.run(argv, capture_output=True, text=True, **kwargs)


def _text(result):
    if isinstance(result, str):
        return result
    if isinstance(result, bytes):
        return result.decode("utf-8", "replace")
    if isinstance(result, dict):
        return json.dumps(result, ensure_ascii=False)
    return getattr(result, "stdout", "") or ""


def _exit(result):
    return int(getattr(result, "returncode", 0))


def _valid_mac(value):
    return bool(re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", value or "", re.I))


def _eui64(mac):
    raw = bytes.fromhex(mac.replace(":", ""))
    raw = raw[:3] + b"\xff\xfe" + raw[3:]
    raw = bytes([raw[0] ^ 0x02]) + raw[1:]
    return int.from_bytes(raw, "big")


def device_ula(prefix, mac):
    """Return a deterministic host address for a valid MAC.

    EUI-64 is stable and reviewable.  It is only an address assignment aid; the
    MAC match in the forwarding rule remains the actual admission check.
    """
    network = ipaddress.IPv6Network(prefix, strict=False)
    if network.prefixlen > 64 or not _valid_mac(mac):
        raise ValueError("ULA prefix must be /64 and MAC must be canonical")
    return str(ipaddress.IPv6Address(int(network.network_address) | _eui64(mac)))


def _prefix(value, mask=None):
    if isinstance(value, dict):
        mask = value.get("mask", value.get("prefix-length", mask))
        value = value.get("address", value.get("prefix", value.get("network")))
    if not value:
        return None
    if "/" not in str(value):
        if mask is None:
            return None
        value = f"{value}/{mask}"
    try:
        network = ipaddress.IPv6Network(str(value), strict=False)
    except ValueError:
        return None
    return str(network) if network.prefixlen <= 64 else None


def _uci_option(export, section, option):
    """Capture the option type so an original UCI list can be restored."""
    values, is_list, current_section = [], False, None
    for line in export.splitlines():
        parts = shlex.split(line)
        if parts and parts[0] == "config":
            current_section = parts[2] if len(parts) > 2 else None
        elif current_section == section and len(parts) >= 3 and parts[1] == option:
            is_list = parts[0] == "list"
            values.append(parts[2])
    return {"values": values, "list": is_list} if values else None


class IPv6Manager:
    def __init__(self, config=None, runtime_dir="/var/run/srunfusion", runner=None):
        config = config or {}
        self.config = dict(config.get("ipv6", config))
        self.config.setdefault("mode", "auto")
        self.config.setdefault("lan_interface", "br-lan")
        self.config.setdefault("lan_uci_section", "lan")
        self.config.setdefault("ula_prefix", DEFAULT_ULA)
        self.config.setdefault("devices", [])
        self.config.setdefault("upstream_profile", "primary")
        self.config.setdefault("pd_timeout", 12)
        self.config.setdefault("configure_lan", True)
        # odhcpd reads the kernel's live addresses directly on this platform;
        # avoid a broad netifd reload unless the caller explicitly asks for it.
        self.config.setdefault("lan_notify", "odhcpd_only")
        lan_if = str(self.config.get("lan_interface") or "br-lan")
        if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", lan_if):
            raise ValueError("Invalid ipv6.lan_interface")
        self.config["lan_interface"] = lan_if
        lan_section = str(self.config.get("lan_uci_section") or "lan")
        if not re.fullmatch(r"[A-Za-z0-9_]{1,32}", lan_section):
            raise ValueError("Invalid ipv6.lan_uci_section")
        self.config["lan_uci_section"] = lan_section
        ula_net = ipaddress.IPv6Network(str(self.config.get("ula_prefix") or DEFAULT_ULA), strict=False)
        if ula_net.prefixlen > 64:
            raise ValueError("ULA prefix must be /64 or shorter")
        self.config["ula_prefix"] = str(ula_net)
        self.runtime_dir = runtime_dir
        self.runner = runner or _run_default
        self.entry_script = os.path.realpath(sys.argv[0])
        self._last_pd = None
        self._upstream_procs = {}
        self._last_lan_applied = None
        try:
            with open(os.path.join(runtime_dir, "ipv6-plan.json"), encoding="utf-8") as stream:
                self._last_plan = json.load(stream)
        except (OSError, ValueError):
            self._last_plan = None

    def _mode(self):
        mode = str(self.config.get("mode", "off")).lower()
        if mode not in MODES:
            raise ValueError("ipv6.mode must be off, auto, pd, or nat66")
        return mode

    def _validate_sessions(self, sessions):
        if isinstance(sessions, dict):
            sessions = [sessions]
        result = []
        for session in sessions or []:
            item = dict(session)
            if not item.get("id") or not item.get("interface"):
                continue
            result.append(item)
        return result

    def _ubus_dump(self):
        try:
            result = self._invoke(["ubus", "call", "network.interface", "dump"])
        except (OSError, subprocess.SubprocessError):
            return {}
        raw = _text(result)
        try:
            return json.loads(raw) if raw else {}
        except (TypeError, ValueError):
            return {}

    @staticmethod
    def _interfaces(dump):
        if isinstance(dump, dict) and isinstance(dump.get("interface"), list):
            return dump["interface"]
        if isinstance(dump, dict) and isinstance(dump.get("interfaces"), list):
            return dump["interfaces"]
        return []

    def _existing_pd(self, sessions):
        """Read only netifd's delegated prefixes; never treat a PPP /64 as PD."""
        dump = self._ubus_dump()
        wanted = {str(item["interface"]) for item in sessions}
        candidates = []
        for interface in self._interfaces(dump):
            name = interface.get("interface", interface.get("name", interface.get("device")))
            devices = interface.get("device", interface.get("l3_device"))
            if name not in wanted and devices not in wanted:
                continue
            for key in ("ipv6-prefix", "ipv6_prefix", "delegated-prefixes", "delegated_prefixes"):
                values = interface.get(key, [])
                if isinstance(values, dict):
                    values = [values]
                for value in values:
                    if isinstance(value, dict) and value.get("valid") is not None:
                        try:
                            if int(str(value.get("valid")).split()[0]) <= 0:
                                continue
                        except (TypeError, ValueError):
                            continue
                    prefix = _prefix(value)
                    if prefix and ipaddress.IPv6Network(prefix).prefixlen <= 64:
                        candidates.append({"prefix": prefix, "source": "netifd", "interface": name,
                                           "valid": value.get("valid") if isinstance(value, dict) else None,
                                           "preferred": value.get("preferred") if isinstance(value, dict) else None})
        self._last_pd = candidates[0] if candidates else None
        return self._last_pd

    def _callback(self):
        path = os.path.join(self.runtime_dir, 'pd-callback')
        body = '#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' ' + \
            shlex.quote(self.entry_script) + ' pd-callback "$@"\n'
        return path, body

    def _odhcp6c_probe(self, session):
        """Return a private callback command; caller may run it in its own worker."""
        callback, body = self._callback()
        state = os.path.join(self.runtime_dir, "pd-" + str(session["id"]) + ".json")
        hint = str(self.config.get("pd_hint", "auto"))
        if hint not in {"auto", "60", "64"}:
            hint = "auto"
        # odhcp6c uses -P 0 for automatic prefix length; it does not accept
        # the literal string "auto".
        prefix_hint = "0" if hint == "auto" else hint
        return {"command": ["odhcp6c", "-s", callback, "-P", prefix_hint, "-N", "try",
                             "-t", str(int(self.config.get("pd_timeout", 12))), session["interface"]],
                "state_file": state, "callback": callback, "timeout": int(self.config.get("pd_timeout", 12)),
                "environment": {"SRUNFUSION_PD_STATE": state}, "callback_body": body}

    def _reap_upstream(self, session_id=None):
        ids = [session_id] if session_id is not None else list(self._upstream_procs)
        for key in ids:
            proc = self._upstream_procs.get(key)
            if proc is None:
                continue
            poll_fn = getattr(proc, "poll", None)
            if callable(poll_fn):
                try:
                    if poll_fn() is not None:
                        self._upstream_procs.pop(key, None)
                except OSError:
                    self._upstream_procs.pop(key, None)

    def ensure_upstream(self, session):
        """Start one owned, renewable odhcp6c client for a selected PPP link."""
        self._reap_upstream(session["id"])
        probe = self._odhcp6c_probe(session)
        os.makedirs(self.runtime_dir, mode=0o700, exist_ok=True)
        journal = os.path.join(self.runtime_dir, "odhcp6c-" + str(session["id"]) + ".json")
        try:
            with open(journal, encoding="utf-8") as stream:
                old = json.load(stream)
            pid = int(old["pid"])
            if self._upstream_matches(old) and old["interface"] == session["interface"]:
                return {"pid": pid, "pidfile": old.get("pidfile"), "journal": journal,
                        "state_file": old.get("state_file", probe["state_file"]),
                        "command": old.get("command", probe["command"]), "reused": True}
        except (OSError, ValueError, KeyError, TypeError):
            try:
                os.unlink(journal)
            except OSError:
                pass
        try:
            os.unlink(probe["state_file"])
        except FileNotFoundError:
            pass
        with open(probe["callback"], "w", encoding="utf-8") as stream:
            stream.write(probe["callback_body"])
        os.chmod(probe["callback"], stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
        pidfile = os.path.join(self.runtime_dir, "odhcp6c-" + str(session["id"]) + ".pid")
        command = probe["command"][:-1] + ["-p", pidfile, session["interface"]]
        target = self.runner.popen if hasattr(self.runner, "popen") else subprocess.Popen
        process = target(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, env=dict(os.environ, **probe["environment"]))
        self._upstream_procs[str(session["id"])] = process
        try:
            _, start_ticks = self._upstream_identity(process.pid)
        except OSError:
            start_ticks = None
        _atomic_write_json(journal, {
            "id": session["id"], "interface": session["interface"], "pid": process.pid,
            "pidfile": pidfile, "state_file": probe["state_file"], "start_ticks": start_ticks,
            "command": command, "started": time.time(),
        })
        return {"pid": process.pid, "pidfile": pidfile, "journal": journal,
                "state_file": probe["state_file"], "command": command}

    @staticmethod
    def _upstream_identity(pid):
        with open("/proc/%d/cmdline" % pid, "rb") as stream:
            command = stream.read().decode("utf-8", "replace").rstrip("\0").split("\0")
        with open("/proc/%d/stat" % pid) as stream:
            # comm may contain spaces, so fields begin after the last ')'.
            fields = stream.read().rsplit(")", 1)[1].split()
            if fields[0] == "Z":
                raise OSError("Upstream process exited")
            start_ticks = fields[19]
        return command, start_ticks

    def _upstream_matches(self, state):
        try:
            command, ticks = self._upstream_identity(int(state["pid"]))
            return command == state["command"] and ticks == state.get("start_ticks")
        except (OSError, ValueError, KeyError, IndexError):
            return False

    def _callback_pd(self, session):
        """Read a valid delegated prefix reported by this manager's callback."""
        state_file = os.path.join(self.runtime_dir, "pd-" + str(session["id"]) + ".json")
        try:
            with open(state_file, encoding="utf-8") as stream:
                state = json.load(stream)
        except (OSError, ValueError):
            return None
        if "valid" in state and state.get("valid") not in (None, ""):
            try:
                if int(str(state["valid"]).split()[0]) <= 0:
                    return None
            except (TypeError, ValueError):
                return None
        if state.get("interface") and state["interface"] != session["interface"]:
            return None
        if state.get("reason") in {"unbound", "stopped"}:
            return None
        elapsed = max(0, time.time() - float(state.get("updated", 0)))
        for value in str(state.get("prefixes", "")).split():
            fields = value.split(",")
            prefix = _prefix(fields[0])
            valid = fields[2] if len(fields) > 2 else state.get("valid")
            preferred = fields[1] if len(fields) > 1 else state.get("preferred")
            if valid not in (None, ""):
                try:
                    if float(valid) <= elapsed:
                        continue
                except (TypeError, ValueError):
                    continue
            if prefix:
                return {"prefix": prefix, "source": "odhcp6c", "interface": session["interface"],
                        "valid": valid, "preferred": preferred}
        return None

    def pd_token(self, sessions):
        """Return a cheap token so the manager notices callback renewals."""
        rows = self._validate_sessions(sessions)
        primary = next((item for item in rows if item["id"] == self.config.get("upstream_profile")), None)
        if primary is None and rows:
            primary = rows[0]
        if not primary:
            return None
        netifd = self._existing_pd([primary]) if self._mode() in {"auto", "pd"} else None
        journal = os.path.join(self.runtime_dir, "odhcp6c-" + str(primary["id"]) + ".json")
        try:
            with open(journal, encoding="utf-8") as stream:
                alive = self._upstream_matches(json.load(stream))
        except (OSError, ValueError):
            alive = False
        state_file = os.path.join(self.runtime_dir, "pd-" + str(primary["id"]) + ".json")
        try:
            stat_result = os.stat(state_file)
            pd = self._callback_pd(primary)
            return (stat_result.st_mtime_ns, pd.get("prefix") if pd else None, alive,
                    netifd.get("prefix") if netifd else None)
        except OSError:
            return (None, None, alive, netifd.get("prefix") if netifd else None)

    def stop_upstream(self, session_id):
        journal = os.path.join(self.runtime_dir, "odhcp6c-" + str(session_id) + ".json")
        state = {}
        try:
            with open(journal, encoding="utf-8") as stream:
                state = json.load(stream)
            pid = int(state["pid"])
            if self._upstream_matches(state):
                os.kill(pid, signal.SIGTERM)
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline:
                    self._reap_upstream(str(session_id))
                    if not self._upstream_matches(state):
                        break
                    time.sleep(0.05)
                if self._upstream_matches(state):
                    os.kill(pid, signal.SIGKILL)
                    time.sleep(0.05)
                    self._reap_upstream(str(session_id))
        except (OSError, ValueError, KeyError):
            pass
        self._upstream_procs.pop(str(session_id), None)
        for path in (journal, state.get("state_file"), state.get("pidfile"),
                     os.path.join(self.runtime_dir, "pd-" + str(session_id) + ".json")):
            if path:
                try:
                    os.unlink(path)
                except OSError:
                    pass
        return True

    def _allowed_devices(self):
        result = []
        for item in self.config.get("devices", []) or []:
            item = dict(item)
            if item.get("allowed") is not True or not _valid_mac(item.get("mac", "")):
                continue
            configured = item.get("ipv6")
            if configured:
                try:
                    address = ipaddress.IPv6Address(str(configured).split("/", 1)[0])
                    if address not in ipaddress.IPv6Network(self.config["ula_prefix"], strict=False):
                        continue
                    item["ula"] = str(address) + "/128"
                except ValueError:
                    continue
            else:
                item["ula"] = device_ula(self.config["ula_prefix"], item["mac"]) + "/128"
            result.append(item)
        return result

    def _invoke(self, command, **kwargs):
        target = self.runner.run if hasattr(self.runner, "run") else self.runner
        return target(command, **kwargs)

    def _uci_value(self, key):
        result = self._invoke(["uci", "-q", "get", key])
        if _exit(result):
            return None
        value = _text(result).strip()
        return value if value else None

    def _uci_restore(self, key, old):
        """Restore a UCI key; returns (ok, deleted_partial)."""
        if old is None:
            return _exit(self._invoke(["uci", "delete", key])) == 0, False
        if isinstance(old, dict):
            if _exit(self._invoke(["uci", "delete", key])) != 0:
                return False, False
            for value in old.get("values", []):
                cmd = ["uci", "add_list" if old.get("list") else "set", key + "=" + value]
                if _exit(self._invoke(cmd)) != 0:
                    return False, True
            return True, False
        return _exit(self._invoke(["uci", "set", key + "=" + old])) == 0, False

    @staticmethod
    def _mark_restoring(old):
        if isinstance(old, dict):
            entry = dict(old)
            entry["restoring"] = True
            return entry
        return {"values": [old], "list": False, "restoring": True}

    @staticmethod
    def _should_restore_snap(snap, owned, old):
        if isinstance(old, dict) and old.get("restoring"):
            target = {"values": list(old.get("values", [])), "list": bool(old.get("list"))}
            return snap != target
        return snap is not None and not snap.get("list") and snap.get("values") == [owned]

    def _lan_section(self):
        return self.config.get("lan_uci_section") or "lan"

    @staticmethod
    def _lan_options(has_explicit_dns=False):
        # odhcpd otherwise advertises the router's own ULA/link-local as IPv6
        # DNS even when nothing answers DNS on br-lan IPv6.  An explicit
        # dhcp.<lan>.dns keeps RA RDNSS on for the administrator's servers.
        options = [("ra", "server"), ("dhcpv6", "server"), ("ra_management", "1"),
                   ("ra_default", "1"), ("dns_service", "0")]
        return options if has_explicit_dns else options + [("ra_dns", "0")]

    def _lan_keys(self, has_explicit_dns=False):
        section = self._lan_section()
        return [f"dhcp.{section}.{option}" for option, _ in self._lan_options(has_explicit_dns)]

    def _lan_commands(self, prefix=None, include_assign=True, has_explicit_dns=False):
        # odhcpd reads the live kernel address added by this service.  Do not
        # replace network.lan.ip6addr (possibly a list), ip6assign or ip6hint.
        section = self._lan_section()
        commands = [["uci", "set", f"dhcp.{section}.{option}={value}"]
                    for option, value in self._lan_options(has_explicit_dns)]
        return commands + [["uci", "commit", "dhcp"],
                ["/etc/init.d/odhcpd", "reload"]] + (
                    [["ubus", "call", "network", "reload"]]
                    if self.config.get("lan_notify") == "ubus_reload" else [])

    def available_devices(self):
        """Return observed LAN neighbors/leases for explicit UI selection."""
        result = []
        dump = self._ubus_dump()
        for interface in self._interfaces(dump):
            if interface.get("interface") != self.config.get("lan_interface", "br-lan") and \
                    interface.get("l3_device") != self.config.get("lan_interface", "br-lan"):
                continue
            for neighbor in interface.get("neighbors", []) or []:
                result.append({"mac": str(neighbor.get("mac", "")).lower(),
                               "ipv6": neighbor.get("address", neighbor.get("ip")),
                               "state": neighbor.get("state"), "source": "ubus-neighbor"})
        leases = self._invoke(["cat", "/tmp/dhcp.leases"])
        for line in _text(leases).splitlines():
            fields = line.split()
            if len(fields) >= 4 and _valid_mac(fields[1]):
                result.append({"mac": fields[1].lower(), "ipv4": fields[2],
                               "label": fields[3], "source": "dnsmasq-lease"})
        unique = {}
        for item in result:
            if item.get("mac"):
                unique[item["mac"]] = dict(unique.get(item["mac"], {}), **item)
        return list(unique.values())

    def plan(self, sessions):
        sessions = self._validate_sessions(sessions)
        mode = self._mode()
        primary = next((item for item in sessions if item["id"] == self.config.get("upstream_profile")), None)
        if primary is None and sessions:
            primary = sessions[0]
        pd = self._existing_pd([primary] if primary else []) if mode in {"auto", "pd"} else None
        if not pd and primary and mode in {"auto", "pd"}:
            pd = self._callback_pd(primary)
        allow_all = bool(self.config.get("allow_all", False))
        plan = {"mode": mode, "apply": mode != "off", "lan_interface": self.config["lan_interface"],
                "chain": CHAIN, "forward_chain": FORWARD_CHAIN, "sessions": sessions, "pd": pd, "pd_probe": None,
                "commands": [], "warnings": [], "devices": self._allowed_devices(),
                "allow_all": allow_all, "deny_unselected": not allow_all,
                "claims": {"pd_verified": bool(pd), "lan_ra_configured": False,
                           "mac_is_not_strong_identity": True}}
        plan["upstream"] = primary
        if mode == "off":
            plan["warnings"].append("IPv6 manager is off; no commands will run")
            return plan
        if mode == "pd" and not pd:
            plan["warnings"].append("No netifd delegated prefix; active PD probe is required")
        if mode == "auto" and not pd:
            plan["warnings"].append("No delegated prefix found; fallback is NAT66")
        if not primary:
            plan["warnings"].append("No selected upstream PPP session")
            return plan
        if not pd and mode in {"pd", "auto"}:
            plan["pd_probe"] = self._odhcp6c_probe(primary)
        if pd:
            plan["pd_prefix"] = pd["prefix"]
            plan["lan_commands"] = self._pd_commands(pd["prefix"], primary)
            if self.config.get("configure_lan"):
                    plan["lan_config_commands"] = self._lan_commands(pd["prefix"])
        elif mode in {"nat66", "auto"}:
            plan["commands"] = self._nat66_commands(primary)
        return plan

    def _pd_commands(self, prefix, session):
        delegated = ipaddress.IPv6Network(prefix, strict=False)
        lan_prefix = next(delegated.subnets(new_prefix=64)) if delegated.prefixlen < 64 else delegated
        lan = self.config["lan_interface"]
        return [["ip", "-6", "addr", "replace", str(lan_prefix.network_address + 1) + "/64", "dev", lan],
                ["ip", "-6", "route", "replace", "table", IPV6_TABLE, str(lan_prefix), "dev", lan],
                self._default_route_command(session),
                ["ip", "-6", "rule", "add", "priority", IPV6_LOCAL_RULE_PRIORITY, "from", str(lan_prefix),
                 "to", str(lan_prefix), "lookup", "main"],
                ["ip", "-6", "rule", "add", "priority", IPV6_RULE_PRIORITY, "from", str(lan_prefix),
                 "lookup", IPV6_TABLE]] + self._forward_commands(session, str(lan_prefix))

    @staticmethod
    def _default_route_command(session):
        """Build a private-table IPv6 default route for PPP or a routed STA.

        PPP links are point-to-point and retain the historical ``default dev``
        form.  A managed wireless uplink may expose a link-local gateway,
        which must be kept in the route table rather than inferred from the
        main table.
        """
        interface = session["interface"]
        gateway = session.get("ipv6_gateway") or session.get("gateway6")
        if isinstance(gateway, str) and ":" in gateway:
            return ["ip", "-6", "route", "replace", "table", IPV6_TABLE,
                    "default", "via", gateway, "dev", interface]
        return ["ip", "-6", "route", "replace", "table", IPV6_TABLE,
                "default", "dev", interface]

    def _forward_commands(self, session, prefix):
        uplink, lan = session["interface"], self.config["lan_interface"]
        commands = [["ip6tables", "-N", FORWARD_CHAIN], ["ip6tables", "-F", FORWARD_CHAIN],
                    ["ip6tables", "-t", "filter", "-C", "FORWARD", "-j", FORWARD_CHAIN],
                    ["ip6tables", "-t", "filter", "-I", "FORWARD", "1", "-j", FORWARD_CHAIN],
                    ["ip6tables", "-A", FORWARD_CHAIN, "-i", uplink, "-o", lan,
                     "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"]]
        if self.config.get("allow_all"):
            commands.append(["ip6tables", "-A", FORWARD_CHAIN, "-i", lan, "-o", uplink, "-s", prefix, "-j", "ACCEPT"])
        else:
            for item in self._allowed_devices():
                commands.append(["ip6tables", "-A", FORWARD_CHAIN, "-i", lan, "-o", uplink, "-s", prefix,
                                 "-m", "mac", "--mac-source", item["mac"], "-j", "ACCEPT"])
            commands.append(["ip6tables", "-A", FORWARD_CHAIN, "-i", lan, "-o", uplink, "-s", prefix, "-j", "DROP"])
        commands += [["ip6tables", "-t", "mangle", "-N", MSS_CHAIN],
                     ["ip6tables", "-t", "mangle", "-F", MSS_CHAIN],
                     ["ip6tables", "-t", "mangle", "-C", "FORWARD", "-j", MSS_CHAIN],
                     ["ip6tables", "-t", "mangle", "-A", "FORWARD", "-j", MSS_CHAIN]]
        for source, destination in ((lan, uplink), (uplink, lan)):
            commands.append(["ip6tables", "-t", "mangle", "-A", MSS_CHAIN, "-i", source, "-o", destination,
                             "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"])
        return commands

    def _nat66_commands(self, session):
        uplink = session["interface"]
        lan = self.config["lan_interface"]
        ula = str(ipaddress.IPv6Network(self.config["ula_prefix"], strict=False))
        commands = [["ip", "-6", "addr", "replace", str(ipaddress.IPv6Network(ula).network_address + 1) + "/64", "dev", lan],
                    ["ip", "-6", "route", "replace", "table", IPV6_TABLE, ula, "dev", lan],
                    self._default_route_command(session),
                    ["ip", "-6", "rule", "add", "priority", IPV6_LOCAL_RULE_PRIORITY, "from", ula,
                     "to", ula, "lookup", "main"],
                    ["ip", "-6", "rule", "add", "priority", IPV6_RULE_PRIORITY, "from", ula,
                     "lookup", IPV6_TABLE],
                    ["ip6tables", "-t", "nat", "-N", CHAIN],
                    ["ip6tables", "-t", "nat", "-F", CHAIN],
                    ] + self._forward_commands(session, ula)
        commands.append(["ip6tables", "-t", "nat", "-A", CHAIN, "-s", ula, "-o", uplink, "-j", "MASQUERADE"])
        commands.append(["ip6tables", "-t", "nat", "-C", "POSTROUTING", "-j", CHAIN])
        commands.append(["ip6tables", "-t", "nat", "-A", "POSTROUTING", "-j", CHAIN])
        return commands

    def apply(self, sessions):
        plan = self.plan(sessions)
        result = {"plan": plan, "executed": [], "errors": [], "state": "pending"}
        if plan["mode"] == "off":
            result["state"] = "off"
            return result
        if not plan.get("upstream"):
            self.cleanup()
            self._last_plan = plan
            result["state"] = "waiting_upstream"
            return result
        active_id = str(plan["upstream"]["id"])
        if os.path.isdir(self.runtime_dir):
            for name in os.listdir(self.runtime_dir):
                if name.startswith("odhcp6c-") and name.endswith(".json"):
                    old_id = name[len("odhcp6c-"):-len(".json")]
                    if old_id != active_id:
                        self.stop_upstream(old_id)
        if plan.get("upstream", {}).get("ipv6_enabled", True) and (plan.get("pd") or {}).get("source") != "netifd":
            primary = plan["upstream"]
            try:
                upstream = self.ensure_upstream(primary)
                result["pd_probe_result"] = {"pid": upstream["pid"], "reused": upstream.get("reused", False),
                                              "state_file": upstream["state_file"]}
                callback_pd = self._callback_pd(primary)
                if callback_pd:
                    plan["pd"] = callback_pd
                    plan["pd_prefix"] = callback_pd["prefix"]
                    plan["lan_commands"] = self._pd_commands(callback_pd["prefix"], primary)
            except (OSError, ValueError, IndexError) as error:
                result["pd_probe_result"] = {"error": type(error).__name__}
        if plan.get("pd"):
            commands = plan.get("lan_commands", [])
        else:
            commands = plan.get("commands", [])
        effective_mode = "pd" if plan.get("pd") else ("nat66" if plan["mode"] == "auto" else plan["mode"])
        plan["effective_mode"] = effective_mode
        previous = getattr(self, "_last_plan", None)
        if previous:
            old_key = (previous.get("effective_mode"), previous.get("pd_prefix"),
                       (previous.get("upstream") or {}).get("interface"))
            new_key = (effective_mode, plan.get("pd_prefix"), plan["upstream"]["interface"])
            if old_key != new_key:
                self.cleanup(preserve_upstream=True)
        if plan["mode"] == "pd" and not plan.get("pd"):
            result["state"] = "pending_pd"
            self._last_plan = plan
            return result
        lan_address_command = next((command for command in commands
                                    if command[:4] == ["ip", "-6", "addr", "replace"]), None)
        lan_address_owned = True
        if lan_address_command:
            existing = _text(self._invoke(["ip", "-6", "addr", "show", "dev", self.config["lan_interface"]]))
            if existing.lstrip().startswith("{"):
                existing += "\n" + _text(self._invoke(["ip", "-6", "addr", "show", "dev", self.config["lan_interface"]]))
            lan_address_owned = lan_address_command[4] not in existing
            address_journal = os.path.join(self.runtime_dir, "ipv6-journal.json")
            try:
                with open(address_journal, encoding="utf-8") as stream:
                    saved = json.load(stream)
                if (saved.get("address") == lan_address_command[4] and
                        saved.get("interface") == self.config["lan_interface"]):
                    lan_address_owned = bool(saved.get("owned"))
            except (OSError, ValueError):
                pass
            if not lan_address_owned:
                commands = [command for command in commands if command is not lan_address_command]
            os.makedirs(self.runtime_dir, mode=0o700, exist_ok=True)
            _atomic_write_json(address_journal, {
                "address": lan_address_command[4], "owned": lan_address_owned,
                "interface": self.config["lan_interface"],
            })
        result["lan_address_owned"] = lan_address_owned
        skip_next = False
        if self.config.get("configure_lan"):
            exported = self._invoke(["uci", "-q", "export", "dhcp"])
            if _exit(exported) != 0:
                result["errors"].append({"command": ["uci", "-q", "export", "dhcp"], "output": _text(exported)})
            else:
                dhcp = _text(exported)
                section = self._lan_section()
                has_explicit_dns = _uci_option(dhcp, section, "dns") is not None
                plan["lan_config_commands"] = self._lan_commands(has_explicit_dns=has_explicit_dns)
                journal_path = os.path.join(self.runtime_dir, "lan-journal.json")
                try:
                    with open(journal_path, encoding="utf-8") as stream:
                        journal = json.load(stream)
                except (OSError, ValueError):
                    journal = {}
                active_keys = set(self._lan_keys(has_explicit_dns))
                section_prefix = f"dhcp.{section}."
                all_owned = dict(self._lan_options(False))
                dropped_keys = [
                    key for key in list(journal)
                    if key not in active_keys and key.startswith(section_prefix) and key[len(section_prefix):] in all_owned
                ]
                restored_any = False
                for key in dropped_keys:
                    option = key[len(section_prefix):]
                    current = _uci_option(dhcp, section, option)
                    owned = all_owned[option]
                    if self._should_restore_snap(current, owned, journal[key]):
                        ok, partial = self._uci_restore(key, journal[key])
                        if ok:
                            journal.pop(key, None)
                            restored_any = True
                        else:
                            if partial:
                                journal[key] = self._mark_restoring(journal[key])
                            result["errors"].append({"command": ["uci", "restore", key], "output": "restore failed"})
                    else:
                        journal.pop(key, None)
                # An older journal lacks options added since; snapshot only those.
                for key in self._lan_keys(has_explicit_dns):
                    if key not in journal:
                        journal[key] = _uci_option(dhcp, section, key.rsplit(".", 1)[-1])
                result["lan_journal"] = journal
                os.makedirs(self.runtime_dir, mode=0o700, exist_ok=True)
                _atomic_write_json(journal_path, journal)
                if restored_any or self._last_lan_applied != plan["lan_config_commands"]:
                    lan_failed = False
                    for command in plan["lan_config_commands"]:
                        current = self._invoke(command)
                        if _exit(current):
                            lan_failed = True
                            result["errors"].append({"command": command, "output": _text(current)})
                        else:
                            result["executed"].append(command)
                    if not lan_failed:
                        self._last_lan_applied = [list(cmd) for cmd in plan["lan_config_commands"]]
        for command in commands:
            if skip_next:
                skip_next = False
                continue
            if command[:4] == ["ip", "-6", "rule", "add"]:
                rules = self._invoke(["ip", "-6", "rule", "show"])
                rule_lines = _text(rules).splitlines()
                prio = command[command.index("priority") + 1]
                matching_priority = [line for line in rule_lines
                                     if line.strip().startswith(prio + ":")]
                expected_from = "from " + command[command.index("from") + 1]
                expected_lookup = "lookup " + command[command.index("lookup") + 1]
                expected_to = ("to " + command[command.index("to") + 1]) if "to" in command else None
                def _rule_matches(line):
                    if expected_from not in line or expected_lookup not in line:
                        return False
                    if expected_to is not None:
                        return expected_to in line
                    return " to " not in line
                if any(_rule_matches(line) for line in matching_priority):
                    continue
                if _exit(rules) or matching_priority:
                    result["errors"].append({"command": command, "output": "IPv6 policy priority is unavailable"})
                    break
            current = self._invoke(command)
            ignorable = "-N" in command or "-C" in command
            if "-C" in command and _exit(current) == 0:
                skip_next = True
                continue
            if _exit(current) != 0 and not ignorable:
                result["errors"].append({"command": command, "output": _text(current)})
            else:
                result["executed"].append(command)
        result["state"] = "applied" if not result["errors"] else "partial"
        self._last_plan = plan
        _atomic_write_json(os.path.join(self.runtime_dir, "ipv6-plan.json"), plan)
        return result

    def cleanup(self, sessions=None, preserve_upstream=False):
        """Remove only this manager's chain/rules and its recorded LAN address."""
        plan = getattr(self, "_last_plan", None) or self.plan(sessions or [])
        result = {"executed": [], "errors": []}
        if plan.get("mode") == "off":
            return result
        if not preserve_upstream and os.path.isdir(self.runtime_dir):
            for name in os.listdir(self.runtime_dir):
                if name.startswith("odhcp6c-") and name.endswith(".json"):
                    self.stop_upstream(name[len("odhcp6c-"):-len(".json")])
        uplink = (plan.get("upstream") or (plan.get("sessions") or [{}])[0]).get("interface")
        if uplink:
            prefix = plan.get("pd_prefix") or self.config["ula_prefix"]
            network = ipaddress.IPv6Network(prefix, strict=False)
            source_prefix = str(next(network.subnets(new_prefix=64)) if network.prefixlen < 64 else network)
            route_session = plan.get("upstream") or (plan.get("sessions") or [{}])[0]
            route_command = self._default_route_command(route_session)
            route_delete = list(route_command)
            route_delete[3] = "del"
            for command in (["ip6tables", "-t", "nat", "-D", "POSTROUTING", "-j", CHAIN],
                            ["ip6tables", "-t", "filter", "-D", "FORWARD", "-j", FORWARD_CHAIN],
                            ["ip6tables", "-t", "mangle", "-D", "FORWARD", "-j", MSS_CHAIN],
                            ["ip6tables", "-t", "nat", "-F", CHAIN], ["ip6tables", "-t", "nat", "-X", CHAIN],
                            ["ip6tables", "-F", FORWARD_CHAIN], ["ip6tables", "-X", FORWARD_CHAIN],
                            ["ip6tables", "-t", "mangle", "-F", MSS_CHAIN], ["ip6tables", "-t", "mangle", "-X", MSS_CHAIN],
                            ["ip", "-6", "rule", "del", "priority", IPV6_LOCAL_RULE_PRIORITY, "from", source_prefix,
                             "to", source_prefix, "lookup", "main"],
                            ["ip", "-6", "rule", "del", "priority", IPV6_RULE_PRIORITY, "from", source_prefix,
                             "lookup", IPV6_TABLE],
                            ["ip", "-6", "route", "del", "table", IPV6_TABLE, source_prefix, "dev",
                             self.config["lan_interface"]],
                            route_delete):
                current = self._invoke(command)
                if _exit(current) == 0:
                    result["executed"].append(command)
        journal_path = os.path.join(self.runtime_dir, "lan-journal.json")
        if os.path.exists(journal_path):
            try:
                with open(journal_path, encoding="utf-8") as stream:
                    journal = json.load(stream)
                exported = self._invoke(["uci", "-q", "export", "dhcp"])
                if _exit(exported) != 0:
                    result["errors"].append({"command": ["uci", "-q", "export", "dhcp"], "output": _text(exported)})
                else:
                    dhcp = _text(exported)
                    owned_values = {}
                    for command in plan.get("lan_config_commands", []) or []:
                        if len(command) == 3 and command[:2] == ["uci", "set"] and "=" in command[2]:
                            key, value = command[2].split("=", 1)
                            owned_values[key] = value
                    lan_errors = False
                    remaining = {}
                    has_network_keys = any(key.startswith("network.") for key in journal)
                    for key, old in journal.items():
                        owned = owned_values.get(key)
                        if owned is None:
                            option = key.rsplit(".", 1)[-1]
                            owned = {"ip6assign": "64", "ndp": "server", **dict(self._lan_options())}.get(option)
                        if key.startswith("dhcp.") and dhcp.strip():
                            _, sec, opt = key.split(".", 2)
                            snap = _uci_option(dhcp, sec, opt)
                            should_restore = self._should_restore_snap(snap, owned, old)
                        else:
                            current = self._uci_value(key)
                            should_restore = (isinstance(old, dict) and old.get("restoring")) or current == owned
                        if not should_restore:
                            continue
                        ok, partial = self._uci_restore(key, old)
                        if not ok:
                            lan_errors = True
                            remaining[key] = self._mark_restoring(old) if partial else old
                            result["errors"].append({"command": ["uci", "restore", key], "output": "restore failed"})
                    if has_network_keys:
                        self._invoke(["uci", "commit", "network"])
                    commit_commands = [["uci", "commit", "dhcp"], ["/etc/init.d/odhcpd", "reload"]]
                    if self.config.get("lan_notify") == "ubus_reload":
                        commit_commands.append(["ubus", "call", "network", "reload"])
                    for command in commit_commands:
                        step = self._invoke(command)
                        if _exit(step) != 0:
                            lan_errors = True
                            result["errors"].append({"command": command, "output": _text(step)})
                    if lan_errors:
                        _atomic_write_json(journal_path, remaining or journal)
                    else:
                        os.unlink(journal_path)
            except (OSError, ValueError):
                pass
        address_journal = os.path.join(self.runtime_dir, "ipv6-journal.json")
        if os.path.exists(address_journal):
            try:
                with open(address_journal, encoding="utf-8") as stream:
                    state = json.load(stream)
                if state.get("owned"):
                    self._invoke(["ip", "-6", "addr", "del", state["address"], "dev", state["interface"]])
                os.unlink(address_journal)
            except (OSError, ValueError):
                pass
        if not preserve_upstream:
            self._last_plan = None
            self._last_lan_applied = None
            # _callback() owns a shell script named ``pd-callback``.  Keep
            # cleanup aligned with the actual path so an IPv6 stop does not
            # leave an executable callback in the runtime directory.
            for name in ("ipv6-plan.json", "pd-callback"):
                try:
                    os.unlink(os.path.join(self.runtime_dir, name))
                except OSError:
                    pass
        return result

