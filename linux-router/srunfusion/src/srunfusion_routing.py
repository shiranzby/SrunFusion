"""Owned IPv4 source routing and opt-in, per-connection LAN balancing.

No default route, UCI, IPv6 rule, or global conntrack entry is changed.  The
injected runner follows subprocess.run(argv, input=...) and returns a result
with returncode/stdout/stderr.  A single service must own this manager.
"""
import ipaddress
import json
import os
import re
import subprocess


class RoutingError(RuntimeError):
    pass


class RoutingManager:
    TABLE_BASE = 17100
    SOURCE_PRIORITY = 10000
    MARK_PRIORITY = 11000
    MARK_MASK = "0x00ff0000"
    CHAINS = (("mangle", "SF_MARK"), ("nat", "SF_NAT"))
    CAMPUS_NAT_NETWORKS = ("10.1.1.1/32", "10.1.87.0/24", "10.1.88.0/24", "10.1.89.0/24")
    EXCLUDED = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
                "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
                "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4")

    def __init__(self, config, runtime_dir="/var/run/srunfusion", runner=None):
        routing = config.get("routing", {}) if isinstance(config, dict) else getattr(config, "routing", {})
        dns = config.get("dns", {}) if isinstance(config, dict) else getattr(config, "dns", {})
        self.options = dict(routing or {})
        self.dns_options = dict(dns or {})
        self.enabled = self.options.get("enabled", False)
        if not isinstance(self.enabled, bool):
            raise RoutingError("routing.enabled must be an explicit boolean")
        self.lan = self.options.get("lan_interface", "br-lan")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", self.lan):
            raise RoutingError("Invalid LAN interface")
        try:
            self.network = str(ipaddress.IPv4Network(self.options.get("lan_network", "192.168.6.0/24")))
        except (ValueError, TypeError) as error:
            raise RoutingError("Invalid LAN IPv4 network") from error
        self.policy = self.options.get("policy", "balanced")
        if self.policy not in ("balanced", "equal", "round_robin", "primary"):
            raise RoutingError("routing.policy must be balanced, equal, round_robin or primary")
        self.extra_excluded = self._parse_extra_excluded(self.options.get("extra_excluded_cidrs"))
        self.passthrough_marks = self._parse_passthrough_marks(self.options.get("passthrough_marks"))
        self.hijack_lan_dns = bool(self.dns_options.get("hijack_lan_dns", False))
        self.campus_server = str(self.dns_options.get("campus_server") or "10.1.1.1").strip()
        self.runner = runner or self._run
        self.real_runner = runner is None
        self.directory = os.path.abspath(runtime_dir)
        self.path = os.path.join(self.directory, "routing.json")
        self.state = {"version": 1, "resources": [], "sessions": [], "load_balance": False}
        if os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as stream:
                state = json.load(stream)
            if state.get("version") != 1 or not isinstance(state.get("resources"), list):
                raise RoutingError("Invalid srunfusion routing ownership journal")
            self.state = state

    @staticmethod
    def _run(argv, **kwargs):
        return subprocess.run(argv, capture_output=True, text=True, timeout=15, **kwargs)

    def _call(self, argv, payload=None, check=True):
        try:
            result = self.runner(argv, input=payload) if payload is not None else self.runner(argv)
        except (OSError, subprocess.TimeoutExpired) as error:
            raise RoutingError("Command unavailable or timed out: " + argv[0]) from error
        if check and result.returncode:
            detail = (getattr(result, "stderr", "") or getattr(result, "stdout", "") or "failed").strip()
            raise RoutingError("%s: %s" % (" ".join(argv[:6]), detail[:350]))
        return result

    def _save(self):
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        temporary = os.path.join(self.directory, ".routing-" + os.urandom(8).hex() + ".tmp")
        try:
            fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(self.state, stream, sort_keys=True)
                stream.flush()
            os.chmod(temporary, 0o600)
            os.replace(temporary, self.path)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    @staticmethod
    def _parse_extra_excluded(raw):
        if raw is None:
            return ()
        if not isinstance(raw, (list, tuple)):
            raise RoutingError("routing.extra_excluded_cidrs must be a list of IPv4 CIDRs")
        result = []
        seen = set()
        for item in raw:
            if not isinstance(item, str):
                raise RoutingError("Invalid routing.extra_excluded_cidrs entry")
            text = item.strip()
            if not text:
                continue
            try:
                cidr = str(ipaddress.IPv4Network(text, strict=False))
            except ValueError as error:
                raise RoutingError("Invalid routing.extra_excluded_cidrs entry: " + text) from error
            if cidr not in seen:
                seen.add(cidr)
                result.append(cidr)
        return tuple(result)

    @staticmethod
    def _parse_passthrough_marks(raw):
        if raw is None:
            return ()
        if not isinstance(raw, (list, tuple)):
            raise RoutingError("routing.passthrough_marks must be a list of value/mask strings")
        result = []
        seen = set()
        for item in raw:
            if not isinstance(item, str):
                raise RoutingError("Invalid routing.passthrough_marks entry")
            text = item.strip()
            if not text:
                continue
            parts = text.split("/")
            if len(parts) != 2:
                raise RoutingError("Invalid routing.passthrough_marks entry (require value/mask): " + text)
            try:
                val = int(parts[0].strip(), 0)
                mask = int(parts[1].strip(), 0)
            except ValueError as error:
                raise RoutingError("Invalid routing.passthrough_marks entry: " + text) from error
            if not (0 <= val <= 0xffffffff) or not (1 <= mask <= 0xffffffff):
                raise RoutingError("Invalid routing.passthrough_marks entry: " + text)
            if mask & 0x00ff0000:
                raise RoutingError("routing.passthrough_marks entry overlaps srunfusion reserved mark mask 0x00ff0000: " + text)
            expr = "0x%x/0x%x" % (val & mask, mask)
            if expr not in seen:
                seen.add(expr)
                result.append(expr)
        return tuple(result)

    def _resource_present(self, delete):
        if delete and delete[0] in ("iptables", "ip6tables"):
            if "-X" in delete:
                probe = delete.copy()
                probe[probe.index("-X")] = "-S"
                return self._call(probe, check=False).returncode == 0
            if "-D" in delete:
                probe = delete.copy()
                probe[probe.index("-D")] = "-C"
                return self._call(probe, check=False).returncode == 0
        return True

    def firewall_intact(self):
        fw_items = [
            item for item in self.state["resources"]
            if item["group"] in ("firewall", "dns_hijack")
            or item["group"].startswith(("forward:", "mss:"))
        ]
        if not fw_items:
            return True
        for item in self.state["resources"]:
            delete = item["delete"]
            if delete and delete[0] in ("iptables", "ip6tables"):
                if not self._resource_present(delete):
                    return False
        return True

    def _own(self, group, create, delete):
        if any(item["delete"] == delete for item in self.state["resources"]):
            if self._resource_present(delete):
                return
            self._call(create)
            return
        self._call(create)
        self.state["resources"].append({"group": group, "delete": delete})
        self._save()

    @staticmethod
    def _absent(result):
        detail = (getattr(result, "stderr", "") or "").lower()
        return any(text in detail for text in ("no such process", "no such file", "does not exist",
                                               "cannot find device", "no chain/target/match",
                                               "bad rule (does a matching"))

    def _remove_group(self, group):
        errors = []
        for item in list(reversed(self.state["resources"])):
            if item["group"] != group:
                continue
            command = item["delete"]
            if "-X" in command:
                flush = command.copy()
                flush[flush.index("-X")] = "-F"
                result = self._call(flush, check=False)
                if result.returncode and not self._absent(result):
                    errors.append("Could not flush owned chain " + command[-1])
                    continue
            result = self._call(command, check=False)
            if result.returncode and not self._absent(result):
                errors.append("Could not remove owned resource: " + " ".join(command))
                continue
            self.state["resources"].remove(item)
            self._save()
        if errors:
            raise RoutingError("; ".join(errors))

    @classmethod
    def _session(cls, session):
        if not session.get("up", True):
            return None
        identity = session.get("id")
        interface = session.get("interface", "")
        kind = session.get("kind", "ppp")
        if kind == "wireless":
            if not isinstance(identity, str) or not identity or len(identity) > 80:
                raise RoutingError("Each active session needs an id and valid wireless interface")
            if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
                raise RoutingError("Wireless session needs a valid interface name")
            unit = session.get("unit", 250)
            if isinstance(unit, bool) or not isinstance(unit, int) or not 240 <= unit <= 254:
                raise RoutingError("Wireless routing unit exceeds the reserved range (240..254)")
            peer_raw = session.get("peer") or session.get("gateway")
        else:
            match = re.fullmatch(r"ppp([0-9]{1,3})", interface)
            if not isinstance(identity, str) or not identity or len(identity) > 80 or not match:
                raise RoutingError("Each active session needs an id and ppp0..ppp254 interface")
            unit = int(match.group(1))
            if unit > 254:
                raise RoutingError("PPP unit exceeds the reserved routing mark range (0..254)")
            peer_raw = session.get("peer")
        try:
            address = str(ipaddress.IPv4Address(session["ipv4"]))
            peer = str(ipaddress.IPv4Address(peer_raw))
        except (KeyError, ValueError, TypeError) as error:
            raise RoutingError("Active session needs valid ipv4 and peer addresses") from error
        if ipaddress.IPv4Address(address).is_unspecified or ipaddress.IPv4Address(peer).is_unspecified:
            raise RoutingError("Unspecified PPP addresses cannot be routed")
        weight = session.get("weight", 1)
        if isinstance(weight, bool) or not isinstance(weight, int) or not 1 <= weight <= 1000:
            raise RoutingError("Session weight must be an integer in 1..1000")
        return {"id": identity, "interface": interface, "ipv4": address,
                "peer": peer, "weight": weight, "up": True, "unit": unit,
                "kind": kind}

    @classmethod
    def _mark(cls, session):
        return "0x%08x/%s" % ((session["unit"] + 1) << 16, cls.MARK_MASK)

    def _normalize_openclash_unmasked_fwmark(self, rules_v4):
        if not (self.dns_options.get("openclash_sync") or self.dns_options.get("openclash_overwrite_sync")):
            return False
        if "0x162/0xffff" not in self.passthrough_marks:
            return False
        unmasked_re = re.compile(r"^([0-9]+):\s+from\s+all\s+fwmark\s+0x0*162(?:/0x0*ffffffff)?\s+lookup\s+354(?:\s|$)", re.I)
        masked_re = re.compile(r"\bfwmark\s+0x0*162/0x0*ffff\s+lookup\s+354(?:\s|$)", re.I)

        def _normalize_family(family, raw):
            changed = False
            has_masked = bool(masked_re.search(raw))
            for line in raw.splitlines():
                match = unmasked_re.match(line.strip())
                if not match:
                    continue
                pref = match.group(1)
                res = self._call(["ip", family, "rule", "del", "pref", pref, "fwmark", "0x162", "lookup", "354"], check=False)
                if res.returncode:
                    self._call(["ip", family, "rule", "del", "fwmark", "0x162", "lookup", "354"], check=False)
                if not has_masked:
                    add_res = self._call(["ip", family, "rule", "add", "pref", pref, "fwmark", "0x162/0xffff", "lookup", "354"], check=False)
                    if not add_res.returncode:
                        has_masked = True
                changed = True
            return changed

        changed_v4 = _normalize_family("-4", rules_v4)
        v6_res = self._call(["ip", "-6", "rule", "show"], check=False)
        if not v6_res.returncode and v6_res.stdout:
            _normalize_family("-6", v6_res.stdout)
        return changed_v4

    def _preflight(self, sessions, balancing):
        if self.real_runner and (not hasattr(os, "geteuid") or os.geteuid() != 0):
            raise RoutingError("srunfusion routing requires root; LAN balancing also requires routing.enabled=true")
        if balancing and self.real_runner:
            with open("/proc/sys/net/ipv4/ip_forward") as stream:
                if stream.read().strip() != "1":
                    raise RoutingError("LAN balancing needs IPv4 forwarding enabled by the router administrator")
        rules = self._call(["ip", "-4", "rule", "show"]).stdout
        if balancing and self._normalize_openclash_unmasked_fwmark(rules):
            rules = self._call(["ip", "-4", "rule", "show"]).stdout
        # Some OpenWrt iproute2 builds return only exit 2 / "Dump terminated"
        # when a table has never existed. Inspect the successful all-table
        # dump instead; a failed dump is never treated as an empty table.
        routes = self._call(["ip", "-4", "route", "show", "table", "all"]).stdout
        owned = self.state["resources"]
        owned_tables = {int(item["delete"][-1]) for item in owned
                        if item["delete"][:4] == ["ip", "-4", "rule", "del"]}
        for session in sessions:
            table = self.TABLE_BASE + session["unit"]
            if table in owned_tables:
                continue
            priorities = (self.SOURCE_PRIORITY + session["unit"], self.MARK_PRIORITY + session["unit"])
            if re.search(r"\btable\s+%d(?:\s|$)" % table, routes) or re.search(r"\b(?:lookup|table)\s+%d\b" % table, rules):
                raise RoutingError("Routing table %d is already in use; no existing routes were flushed" % table)
            if any(re.search(r"(?m)^%d:" % priority, rules) for priority in priorities):
                raise RoutingError("Reserved ip rule priority is already in use")
        if balancing:
            for line in rules.splitlines():
                match = re.search(r"fwmark\s+(0x[0-9a-f]+|[0-9]+)(?:/(0x[0-9a-f]+|[0-9]+))?", line, re.I)
                if not match:
                    continue
                mask = int(match.group(2), 0) if match.group(2) else 0xffffffff
                if mask & int(self.MARK_MASK, 0) and not any(
                        "fwmark" in item["delete"] and
                        line.strip().split(":", 1)[0] == item["delete"][5] for item in owned):
                    rule_line = line.strip()
                    if not match.group(2):
                        raise RoutingError(
                            "Existing fwmark policy overlaps the srunfusion reserved mark mask (0x00ff0000): "
                            "%s; unmasked fwmark defaults to /0xffffffff — restrict external proxy plugins "
                            "(e.g. OpenClash/Passwall) to /0xffff or stop the conflicting service" % rule_line
                        )
                    raise RoutingError(
                        "Existing fwmark policy overlaps the srunfusion reserved mark mask (0x00ff0000): "
                        "%s; stop the conflicting service or restrict its fwmark mask outside 0x00ff0000" % rule_line
                    )

    def _source(self, session):
        table = str(self.TABLE_BASE + session["unit"])
        group = "source:" + session["id"]
        peer = session["peer"] + "/32"
        device = session["interface"]
        self._own(group, ["ip", "-4", "route", "add", "table", table, peer, "dev", device, "scope", "link"],
                  ["ip", "-4", "route", "del", "table", table, peer, "dev", device])
        self._own(group, ["ip", "-4", "route", "add", "table", table, "default", "via", session["peer"],
                          "dev", device, "src", session["ipv4"]],
                  ["ip", "-4", "route", "del", "table", table, "default", "via", session["peer"], "dev", device])
        rule = ["priority", str(self.SOURCE_PRIORITY + session["unit"]), "from", session["ipv4"] + "/32", "lookup", table]
        self._own(group, ["ip", "-4", "rule", "add"] + rule, ["ip", "-4", "rule", "del"] + rule)

    def _mark_rule(self, session):
        rule = ["priority", str(self.MARK_PRIORITY + session["unit"]), "fwmark", self._mark(session),
                "lookup", str(self.TABLE_BASE + session["unit"])]
        self._own("mark:" + session["id"], ["ip", "-4", "rule", "add"] + rule,
                  ["ip", "-4", "rule", "del"] + rule)

    def _verify_source(self, session):
        route = self._call(["ip", "-4", "route", "get", "1.1.1.1", "from", session["ipv4"]]).stdout
        if not re.search(r"\bdev\s+%s(?:\s|$)" % re.escape(session["interface"]), route):
            raise RoutingError("Source policy for %s does not select %s; another routing policy takes precedence" %
                               (session["id"], session["interface"]))

    def _firewall(self, sessions):
        for table, chain in self.CHAINS:
            delete = ["iptables", "-w", "-t", table, "-X", chain]
            if not any(item["delete"] == delete for item in self.state["resources"]):
                exists = self._call(["iptables", "-w", "-t", table, "-S", chain], check=False)
                if exists.returncode == 0:
                    raise RoutingError("Firewall chain %s already exists without srunfusion ownership" % chain)
            self._own("firewall", ["iptables", "-w", "-t", table, "-N", chain], delete)
        selected = sessions[:1] if self.policy == "primary" else sessions
        mark = ["*mangle", "-F SF_MARK"]
        for network in dict.fromkeys((self.network,) + self.EXCLUDED + self.extra_excluded):
            mark.append("-A SF_MARK -d %s -j RETURN" % network)
        for passthrough in self.passthrough_marks:
            mark.append("-A SF_MARK -m mark --mark %s -j RETURN" % passthrough)
        mark.append("-A SF_MARK -j CONNMARK --restore-mark --nfmask %s --ctmask %s" % (self.MARK_MASK, self.MARK_MASK))
        for session in sessions:
            mark.append("-A SF_MARK -m mark --mark %s -j RETURN" % self._mark(session))
        # A connection whose previous session disappeared must not migrate to
        # the system default route with its old NAT identity.
        mark.append("-A SF_MARK -m mark ! --mark 0/%s -j DROP" % self.MARK_MASK)
        mark.append("-A SF_MARK -m conntrack ! --ctstate NEW -j RETURN")
        weights = [session["weight"] if self.policy == "balanced" else 1 for session in selected]
        remaining = sum(weights)
        for index, session in enumerate(selected):
            selector = ""
            if index < len(selected) - 1:
                if self.policy == "round_robin":
                    # Each rule counts only the connections left by earlier
                    # rules. Decreasing denominators (N, N-1, ...) yield a
                    # serial round robin without competing phase counters.
                    # The mark guard and final default ensure every candidate
                    # is assigned once even when packets arrive concurrently.
                    selector = " -m statistic --mode nth --every %d --packet 0" % (len(selected) - index)
                else:
                    selector = " -m statistic --mode random --probability %.11f" % (weights[index] / remaining)
            mark.append("-A SF_MARK -m mark --mark 0/%s%s -j MARK --set-xmark %s" %
                        (self.MARK_MASK, selector, self._mark(session)))
            remaining -= weights[index]
        if selected:
            mark.append("-A SF_MARK -j CONNMARK --save-mark --nfmask %s --ctmask %s" % (self.MARK_MASK, self.MARK_MASK))
        else:
            mark.append("-A SF_MARK -j DROP")
        mark.append("COMMIT")
        nat = ["*nat", "-F SF_NAT"]
        for session in sessions:
            nat.append("-A SF_NAT -o %s -m mark --mark %s -j MASQUERADE" %
                       (session["interface"], self._mark(session)))
            # Campus traffic bypasses WAN balancing as private traffic. It
            # still needs a return path when its ordinary route uses our PPP.
            for network in self.CAMPUS_NAT_NETWORKS:
                nat.append("-A SF_NAT -d %s -o %s -m mark --mark 0/%s -j MASQUERADE" %
                           (network, session["interface"], self.MARK_MASK))
        nat.append("COMMIT")
        try:
            # Each table is atomically replaced. Routes and NAT are ready
            # before NEW connections can be assigned to a new session.
            self._call(["iptables-restore", "--noflush"], "\n".join(nat) + "\n")
            self._call(["iptables-restore", "--noflush"], "\n".join(mark) + "\n")
        except RoutingError as error:
            raise RoutingError("LAN balancing requires working iptables-restore, conntrack/CONNMARK, MARK, statistic and MASQUERADE support: " + str(error)) from error
        for table, parent, arguments in (
                ("nat", "POSTROUTING", ["-s", self.network, "-m", "comment", "--comment", "srunfusion:owned", "-j", "SF_NAT"]),
                ("mangle", "PREROUTING", ["-i", self.lan, "-s", self.network, "-m", "comment", "--comment", "srunfusion:owned", "-j", "SF_MARK"])):
            prefix = ["iptables", "-w", "-t", table]
            self._own("firewall", prefix + ["-A", parent] + arguments, prefix + ["-D", parent] + arguments)
        if self.hijack_lan_dns:
            delete_dns = ["iptables", "-w", "-t", "nat", "-X", "SF_DNS"]
            if not any(item["delete"] == delete_dns for item in self.state["resources"]):
                exists = self._call(["iptables", "-w", "-t", "nat", "-S", "SF_DNS"], check=False)
                if exists.returncode == 0:
                    raise RoutingError("Firewall chain SF_DNS already exists without srunfusion ownership")
            self._own("dns_hijack", ["iptables", "-w", "-t", "nat", "-N", "SF_DNS"], delete_dns)
            dns_rules = ["*nat", "-F SF_DNS", "-A SF_DNS -d %s -j RETURN" % self.network]
            try:
                campus_ip = ipaddress.IPv4Address(self.campus_server)
                dns_rules.append("-A SF_DNS -d %s/32 -j RETURN" % campus_ip)
            except ValueError:
                pass
            dns_rules.extend([
                "-A SF_DNS -d 127.0.0.0/8 -j RETURN",
                "-A SF_DNS -d 198.18.0.0/15 -j RETURN",
            ])
            for passthrough in self.passthrough_marks:
                dns_rules.append("-A SF_DNS -m mark --mark %s -j RETURN" % passthrough)
            dns_rules.extend([
                "-A SF_DNS -p udp --dport 53 -j REDIRECT --to-ports 53",
                "-A SF_DNS -p tcp --dport 53 -j REDIRECT --to-ports 53",
                "COMMIT",
            ])
            self._call(["iptables-restore", "--noflush"], "\n".join(dns_rules) + "\n")
            dns_args = ["-i", self.lan, "-s", self.network, "-m", "comment", "--comment", "srunfusion:owned", "-j", "SF_DNS"]
            self._own("dns_hijack", ["iptables", "-w", "-t", "nat", "-A", "PREROUTING"] + dns_args,
                      ["iptables", "-w", "-t", "nat", "-D", "PREROUTING"] + dns_args)
        else:
            self._remove_group("dns_hijack")
        # New PPP units are not necessarily known to fw3's WAN zone. Grant
        # only the configured LAN and managed session, with stateful return.
        for session in sessions:
            for direction in ('-i', '-o'):
                arguments = [direction, session['interface'], '-p', 'tcp', '--tcp-flags',
                             'SYN,RST', 'SYN', '-m', 'comment', '--comment', 'srunfusion:owned',
                             '-j', 'TCPMSS', '--clamp-mss-to-pmtu']
                prefix = ['iptables', '-w', '-t', 'mangle']
                self._own('mss:' + session['id'], prefix + ['-A', 'FORWARD'] + arguments,
                          prefix + ['-D', 'FORWARD'] + arguments)
            for arguments in (
                    ["-i", self.lan, "-o", session["interface"], "-s", self.network,
                     "-m", "conntrack", "--ctstate", "NEW,ESTABLISHED,RELATED"],
                    ["-i", session["interface"], "-o", self.lan, "-d", self.network,
                     "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED"]):
                arguments += ["-m", "comment", "--comment", "srunfusion:owned", "-j", "ACCEPT"]
                prefix = ["iptables", "-w", "-t", "filter"]
                self._own("forward:" + session["id"], prefix + ["-I", "FORWARD", "1"] + arguments,
                          prefix + ["-D", "FORWARD"] + arguments)

    def apply(self, sessions, load_balance=None):
        """Reconcile active PPP sessions. False leaves source-only routing.

        LAN balancing is permitted only when routing.enabled is explicitly
        true. Existing connections remain pinned; losing a session breaks
        its marked connections rather than moving them to another exit.
        """
        balancing = self.enabled if load_balance is None else load_balance
        if not isinstance(balancing, bool) or (balancing and not self.enabled):
            raise RoutingError("Enable routing.enabled explicitly before enabling LAN balancing")
        active = [value for value in (self._session(item) for item in sessions) if value is not None]
        for field in ("id", "interface", "ipv4", "unit"):
            if len({item[field] for item in active}) != len(active):
                raise RoutingError("Active sessions must have distinct " + field)
        self._preflight(active, balancing)
        old = {item["id"]: item for item in self.state["sessions"]}
        try:
            keep = {item["id"] for item in active}
            reused_units = {item["unit"] for item in active}
            for identity, previous in old.items():
                if identity not in keep and previous["unit"] in reused_units:
                    self._remove_group("source:" + identity)
                    self._remove_group("mark:" + identity)
                    self._remove_group("forward:" + identity)
                    self._remove_group("mss:" + identity)
            for session in active:
                previous = old.get(session["id"])
                if previous and any(previous[key] != session[key] for key in ("interface", "ipv4", "peer")):
                    self._remove_group("source:" + session["id"])
                    self._remove_group("mark:" + session["id"])
                    self._remove_group("forward:" + session["id"])
                    self._remove_group("mss:" + session["id"])
                self._source(session)
                self._verify_source(session)
                if balancing:
                    self._mark_rule(session)
            if balancing:
                self._firewall(active)
            else:
                self._remove_group("firewall")
                self._remove_group("dns_hijack")
            for identity in old:
                if identity not in keep:
                    self._remove_group("source:" + identity)
                if not balancing or identity not in keep:
                    self._remove_group("mark:" + identity)
                    self._remove_group("forward:" + identity)
                    self._remove_group("mss:" + identity)
            self.state["sessions"] = active
            self.state["load_balance"] = balancing
            self._save()
        except RoutingError:
            # No silent fallback after a partially applied firewall plan.
            # Exact owned cleanup also makes the next explicit retry usable.
            self.cleanup()
            raise
        return {"active": [item["id"] for item in active], "load_balance": balancing,
                "policy": self.policy,
                "tables": {item["id"]: self.TABLE_BASE + item["unit"] for item in active}}

    def remove(self, session_id):
        return self.apply([item for item in self.state["sessions"] if item["id"] != session_id],
                          load_balance=self.state["load_balance"])

    def cleanup(self):
        """Remove only journaled IPv4 resources; never flush global state."""
        self._remove_group("firewall")
        for group in dict.fromkeys(item["group"] for item in reversed(self.state["resources"])):
            self._remove_group(group)
        self.state["sessions"] = []
        self.state["load_balance"] = False
        self._save()
