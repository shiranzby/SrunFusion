"""Kernel command contract tests, with no host network changes."""
import importlib.util
from pathlib import Path
import random
import re
import tempfile
import types
import unittest


SPEC = importlib.util.spec_from_file_location("srunfusion_routing", Path(__file__).parents[1] / "src" / "srunfusion_routing.py")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)
RoutingManager = MODULE.RoutingManager
RoutingError = MODULE.RoutingError


def result(code=0, stdout="", stderr=""):
    return types.SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)


class NthRules:
    """Interpret generated MARK selectors using the upstream nth counter ABI.

    libxt_statistic initializes count=every-1-packet; xt_statistic increments
    through every-1 and matches when the counter wraps to zero. Evaluate each
    candidate packet one rule at a time so tests can interleave different
    packets instead of assuming the entire chain executes under one lock.
    """
    def __init__(self, payload):
        self.rules = []
        for line in payload.splitlines():
            if '--set-xmark' not in line:
                continue
            selector = re.search(r'--every (\d+) --packet (\d+)', line)
            every, packet = map(int, selector.groups()) if selector else (None, None)
            mark = re.search(r'--set-xmark (0x[0-9a-f]+)', line).group(1)
            self.rules.append({'every': every, 'count': every - 1 - packet if every else None,
                               'mark': mark, 'guarded': '-m mark --mark 0/' in line})

    def step(self, packet):
        rule = self.rules[packet['index']]
        packet['index'] += 1
        if rule['guarded'] and packet['mark']:
            return
        if rule['every']:
            rule['count'] = (rule['count'] + 1) % rule['every']
            if rule['count']:
                return
        packet['mark'] = rule['mark']
        packet['assignments'] += 1

    def packet(self):
        packet = {'index': 0, 'mark': None, 'assignments': 0}
        for _ in self.rules:
            self.step(packet)
        return packet


class Kernel:
    def __init__(self):
        self.calls = []
        self.chains = set()
        self.iptables_rules = set()
        self.track_rules = False
        self.rules = "0: from all lookup local\n32766: from all lookup main\n"
        self.occupied = set()
        self.fail_restore = False
        self.route_devices = {}
        self.source_tables = {}
        self.wrong_source_route = False
        self.all_table_dump_failure = None
        self.deleted_devices = set()

    def __call__(self, argv, input=None):
        self.calls.append((argv, input))
        if argv[:4] == ['ip', '-4', 'route', 'del'] and 'dev' in argv:
            device = argv[argv.index('dev') + 1]
            if device in self.deleted_devices:
                return result(1, stderr='Cannot find device "' + device + '"\n')
        if argv == ["ip", "-4", "rule", "show"]:
            return result(stdout=self.rules)
        if argv[:5] == ["ip", "-4", "route", "show", "table"]:
            if argv[5] == "all":
                if self.all_table_dump_failure is not None:
                    return self.all_table_dump_failure
                routes = "default dev ppp0 table main\n"
                routes += "".join("default dev other table %d\n" % table for table in self.occupied)
                return result(stdout=routes)
            # Native iproute2 5.0 reports no useful reason for an empty,
            # never-created table. This is not a generic inspect success.
            return result(stdout="default dev other\n") if int(argv[5]) in self.occupied else result(2, stderr="Dump terminated\n")
        if argv[:4] == ["ip", "-4", "route", "add"] and "default" in argv:
            self.route_devices[argv[5]] = argv[argv.index("dev") + 1]
        if argv[:4] == ["ip", "-4", "rule", "add"] and "from" in argv:
            self.source_tables[argv[argv.index("from") + 1].split("/")[0]] = argv[-1]
        if argv[:4] == ["ip", "-4", "route", "get"]:
            source = argv[-1]
            device = "ppp0" if self.wrong_source_route else self.route_devices[self.source_tables[source]]
            return result(stdout="1.1.1.1 from %s dev %s src %s\n" % (source, device, source))
        if argv[0] == "iptables":
            chain = (argv[3], argv[-1])
            if "-S" in argv:
                return result() if chain in self.chains else result(1, stderr="No chain/target/match by that name")
            if "-N" in argv:
                self.chains.add(chain)
            if "-X" in argv:
                self.chains.discard(chain)
            if self.track_rules:
                table = argv[3]
                if "-A" in argv:
                    idx = argv.index("-A")
                    self.iptables_rules.add((table,) + tuple(argv[idx + 1:]))
                elif "-I" in argv:
                    idx = argv.index("-I")
                    self.iptables_rules.add((table, argv[idx + 1]) + tuple(argv[idx + 3:]))
                elif "-D" in argv:
                    idx = argv.index("-D")
                    self.iptables_rules.discard((table,) + tuple(argv[idx + 1:]))
                elif "-C" in argv:
                    idx = argv.index("-C")
                    key = (table,) + tuple(argv[idx + 1:])
                    return result() if key in self.iptables_rules else result(1, stderr="Bad rule (does a matching rule exist in that chain?).")
        if argv[0] == "iptables-restore" and self.fail_restore:
            return result(1, stderr="Couldn't load target CONNMARK")
        return result()


class RoutingTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.kernel = Kernel()
        self.sessions = [
            {"id": "a", "interface": "ppp10", "ipv4": "10.31.1.2", "peer": "10.31.0.1", "weight": 3, "up": True},
            {"id": "b", "interface": "ppp11", "ipv4": "10.31.1.3", "peer": "10.31.0.1", "weight": 1, "up": True}]

    def manager(self, **options):
        return RoutingManager({"routing": options}, self.directory.name, self.kernel)

    def commands(self):
        return [command for command, _ in self.kernel.calls]

    def payload(self, table):
        return [payload for _, payload in self.kernel.calls if payload and payload.startswith("*" + table)][-1]

    def test_default_source_only_has_distinct_source_tables_and_no_lan_hook(self):
        info = self.manager().apply(self.sessions)
        self.assertFalse(info["load_balance"])
        for unit, address in ((10, "10.31.1.2"), (11, "10.31.1.3")):
            self.assertIn(["ip", "-4", "rule", "add", "priority", str(10000 + unit), "from", address + "/32", "lookup", str(17100 + unit)], self.commands())
            self.assertIn(["ip", "-4", "route", "add", "table", str(17100 + unit), "default", "via", "10.31.0.1", "dev", "ppp" + str(unit), "src", address], self.commands())
        self.assertFalse(any(command[0].startswith("iptables") for command in self.commands()))

    def test_never_created_table_uses_successful_all_table_inventory(self):
        self.sessions[0]["interface"] = "ppp18"
        info = self.manager().apply(self.sessions[:1])
        self.assertEqual(info["tables"], {"a": 17118})
        queries = [command for command in self.commands() if command[:4] == ["ip", "-4", "route", "show"]]
        self.assertEqual(queries, [["ip", "-4", "route", "show", "table", "all"]])

    def test_failed_all_table_inventory_never_means_empty(self):
        self.kernel.all_table_dump_failure = result(2, stderr="Dump terminated\n")
        with self.assertRaisesRegex(RoutingError, "Dump terminated"):
            self.manager().apply(self.sessions)
        self.assertFalse(any("add" in command for command in self.commands()))

    def test_balancing_is_explicit_and_can_be_disabled_per_apply(self):
        with self.assertRaisesRegex(RoutingError, "explicitly"):
            self.manager().apply(self.sessions, load_balance=True)
        self.assertEqual(self.kernel.calls, [])
        self.manager(enabled=True).apply(self.sessions, load_balance=False)
        self.assertFalse(any(command[0].startswith("iptables") for command in self.commands()))

    def test_balanced_weighted_new_connections_restore_mark_and_keep_connections(self):
        self.manager(enabled=True).apply(self.sessions)
        payload = self.payload("mangle")
        self.assertIn("--probability 0.75000000000", payload)
        self.assertIn("-m conntrack ! --ctstate NEW -j RETURN", payload)
        self.assertLess(payload.index("--restore-mark"), payload.index("--mode random"))
        self.assertLess(payload.index("--mode random"), payload.index("--save-mark"))
        self.assertIn("-m mark --mark 0/0x00ff0000 -m statistic", payload)
        self.assertIn("--set-xmark 0x000b0000/0x00ff0000", payload)
        self.assertIn("--set-xmark 0x000c0000/0x00ff0000", payload)
        for private in ("192.168.6.0/24", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15"):
            self.assertLess(payload.index("-d " + private + " -j RETURN"), payload.index("--restore-mark"))
        hook = [command for command in self.commands() if "PREROUTING" in command][0]
        self.assertIn("br-lan", hook)
        self.assertIn("192.168.6.0/24", hook)
        self.assertFalse(any("OUTPUT" in command for command in self.commands()))
        self.assertIn("-o ppp10 -m mark --mark 0x000b0000/0x00ff0000 -j MASQUERADE", self.payload("nat"))
        forwards = [command for command in self.commands() if "FORWARD" in command and "filter" in command]
        self.assertEqual(len(forwards), 4)
        self.assertTrue(all("br-lan" in command and "192.168.6.0/24" in command for command in forwards))
        self.assertTrue(any("ESTABLISHED,RELATED" in command for command in forwards))

    def test_campus_destinations_are_masqueraded_only_on_active_ppp(self):
        manager = self.manager(enabled=True)
        manager.apply(self.sessions)
        campus_networks = ('10.1.1.1/32', '10.1.87.0/24', '10.1.88.0/24', '10.1.89.0/24')
        expected = {
            f'-A SF_NAT -d {network} -o {device} -m mark --mark 0/0x00ff0000 -j MASQUERADE'
            for network in campus_networks for device in ('ppp10', 'ppp11')
        }
        nat = self.payload('nat').splitlines()
        self.assertEqual({line for line in nat if ' -d ' in line}, expected)
        self.assertIn('-A SF_NAT -o ppp10 -m mark --mark 0x000b0000/0x00ff0000 -j MASQUERADE', nat)
        self.assertIn('-A SF_MARK -d 10.0.0.0/8 -j RETURN', self.payload('mangle').splitlines())

        manager.remove('a')
        remaining = {line for line in self.payload('nat').splitlines() if ' -d ' in line}
        self.assertEqual(remaining, {line for line in expected if ' -o ppp11 ' in line})

    def test_equal_assigns_each_line_equal_probability_ignoring_profile_weights(self):
        self.manager(enabled=True, policy='equal').apply(self.sessions)
        payload = self.payload('mangle')
        self.assertIn('--probability 0.50000000000', payload)
        self.assertNotIn('--probability 0.75000000000', payload)
        self.assertNotIn('--mode nth', payload)
        self.assertLess(payload.index('--restore-mark'), payload.index('--mode random'))
        self.assertLess(payload.index('--mode random'), payload.index('--save-mark'))

    def test_round_robin_serially_visits_one_through_eight_lines_in_order(self):
        for count in range(1, 9):
            with self.subTest(lines=count), tempfile.TemporaryDirectory() as directory:
                kernel = Kernel()
                manager = RoutingManager({'routing': {'enabled': True, 'policy': 'round_robin'}}, directory, kernel)
                sessions = [dict(id=str(index), interface='ppp%d' % (index + 10),
                                 ipv4='10.31.1.%d' % (index + 1), peer='10.31.0.1',
                                 weight=index + 1, up=True) for index in range(count)]
                manager.apply(sessions)
                payload = next(value for command, value in reversed(kernel.calls)
                               if value and value.startswith('*mangle'))
                rules = NthRules(payload)
                expected = ['0x%08x' % ((index + 11) << 16) for index in range(count)]
                packets = [rules.packet() for _ in range(count * 25)]
                self.assertEqual([packet['mark'] for packet in packets], expected * 25)
                self.assertTrue(all(packet['assignments'] == 1 for packet in packets))
                self.assertEqual([rule['every'] for rule in rules.rules],
                                 list(range(count, 1, -1)) + [None])
                self.assertNotIn('--mode random', payload)
                if count > 1:
                    self.assertLess(payload.index('-m conntrack ! --ctstate NEW -j RETURN'),
                                    payload.index('--mode nth'))
                    self.assertLess(payload.index('--mode nth'), payload.index('--save-mark'))

    def test_concurrent_round_robin_candidates_are_never_unmarked_or_marked_twice(self):
        for count in (2, 3, 4, 8):
            with self.subTest(lines=count), tempfile.TemporaryDirectory() as directory:
                kernel = Kernel()
                manager = RoutingManager({'routing': {'enabled': True, 'policy': 'round_robin'}}, directory, kernel)
                sessions = [dict(id=str(index), interface='ppp%d' % (index + 10),
                                 ipv4='10.31.1.%d' % (index + 1), peer='10.31.0.1', up=True)
                            for index in range(count)]
                manager.apply(sessions)
                payload = next(value for command, value in reversed(kernel.calls)
                               if value and value.startswith('*mangle'))
                rules = NthRules(payload)
                packets = [{'index': 0, 'mark': None, 'assignments': 0} for _ in range(count * 64)]
                pending = list(packets)
                schedule = random.Random(71)
                while pending:
                    packet = schedule.choice(pending)
                    rules.step(packet)
                    if packet['index'] == len(rules.rules):
                        pending.remove(packet)
                self.assertTrue(all(packet['mark'] and packet['assignments'] == 1 for packet in packets))
                self.assertEqual({rule['mark']: sum(packet['mark'] == rule['mark'] for packet in packets)
                                  for rule in rules.rules},
                                 {rule['mark']: 64 for rule in rules.rules})

    def test_unknown_strategy_is_not_silently_changed_to_a_supported_one(self):
        with self.assertRaisesRegex(RoutingError, 'routing.policy'):
            self.manager(enabled=True, policy='not-a-policy')
        self.assertEqual(self.kernel.calls, [])

    def test_pppoe_mss_is_scoped_to_each_managed_session_and_removed_on_disconnect(self):
        manager = self.manager(enabled=True)
        manager.apply(self.sessions)
        mss = [command for command in self.commands() if 'TCPMSS' in command]
        self.assertEqual(len(mss), 4)
        self.assertTrue(all('--clamp-mss-to-pmtu' in command for command in mss))
        self.assertTrue(all('ppp10' in command or 'ppp11' in command for command in mss))
        self.kernel.calls.clear()
        manager.remove('a')
        removed = [command for command in self.commands() if 'TCPMSS' in command and '-D' in command]
        self.assertEqual(len(removed), 2)
        self.assertTrue(all('ppp10' in command for command in removed))

    def test_overriding_policy_cannot_make_source_bound_traffic_use_another_ppp(self):
        self.kernel.wrong_source_route = True
        with self.assertRaisesRegex(RoutingError, "does not select ppp10"):
            self.manager().apply(self.sessions)
        self.assertEqual(self.manager().state["resources"], [])

    def test_down_session_not_selected_and_primary_uses_first_active(self):
        self.sessions[0]["up"] = False
        info = self.manager(enabled=True, policy="primary").apply(self.sessions)
        self.assertEqual(info["active"], ["b"])
        self.assertNotIn("ppp10", self.payload("nat"))
        self.assertNotIn("statistic", self.payload("mangle"))
        self.assertIn("--set-xmark 0x000c0000/0x00ff0000", self.payload("mangle"))

    def test_primary_does_not_assign_new_connections_to_secondary(self):
        self.manager(enabled=True, policy="primary").apply(self.sessions)
        payload = self.payload("mangle")
        self.assertIn("--set-xmark 0x000b0000/0x00ff0000", payload)
        self.assertNotIn("--set-xmark 0x000c0000/0x00ff0000", payload)
        self.assertIn("--mark 0x000c0000/0x00ff0000 -j RETURN", payload)

    def test_remove_rebuilds_sticky_policy_before_removing_its_source_route(self):
        manager = self.manager(enabled=True)
        manager.apply(self.sessions)
        self.kernel.calls.clear()
        manager.remove("a")
        payload = self.payload("mangle")
        self.assertNotIn("--mark 0x000b0000/0x00ff0000 -j RETURN", payload)
        self.assertIn("-m mark ! --mark 0/0x00ff0000 -j DROP", payload)
        commands = self.commands()
        restore = next(index for index, command in enumerate(commands) if command[0] == "iptables-restore")
        source_delete = next(index for index, command in enumerate(commands) if command[:4] == ["ip", "-4", "rule", "del"] and "from" in command)
        self.assertLess(restore, source_delete)
        self.assertFalse(any("ppp11" in command and "del" in command for command in commands))

    def test_disappeared_ppp_kernel_routes_do_not_abort_healthy_line_or_reconnect(self):
        manager = self.manager(enabled=True)
        manager.apply(self.sessions)
        self.kernel.deleted_devices.add('ppp10')
        self.kernel.calls.clear()
        state = manager.remove('a')
        self.assertEqual(state['active'], ['b'])
        self.assertFalse(any('ppp11' in command and 'del' in command for command in self.commands()))
        self.assertFalse(any(item['group'] == 'source:a' for item in manager.state['resources']))

    def test_empty_active_set_drops_new_internet_connections(self):
        self.manager(enabled=True).apply([])
        self.assertIn("-A SF_MARK -j DROP\nCOMMIT", self.payload("mangle"))
        self.assertNotIn("--set-xmark", self.payload("mangle"))

    def test_apply_is_idempotent_and_restart_journal_cleanup_is_exact(self):
        manager = self.manager(enabled=True)
        manager.apply(self.sessions)
        self.kernel.calls.clear()
        manager.apply(self.sessions)
        self.assertFalse(any(command[:4] == ["ip", "-4", "rule", "add"] for command in self.commands()))
        self.assertFalse(any("-N" in command for command in self.commands()))
        self.kernel.calls.clear()
        self.manager(enabled=True).cleanup()
        commands = self.commands()
        self.assertEqual(self.kernel.chains, set())
        self.assertFalse(any("flush" in command or "ip6tables" in command or "sysctl" in command or "uci" in command for command in commands))
        for command in commands:
            if command[0] == "iptables" and "-F" in command:
                self.assertIn(command[-1], ("SF_MARK", "SF_NAT"))
            if command[:4] == ["ip", "-4", "route", "del"]:
                self.assertIn(command[5], ("17110", "17111"))

    def test_existing_tables_and_chains_are_not_taken_over(self):
        self.kernel.occupied.add(17110)
        with self.assertRaisesRegex(RoutingError, "already in use"):
            self.manager().apply(self.sessions)
        self.assertFalse(any("add" in command for command in self.commands()))
        self.kernel.occupied.clear()
        self.kernel.chains.add(("mangle", "SF_MARK"))
        with self.assertRaisesRegex(RoutingError, "without srunfusion ownership"):
            self.manager(enabled=True).apply(self.sessions)
        self.assertIn(("mangle", "SF_MARK"), self.kernel.chains)
        self.assertFalse(any(command[-2:] == ["-X", "SF_MARK"] for command in self.commands()))

    def test_overlapping_fwmark_policy_is_refused_before_mutation(self):
        self.kernel.rules += "32765: from all fwmark 0x162 lookup 354\n"
        with self.assertRaises(RoutingError) as ctx:
            self.manager(enabled=True).apply(self.sessions)
        msg = str(ctx.exception)
        self.assertIn("overlaps", msg)
        self.assertIn("fwmark 0x162 lookup 354", msg)
        self.assertIn("/0xffff", msg)
        self.assertFalse(any("add" in command for command in self.commands()))

    def test_non_overlapping_masked_openclash_fwmark_is_allowed(self):
        self.kernel.rules += "32765: from all fwmark 0x162/0xffff lookup 354\n"
        info = self.manager(enabled=True).apply(self.sessions)
        self.assertTrue(info["load_balance"])

    def test_missing_conntrack_support_fails_clearly_and_cleans_owned_resources(self):
        self.kernel.fail_restore = True
        with self.assertRaisesRegex(RoutingError, "conntrack/CONNMARK"):
            self.manager(enabled=True).apply(self.sessions)
        self.assertEqual(self.kernel.chains, set())
        restored = self.manager(enabled=True)
        self.assertEqual(restored.state["resources"], [])
        self.assertFalse(any("conntrack" == command[0] for command in self.commands()))

    def test_duplicate_sources_and_invalid_weight_are_refused_without_commands(self):
        self.sessions[1]["ipv4"] = self.sessions[0]["ipv4"]
        with self.assertRaisesRegex(RoutingError, "distinct ipv4"):
            self.manager().apply(self.sessions)
        self.sessions[1]["ipv4"] = "10.31.1.3"
        self.sessions[1]["weight"] = 0
        with self.assertRaisesRegex(RoutingError, "weight"):
            self.manager().apply(self.sessions)
        self.assertEqual(self.kernel.calls, [])

    def test_mixed_wired_ppp_and_wireless_dhcp_aggregation_balancing(self):
        mixed = [
            {"id": "primary", "interface": "ppp10", "ipv4": "10.31.1.2", "peer": "10.31.0.1", "weight": 2, "up": True},
            {"id": "wireless", "kind": "wireless", "unit": 250, "interface": "wlan1",
             "ipv4": "10.86.192.23", "gateway": "10.86.192.1", "weight": 1, "up": True},
        ]
        info = self.manager(enabled=True, policy="round_robin").apply(mixed)
        self.assertEqual(info["active"], ["primary", "wireless"])
        self.assertEqual(info["tables"], {"primary": 17110, "wireless": 17350})
        nat = self.payload("nat")
        mangle = self.payload("mangle")
        self.assertIn("-A SF_NAT -o wlan1 -m mark --mark 0x00fb0000/0x00ff0000 -j MASQUERADE", nat)
        self.assertIn("--mode nth --every 2 --packet 0 -j MARK --set-xmark 0x000b0000/0x00ff0000", mangle)
        self.assertIn("--set-xmark 0x00fb0000/0x00ff0000", mangle)

    def test_firewall_self_heal_after_external_flush(self):
        self.kernel.track_rules = True
        manager = RoutingManager(
            {"routing": {"enabled": True}, "dns": {"hijack_lan_dns": True, "campus_server": "10.1.1.1"}},
            self.directory.name, self.kernel,
        )
        manager.apply(self.sessions)
        self.assertTrue(manager.firewall_intact())
        resource_count = len(manager.state["resources"])

        # Simulate /etc/init.d/firewall restart wiping chains and rules.
        self.kernel.chains.clear()
        self.kernel.iptables_rules.clear()
        self.assertFalse(manager.firewall_intact())

        manager.apply(self.sessions)
        self.assertTrue(manager.firewall_intact())
        self.assertIn(("mangle", "SF_MARK"), self.kernel.chains)
        self.assertIn(("nat", "SF_NAT"), self.kernel.chains)
        self.assertIn(("nat", "SF_DNS"), self.kernel.chains)
        self.assertEqual(len(manager.state["resources"]), resource_count)

    def test_extra_excluded_cidrs_passthrough_marks_and_hijack_lan_dns(self):
        manager = RoutingManager(
            {
                "routing": {
                    "enabled": True,
                    "extra_excluded_cidrs": ["100.35.0.0/16"],
                    "passthrough_marks": ["0x162/0xffff"],
                },
                "dns": {"hijack_lan_dns": True, "campus_server": "10.1.1.1"},
            },
            self.directory.name, self.kernel,
        )
        manager.apply(self.sessions)
        mangle = self.payload("mangle")
        self.assertLess(mangle.index("-A SF_MARK -d 100.35.0.0/16 -j RETURN"), mangle.index("--restore-mark"))
        self.assertLess(mangle.index("-A SF_MARK -m mark --mark 0x162/0xffff -j RETURN"), mangle.index("--restore-mark"))
        dns_payload = [p for _, p in self.kernel.calls if p and "-F SF_DNS" in p][-1]
        for want in (
            "-A SF_DNS -d 192.168.6.0/24 -j RETURN",
            "-A SF_DNS -d 10.1.1.1/32 -j RETURN",
            "-A SF_DNS -d 198.18.0.0/15 -j RETURN",
            "-A SF_DNS -m mark --mark 0x162/0xffff -j RETURN",
            "-A SF_DNS -p udp --dport 53 -j REDIRECT --to-ports 53",
            "-A SF_DNS -p tcp --dport 53 -j REDIRECT --to-ports 53",
        ):
            self.assertIn(want, dns_payload)
        self.assertFalse(any("OUTPUT" in command for command in self.commands()))

        for bad in (
            {"enabled": True, "extra_excluded_cidrs": ["not-a-cidr"]},
            {"enabled": True, "passthrough_marks": ["0x162"]},
            {"enabled": True, "passthrough_marks": ["0x10000/0xff0000"]},
        ):
            with self.assertRaises(RoutingError):
                RoutingManager({"routing": bad}, self.directory.name, self.kernel)

    def test_normalizes_unmasked_openclash_fwmark_when_coexistence_enabled(self):
        self.kernel.rules += "12008: from all fwmark 0x162 lookup 354\n"
        rules_v6 = ["0: from all lookup local\n12009: from all fwmark 0x162 lookup 354\n"]
        base_call = self.kernel

        def hooked(argv, input=None):
            if argv == ["ip", "-6", "rule", "show"]:
                self.kernel.calls.append((argv, input))
                return result(stdout=rules_v6[0])
            if argv == ["ip", "-4", "rule", "del", "pref", "12008", "fwmark", "0x162", "lookup", "354"]:
                self.kernel.calls.append((argv, input))
                self.kernel.rules = self.kernel.rules.replace("12008: from all fwmark 0x162 lookup 354\n", "")
                return result()
            if argv == ["ip", "-4", "rule", "add", "pref", "12008", "fwmark", "0x162/0xffff", "lookup", "354"]:
                self.kernel.calls.append((argv, input))
                self.kernel.rules += "12008: from all fwmark 0x162/0xffff lookup 354\n"
                return result()
            if argv == ["ip", "-6", "rule", "del", "pref", "12009", "fwmark", "0x162", "lookup", "354"]:
                self.kernel.calls.append((argv, input))
                rules_v6[0] = rules_v6[0].replace("12009: from all fwmark 0x162 lookup 354\n", "")
                return result()
            if argv == ["ip", "-6", "rule", "add", "pref", "12009", "fwmark", "0x162/0xffff", "lookup", "354"]:
                self.kernel.calls.append((argv, input))
                rules_v6[0] += "12009: from all fwmark 0x162/0xffff lookup 354\n"
                return result()
            return base_call(argv, input=input)

        manager = RoutingManager(
            {
                "routing": {"enabled": True, "passthrough_marks": ["0x162/0xffff"]},
                "dns": {"openclash_sync": True},
            },
            self.directory.name,
            hooked,
        )
        info = manager.apply(self.sessions)
        self.assertTrue(info["load_balance"])
        self.assertNotIn("fwmark 0x162 lookup 354", self.kernel.rules)
        self.assertIn("12008: from all fwmark 0x162/0xffff lookup 354", self.kernel.rules)
        self.assertNotIn("fwmark 0x162 lookup 354", rules_v6[0])
        self.assertIn("12009: from all fwmark 0x162/0xffff lookup 354", rules_v6[0])

        # Without OpenClash sync enabled, unmasked 0x162 must still be rejected before mutation.
        k2 = Kernel()
        k2.rules += "12008: from all fwmark 0x162 lookup 354\n"
        with tempfile.TemporaryDirectory() as tmp2:
            m2 = RoutingManager(
                {"routing": {"enabled": True, "passthrough_marks": ["0x162/0xffff"]}, "dns": {}},
                tmp2,
                k2,
            )
            with self.assertRaisesRegex(RoutingError, "overlaps"):
                m2.apply(self.sessions)
            self.assertFalse(any("del" in cmd or "add" in cmd for cmd, _ in k2.calls))


if __name__ == "__main__":
    unittest.main()
