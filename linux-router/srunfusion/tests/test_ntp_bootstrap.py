"""Exercise candidate functions without importing Linux startup/config side effects."""
import ast
import base64
import datetime
from pathlib import Path
import socket
import struct
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def load_candidate():
    tree = ast.parse((ROOT / "src/srunfusion_classic.py").read_text("utf-8"))
    namespace = {"__name__": "candidate_under_test"}
    for node in tree.body:
        if isinstance(node, ast.Import):
            exec(compile(ast.Module([node], []), "candidate", "exec"), namespace)
        elif isinstance(node, ast.Assign):
            try:
                value = ast.literal_eval(node.value)
            except (ValueError, TypeError):
                continue
            for target in node.targets:
                if isinstance(target, ast.Name):
                    namespace[target.id] = value
    namespace["RUNTIME"] = {
        "usr": "test-account", "pwd": "test-only-password", "phy": "eth0",
        "dns1": "10.1.1.1", "dns2": "8.8.8.8",
        "ntp_servers": namespace["DEFAULT_NTP_SERVERS"],
        "preauth_network": "off",  # Protocol tests exercise existing-network mode.
    }
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            exec(compile(ast.Module([node], []), "candidate", "exec"), namespace)
    namespace["log"] = mock.Mock()
    return namespace


def stamp(epoch):
    value = epoch + 2208988800
    return struct.pack("!II", int(value) & 0xffffffff, int((value % 1) * (1 << 32)))


def reply(request, epoch=1794190685.0):
    result = bytearray(48)
    result[0] = 0x24
    result[1] = 2
    result[24:32] = request[40:48]
    result[32:40] = stamp(epoch)
    result[40:48] = stamp(epoch + .001)
    return bytes(result)


class UdpResponder:
    def __init__(self, transform=None, wrong_source_first=False):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(1)
        self.port = self.socket.getsockname()[1]
        self.transform = transform or (lambda data: data)
        self.wrong_source_first = wrong_source_first
        self.error = None
        self.thread = threading.Thread(target=self.serve, daemon=True)

    def serve(self):
        try:
            request, peer = self.socket.recvfrom(4096)
            if self.wrong_source_first:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
                    other.sendto(reply(request, epoch=1893456000), peer)
                time.sleep(.01)
            self.socket.sendto(self.transform(reply(request)), peer)
        except Exception as error:
            self.error = error

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.thread.join(1)
        self.socket.close()
        if self.error:
            raise self.error


class Clock:
    CLOCK_REALTIME = 0

    def __init__(self, monotonic=None, wall=946684800):
        self.elapsed = 0
        self.wall = wall
        self.sets = []
        self._monotonic = monotonic

    def time(self):
        return self.wall

    def monotonic(self):
        return self._monotonic() if self._monotonic else self.elapsed

    def clock_settime(self, clock, epoch):
        self.sets.append((clock, epoch))
        self.wall = epoch

    def sleep(self, _):
        pass

    localtime = staticmethod(lambda *args: time.localtime(*args))
    strftime = staticmethod(lambda *args: time.strftime(*args))


class NtpProtocolTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()

    def query(self, transform=None, wrong_source_first=False):
        with UdpResponder(transform, wrong_source_first) as peer:
            return self.ns["_query_ntp"]("127.0.0.1", .4, peer.port)

    def test_real_udp_and_large_local_clock_error(self):
        self.ns["time"] = Clock(monotonic=time.monotonic, wall=946684800)
        epoch, _ = self.query()
        self.assertAlmostEqual(epoch, 1794190685.001, delta=.1)

    def test_connected_udp_ignores_other_source_port(self):
        epoch, _ = self.query(wrong_source_first=True)
        self.assertAlmostEqual(epoch, 1794190685.001, delta=.1)

    def test_originate_must_match_request(self):
        def change(data):
            result = bytearray(data)
            result[24] ^= 1
            return result
        with self.assertRaisesRegex(ValueError, "originate"):
            self.query(change)

    def test_unsynchronized_or_kiss_of_death_rejected(self):
        for byte, value in [(0, 0xe4), (1, 0)]:
            with self.subTest(byte=byte):
                def change(data):
                    result = bytearray(data)
                    result[byte] = value
                    return result
                with self.assertRaisesRegex(ValueError, "not synchronized"):
                    self.query(change)

    def test_short_zero_and_wrong_mode_responses_rejected(self):
        for change in [lambda b: b[:12], lambda b: b[:40] + bytes(8),
                       lambda b: b"\x23" + b[1:]]:
            with self.subTest(transform=change):
                with self.assertRaises(ValueError):
                    self.query(change)

    def test_ntp_era_rollover_is_supported(self):
        epoch = datetime.datetime(2037, 1, 1, tzinfo=datetime.timezone.utc).timestamp()
        self.assertEqual(self.ns["_ntp_timestamp"](stamp(epoch)), epoch)

    def test_hostname_resolution_wait_is_bounded(self):
        worker = mock.Mock()
        worker.is_alive.return_value = True
        factory = mock.Mock(return_value=worker)
        self.ns["threading"] = types.SimpleNamespace(Thread=factory)
        with self.assertRaisesRegex(TimeoutError, "DNS"):
            self.ns["_resolve_ntp"]("ntp.example.invalid", 123, .25)
        worker.join.assert_called_once_with(.25)


class HttpDateTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()
        self.runner = mock.Mock(return_value=types.SimpleNamespace(
            returncode=0,
            stdout="HTTP/1.1 302 Found\r\nDate: Mon, 09 Nov 2026 02:18:05 GMT\r\nLocation: /login\r\n\r\n"))
        self.ns["subprocess"] = types.SimpleNamespace(run=self.runner)

    def test_initial_redirect_date_is_used_in_utc_without_following(self):
        epoch, _ = self.ns["_query_http_date"]("http://10.1.88.4/", 2)
        expected = datetime.datetime(2026, 11, 9, 2, 18, 5,
                                     tzinfo=datetime.timezone.utc).timestamp()
        self.assertAlmostEqual(epoch, expected, delta=.1)
        argv = self.runner.call_args.args[0]
        self.assertIn("--noproxy", argv)
        self.assertIn("Cache-Control: no-cache", argv)
        self.assertNotIn("-L", argv)
        self.assertNotIn("--location", argv)

    def test_cached_missing_invalid_or_error_date_is_rejected(self):
        for headers in ["Age: 3\r\n", "X-Cache: HIT\r\n", "CF-Cache-Status: STALE\r\n",
                        "Age: invalid\r\n", "Date: Mon, 09 Nov 2026 02:18:05 GMT\r\n"]:
            with self.subTest(headers=headers):
                self.runner.return_value.stdout = (
                    "HTTP/1.1 200 OK\r\nDate: Mon, 09 Nov 2026 02:18:05 GMT\r\n" + headers + "\r\n")
                with self.assertRaises(ValueError):
                    self.ns["_query_http_date"]("http://10.1.88.4/", 2)
        for response in ["HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 500 Failed\r\n\r\n",
                         "HTTP/1.1 200 OK\r\nDate: not a date\r\n\r\n"]:
            self.runner.return_value.stdout = response
            with self.assertRaises(ValueError):
                self.ns["_query_http_date"]("http://10.1.88.4/", 2)

    def test_failed_curl_or_non_http_bootstrap_source_is_rejected(self):
        self.runner.return_value.returncode = 7
        with self.assertRaises(OSError):
            self.ns["_query_http_date"]("http://10.1.88.4/", 2)
        with self.assertRaises(ValueError):
            self.ns["_query_http_date"]("https://10.1.88.4/", 2)


class SyncFlowTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()
        self.clock = Clock()
        self.ns["time"] = self.clock

    def test_default_campus_ntp_first_and_success_protocol_is_explicit(self):
        http = mock.Mock()
        ntp = mock.Mock(return_value=(1794190685, 0))
        self.ns.update(_query_http_date=http, _query_ntp=ntp)
        self.assertTrue(self.ns["sync_time"]())
        ntp.assert_called_once_with("10.1.1.1", 2)
        http.assert_not_called()
        self.assertEqual(len(self.clock.sets), 1)
        self.assertIn("NTP", self.ns["log"].call_args.args[0])

    def test_failed_http_then_bare_ntp_fallback(self):
        self.ns["RUNTIME"]["ntp_servers"] = "http://10.1.88.4/,10.1.88.5"
        self.ns["_query_http_date"] = mock.Mock(side_effect=TimeoutError())
        ntp = mock.Mock(return_value=(1794190685, 0))
        self.ns["_query_ntp"] = ntp
        self.assertTrue(self.ns["sync_time"]())
        ntp.assert_called_once_with("10.1.88.5", 2)
        self.assertIn("NTP", self.ns["log"].call_args.args[0])

    def test_total_timeout_budget_and_no_false_success(self):
        self.ns["RUNTIME"]["ntp_servers"] = " ".join("10.1.88." + str(i) for i in range(1, 10))
        def timeout(server, limit):
            self.clock.elapsed += limit
            raise TimeoutError()
        query = mock.Mock(side_effect=timeout)
        self.ns["_query_ntp"] = query
        self.assertFalse(self.ns["sync_time"]())
        self.assertEqual(query.call_count, 4)
        self.assertEqual(self.clock.elapsed, 8)
        self.assertEqual(self.clock.sets, [])
        self.assertIn("未完成", self.ns["log"].call_args.args[0])

    def test_missing_clock_api_does_not_claim_sync_or_query(self):
        self.ns["time"] = types.SimpleNamespace(monotonic=lambda: 0)
        query = mock.Mock()
        self.ns["_query_http_date"] = query
        self.assertFalse(self.ns["sync_time"]())
        query.assert_not_called()

    def test_permission_failure_does_not_claim_success(self):
        self.ns["RUNTIME"]["ntp_servers"] = "10.1.88.4"
        self.ns["_query_ntp"] = mock.Mock(return_value=(1794190685, 0))
        self.clock.clock_settime = mock.Mock(side_effect=PermissionError())
        self.assertFalse(self.ns["sync_time"]())
        self.assertIn("未完成", self.ns["log"].call_args.args[0])

    def test_failed_sync_still_reaches_time_encoding_and_pppd(self):
        events = []
        self.ns["RUNTIME"]["ntp_servers"] = "10.1.88.4"
        def query(*_):
            events.append("time_query")
            raise TimeoutError()
        self.ns["_query_ntp"] = query
        self.ns["run_quiet"] = mock.Mock()
        self.ns["create_iface"] = lambda: True
        encode = self.ns["srun_encode_v4"]
        def start():
            events.append("pppd_start")
            encode(self.ns["RUNTIME"]["usr"])
            events.append("s4_encoded")
            return object(), 0
        self.ns["pppd_start"] = start
        self.ns["monitor"] = lambda *a, **k: (True, False)
        self.ns["post_setup"] = mock.Mock()
        self.ns["run"] = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout="default", stderr="")
        self.ns["_check_connectivity"] = lambda: True
        self.assertTrue(self.ns["pppoe_connect"]())
        self.assertEqual(events, ["time_query", "pppd_start", "s4_encoded"])

    def test_post_setup_completes_and_sets_up_timestamp_when_sync_fails(self):
        self.ns["run_quiet"] = mock.Mock(return_value=None)
        self.ns["run"] = lambda *a, **k: types.SimpleNamespace(returncode=1, stdout="", stderr="")
        self.ns["_ppp0_info"] = lambda *a, **k: ("192.0.2.1", None)
        self.ns["open"] = mock.mock_open()
        self.ns["os"] = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda _: False))
        self.ns["sync_time"] = mock.Mock(return_value=False)
        self.ns["post_setup"]()
        self.assertEqual(self.ns["PPP_UP_TS"], self.clock.wall)
        self.ns["sync_time"].assert_called_once_with("连接后")


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.ns = load_candidate()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.ns["CFG"] = str(Path(self.temp.name) / "srun.conf")

    def test_old_five_field_config_keeps_default_time_sources(self):
        pairs = {"USR": "demo", "PWD": "demo-pass", "PHY": "eth0", "DNS1": "10.1.1.1", "DNS2": "8.8.8.8"}
        Path(self.ns["CFG"]).write_text("\n".join(k+'="'+base64.b64encode(v.encode()).decode()+'"' for k,v in pairs.items()))
        self.ns["load_cfg"]()
        self.assertEqual(self.ns["RUNTIME"]["ntp_servers"], self.ns["DEFAULT_NTP_SERVERS"])
        self.assertEqual(self.ns["RUNTIME"]["usr"], "demo")

    def test_time_source_survives_account_save_and_reload(self):
        sources = "http://10.1.88.4/,10.1.88.5"
        self.ns["save_all_cfg"](ntp_servers=sources)
        self.ns["save_all_cfg"]("changed-user", "changed-pass", "eth9", "1.1.1.1", "8.8.8.8")
        self.ns["RUNTIME"]["ntp_servers"] = self.ns["DEFAULT_NTP_SERVERS"]
        self.ns["load_cfg"]()
        self.assertEqual(self.ns["RUNTIME"]["ntp_servers"], sources)
        self.assertEqual(self.ns["RUNTIME"]["usr"], "changed-user")
        self.assertEqual(self.ns["RUNTIME"]["phy"], "eth9")


if __name__ == "__main__":
    unittest.main()
