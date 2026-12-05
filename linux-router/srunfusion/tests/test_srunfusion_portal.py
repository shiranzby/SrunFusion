import importlib.util
import io
import json
from pathlib import Path
import socket
import subprocess
import sys
import textwrap
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("srunfusion_portal", ROOT / "src/srunfusion_portal.py")
portal = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(portal)

CONFIG = {
    "portal_url": "http://10.20.30.1",
    "username": "synthetic@stu.example",
    "password": "test-pwd",
    "ac_id": "auto",
    "resource_url": "https://campus.example/inside",
    "resource_marker": "campus-ok",
}
LINK = {"interface": "sta-test", "ipv4": "10.20.30.40"}


def payload(**fields):
    return 200, "", ("jsonp(" + json.dumps(fields) + ");").encode("utf-8")


class PortalTests(unittest.TestCase):
    def test_import_survives_python_without_gbk_codec(self):
        source = str(ROOT / "src" / "srunfusion_portal.py")
        script = textwrap.dedent(
            f"""
            import codecs
            import encodings
            import importlib.util

            codecs.unregister(encodings.search_function)
            codecs.register(lambda name: encodings.search_function(name)
                            if name != "gbk" else None)
            spec = importlib.util.spec_from_file_location("portal", {source!r})
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            assert len(module._RESTRICTED_PAGE_MARKERS) == 4
            """
        )
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_login_uses_independent_vector_and_ignores_redirect_destination(self):
        request = Mock(side_effect=[
            payload(error="not_online_error"),
            (302, "http://elsewhere.example/?ac_id=1", b""),
            payload(challenge="tok0123456789", client_ip=LINK["ipv4"], error="ok"),
            payload(error="ok"),
            payload(error="ok", user_name="synthetic@STU.EXAMPLE"),
            payload(error="not_online_error"),
        ])
        client = portal.PortalClient(CONFIG, get=request)
        self.assertFalse(client.online(LINK))
        self.assertEqual(client.authenticate(LINK, lambda: True), "1")
        self.assertTrue(client.online(LINK))
        client.logout(LINK, "1")
        calls = [call.args for call in request.call_args_list]
        routes = [urlsplit(args[0]) for args in calls]
        self.assertTrue(all(route.hostname == "10.20.30.1" for route in routes))
        self.assertTrue(all(call[1:] == ("sta-test", "10.20.30.40") for call in calls))
        self.assertEqual(routes[2].path, "/cgi-bin/get_challenge")
        self.assertEqual(routes[3].path, "/cgi-bin/srun_portal")
        fields = parse_qs(routes[3].query)
        self.assertEqual(fields["chksum"], ["3e4ba05a97038017a1573c11505b4a9ec5c6162e"])
        self.assertEqual(fields["password"], ["{MD5}650df9d1572f262501588abb0f7aad8f"])
        self.assertEqual(fields["info"], [
            "{SRBX1}HBtuQDsD/Pd5RMp9NAXdocCYvOCA+RHjNzV7mHjlOyITci7h8L1Cn/i481ljWzhJFHkyx9i"
            "6F4wmU4PphqUm4CcjQONQrb5YFryjpiFTcmi6XYzBqnrrQ53F4xzzz/cEv4ffpwFx6nLY0Ntp6Xi1U+R+/tY="
        ])
        self.assertEqual(parse_qs(routes[5].query)["action"], ["logout"])

    def test_login_does_not_submit_for_a_stale_link_or_different_portal_ipv4(self):
        for address, still_current, error in (
            (LINK["ipv4"], False, "link_changed"),
            ("10.20.30.41", True, "portal_source_mismatch"),
        ):
            with self.subTest(error=error):
                request = Mock(return_value=payload(challenge="synthetic", client_ip=address))
                client = portal.PortalClient(dict(CONFIG, ac_id="1"), get=request)
                with self.assertRaisesRegex(portal.PortalError, error):
                    client.authenticate(LINK, lambda: still_current)
                request.assert_called_once()
                self.assertIn("/get_challenge?", request.call_args.args[0])

    def test_other_online_account_is_not_treated_as_the_configured_account(self):
        request = Mock(return_value=payload(error="ok", user_name="synthetic@staff.example"))
        client = portal.PortalClient(CONFIG, get=request)
        with self.assertRaisesRegex(portal.PortalError, "^other_account_online$"):
            client.online(LINK)

    def test_online_status_separates_explicit_offline_from_unknown_responses(self):
        request = Mock(side_effect=[
            payload(error="not_online_error"),
            payload(error="not_online"),
            payload(error="ok", username="synthetic"),
            payload(error="login_error"),
            payload(error="ok", online_ip=LINK["ipv4"]),
        ])
        client = portal.PortalClient(CONFIG, get=request)
        self.assertFalse(client.online(LINK))
        self.assertFalse(client.online(LINK))
        self.assertTrue(client.online(LINK))
        for _ in range(2):
            with self.assertRaisesRegex(portal.PortalError, "^online_status_unknown$"):
                client.online(LINK)

    def test_ac_id_looks_at_the_second_portal_page_after_a_homepage_timeout(self):
        request = Mock(side_effect=[
            portal.PortalError("transport_unavailable"),
            (200, "", b'{"ac_id": "12"}'),
            payload(challenge="token"),
            payload(error="ok"),
        ])
        client = portal.PortalClient(CONFIG, get=request)
        self.assertEqual(client.authenticate(LINK, lambda: True), "12")
        final_url = urlsplit(request.call_args.args[0])
        self.assertEqual(parse_qs(final_url.query)["ac_id"], ["12"])

    def test_response_errors_do_not_return_raw_server_content(self):
        challenge = payload(challenge="token")
        request = Mock(side_effect=[challenge, payload(error=CONFIG["password"])])
        client = portal.PortalClient(dict(CONFIG, ac_id="1"), get=request)
        with self.assertRaisesRegex(portal.PortalError, "^login_rejected$"):
            client.authenticate(LINK, lambda: True)
        request = Mock(return_value=(200, "", CONFIG["password"].encode("utf-8")))
        with self.assertRaisesRegex(portal.PortalError, "^invalid_response$"):
            portal.PortalClient(CONFIG, get=request).online(LINK)

    def test_resource_probe_checks_the_actual_resource_url_and_expected_marker(self):
        request = Mock(side_effect=[
            (200, "", b"campus-ok"),
            (200, "", b"wrong site"),
            (302, "http://10.20.30.1", b"campus-ok"),
        ])
        client = portal.PortalClient(CONFIG, get=request)
        self.assertTrue(client.resource_ready(LINK))
        self.assertFalse(client.resource_ready(LINK))
        self.assertFalse(client.resource_ready(LINK))
        request.assert_called_with("https://campus.example/inside", "sta-test", "10.20.30.40")

    def test_http_200_with_known_access_restriction_is_not_campus_content(self):
        request = Mock(side_effect=[
            (200, "", "校园页面：访问受限".encode("utf-8")),
            (200, "", "校园页面：该业务仅限校园网内访问".encode("gbk")),
            (200, "", "校园页面".encode("gbk")),
        ])
        client = portal.PortalClient(dict(CONFIG, resource_marker="校园页面"), get=request)
        self.assertFalse(client.resource_ready(LINK))
        self.assertFalse(client.resource_ready(LINK))
        self.assertTrue(client.resource_ready(LINK))

    def test_http_200_ignores_restricted_strings_inside_script_tags(self):
        html = (
            "<html><head><title>数字资源导航</title></head><body>"
            "<main id='main'>OK</main>"
            "<script>function OnlyIntranet(){"
            "layer.alert('该业务仅限校园网内访问',{icon:4,title:'访问受限'});"
            "}</script></body></html>"
        ).encode("utf-8")
        client = portal.PortalClient(dict(CONFIG, resource_marker=""), get=Mock(return_value=(200, "", html)))
        self.assertTrue(client.resource_ready(LINK))

        visible_restricted = (
            "<html><body><p>该业务仅限校园网内访问：访问受限</p></body></html>"
        ).encode("utf-8")
        client2 = portal.PortalClient(dict(CONFIG, resource_marker=""), get=Mock(return_value=(200, "", visible_restricted)))
        self.assertFalse(client2.resource_ready(LINK))


class PortalTransportTests(unittest.TestCase):
    def test_ipv4_and_device_binding_precede_http_connect(self):
        wire = Mock()
        wire.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n"
        )
        endpoint = ("192.0.2.1", 80)
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", endpoint)]
        with patch.object(portal.socket, "SO_BINDTODEVICE", 25, create=True), \
                patch.object(portal.socket, "socket", return_value=wire), \
                patch.object(portal.socket, "getaddrinfo", return_value=addresses):
            self.assertEqual(portal.bound_get("http://192.0.2.1/login", "sta-test", "10.20.30.40"),
                             (200, "", b"{}"))
        self.assertEqual([call[0] for call in wire.method_calls[:4]], [
            "settimeout", "setsockopt", "bind", "connect",
        ])
        wire.setsockopt.assert_any_call(socket.SOL_SOCKET, 25, b"sta-test\0")
        wire.bind.assert_called_once_with(("10.20.30.40", 0))
        wire.connect.assert_called_once_with(endpoint)
        wire.sendall.assert_called_once()

    def test_failed_device_bind_never_connects_through_another_interface(self):
        wire = Mock()
        wire.setsockopt.side_effect = PermissionError("private interface detail")
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.1", 80))]
        with patch.object(portal.socket, "SO_BINDTODEVICE", 25, create=True), \
                patch.object(portal.socket, "socket", return_value=wire), \
                patch.object(portal.socket, "getaddrinfo", return_value=addresses):
            with self.assertRaisesRegex(portal.PortalError, "^transport_unavailable$"):
                portal.bound_get("http://192.0.2.1/login", "sta-test", "10.20.30.40")
        wire.connect.assert_not_called()
        wire.close.assert_called_once()

    def test_raw_reads_share_the_deadline_even_when_the_header_keeps_dripping(self):
        current = [0.]

        class DrippingHeader(io.BytesIO):
            def readinto(self, buffer):
                current[0] += 1
                return super().readinto(memoryview(buffer)[:1])

        wire = Mock()
        wire.makefile.return_value = DrippingHeader(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("192.0.2.1", 80))]
        with patch.object(portal.socket, "SO_BINDTODEVICE", 25, create=True), \
                patch.object(portal.socket, "socket", return_value=wire), \
                patch.object(portal.socket, "getaddrinfo", return_value=addresses), \
                patch.object(portal.time, "monotonic", side_effect=lambda: current[0]):
            with self.assertRaisesRegex(portal.PortalError, "^transport_unavailable$"):
                portal.bound_get("http://192.0.2.1/status", "sta-test", "10.20.30.40")
        self.assertEqual([call.args[0] for call in wire.settimeout.call_args_list], [3., 3., 2., 1.])
        wire.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
