"""Tests of the allow-listing proxy, of its helpers and of the allow-lists.
Run: python3 -m unittest discover -s tools/sandbox-net

Every socket that a test reads has a timeout (SOCKET_TIMEOUT), so that a proxy that does the wrong thing fails a test
instead of making it wait for ever."""
import errno
import glob
import json
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

import sandbox_net

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SOCKET_TIMEOUT = 5


def read_all(conn):
    if conn.gettimeout() is None:
        conn.settimeout(SOCKET_TIMEOUT)
    data = b""
    while chunk := conn.recv(65536):
        data += chunk
    return data


def run_handler(handler, conn):
    """What serve() does with a connection."""
    try:
        handler(conn)
    finally:
        conn.close()


class SocketCase(unittest.TestCase):
    """A test with the proxy's log in self.logged."""

    def setUp(self):
        self.logged = []
        patch = mock.patch.object(sandbox_net, "log", lambda message, quiet=False: self.logged.append(message))
        patch.start()
        self.addCleanup(patch.stop)


class Echo:
    """A TCP server on 127.0.0.1 that answers every connection with what it received, and remembers it."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.received = []
        self.connections = 0
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            conn, _ = self.listener.accept()
            self.connections += 1
            try:
                conn.settimeout(SOCKET_TIMEOUT)
                data = conn.recv(65536)
                self.received.append(data)
                conn.sendall(b"echo:" + data)
            except OSError:
                pass
            conn.close()


# ---- host names ----------------------------------------------------------------------------------------------------


class CleanHostTest(unittest.TestCase):
    def test_plain_names_are_taken(self):
        self.assertEqual(sandbox_net.clean_host("github.com"), "github.com")
        self.assertEqual(sandbox_net.clean_host("GitHub.COM"), "github.com")
        self.assertEqual(sandbox_net.clean_host("github.com."), "github.com")  # the final dot says the same
        self.assertEqual(sandbox_net.clean_host("xn--mnchen-3ya.example"), "xn--mnchen-3ya.example")
        self.assertEqual(sandbox_net.clean_host("a-b.c1.example"), "a-b.c1.example")
        self.assertEqual(sandbox_net.clean_host("a" * 63 + ".example"), "a" * 63 + ".example")

    def test_everything_else_is_not_a_name(self):
        hostile = [
            "evil.example\x00.icp0.io", "evil.example\x00", "evil.example\t.icp0.io", "evil .icp0.io",
            "evil.example\r\n", "evil.example\n.icp0.io", "a\x1b[31m.example", "evil.example\x7f", "evil.example\x0b",
            "münchen.example", "Kelvin.example", "evil.example․icp0.io",  # a U-label, a Kelvin sign
            "evil.example..", "", ".", "..", "-a.example", "a-.example", "a_b.example", "a" * 64 + ".example",
            "x." * 130 + "x", "[::1]", "::1", "evil.example:443", "evil.example/", "evil.example@a.icp0.io", "a b",
        ]
        for host in hostile:
            self.assertIsNone(sandbox_net.clean_host(host), repr(host))


class AllowListTest(unittest.TestCase):
    def setUp(self):
        self.allow = sandbox_net.AllowList("""
            # a comment
            github.com      # with a comment after it
            *.icp0.io
            icp0.io
            http://cert.example.org
        """)

    def test_exact_host(self):
        self.assertTrue(self.allow.allows("https", "github.com"))

    def test_lookalikes_are_refused(self):
        for host in ["evilgithub.com", "github.com.evil.net", "gist.github.com", "github.co", "127.0.0.1"]:
            self.assertFalse(self.allow.allows("https", host), host)

    def test_wildcard_is_for_subdomains(self):
        self.assertTrue(self.allow.allows("https", "abc-cai.icp0.io"))
        self.assertTrue(self.allow.allows("https", "a.b.icp0.io"))
        self.assertTrue(self.allow.allows("https", "icp0.io"))  # listed on its own line
        self.assertFalse(self.allow.allows("https", "evilicp0.io"))
        self.assertFalse(sandbox_net.AllowList("*.icp0.io").allows("https", "icp0.io"))

    def test_http_and_https_are_separate(self):
        self.assertTrue(self.allow.allows("http", "cert.example.org"))
        self.assertFalse(self.allow.allows("https", "cert.example.org"))
        self.assertFalse(self.allow.allows("http", "github.com"))


# ---- the proxy ------------------------------------------------------------------------------------------------------


class ProxyCase(SocketCase):
    """The proxy on a unix socket, with an echo server instead of the internet behind it."""

    allow_list = "allowed.example\n*.icp0.io\nhttp://plain.example"

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.echo = Echo()
        allow = sandbox_net.AllowList(self.allow_list)
        self.path = os.path.join(self.dir.name, "proxy.sock")
        listener = sandbox_net.listen_unix(self.path)
        self.addCleanup(listener.close)
        handler = lambda conn: sandbox_net.handle_proxy(conn, allow)  # noqa: E731
        threading.Thread(target=sandbox_net.serve, args=(listener, handler), daemon=True).start()
        # The real connect_public refuses a loopback address; the upstream here is the echo server on one.
        patch = mock.patch.object(sandbox_net, "connect_public", lambda host, port: sandbox_net.connect_tcp("127.0.0.1", self.echo.port))
        patch.start()
        self.addCleanup(patch.stop)

    def connect(self):
        conn = sandbox_net.connect_unix(self.path)
        conn.settimeout(SOCKET_TIMEOUT)
        self.addCleanup(conn.close)
        return conn

    def ask(self, request):
        conn = self.connect()
        conn.sendall(request)
        return read_all(conn)

    def assertRefused(self, request, status=b"HTTP/1.1 40"):
        answer = self.ask(request)
        self.assertTrue(answer.startswith(status), answer)
        self.assertEqual(self.echo.connections, 0, "the proxy connected upstream")
        return answer


class ProxyTest(ProxyCase):
    def test_connect_to_an_allowed_host_tunnels(self):
        conn = self.connect()
        conn.sendall(b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
        self.assertTrue(conn.recv(100).startswith(b"HTTP/1.1 200"))
        conn.sendall(b"hello")
        self.assertEqual(read_all(conn), b"echo:hello")

    def test_a_name_is_taken_in_its_plain_form(self):
        for target in [b"ALLOWED.example:443", b"allowed.example.:443", b"Sub.ICP0.io:443"]:
            conn = self.connect()
            conn.sendall(b"CONNECT " + target + b" HTTP/1.1\r\n\r\n")
            self.assertTrue(conn.recv(100).startswith(b"HTTP/1.1 200"), target)

    def test_connect_to_another_host_is_refused_and_named(self):
        answer = self.assertRefused(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n", b"HTTP/1.1 403")
        self.assertIn(b"evil.example", answer)

    def test_connect_to_another_port_is_refused(self):
        self.assertRefused(b"CONNECT allowed.example:22 HTTP/1.1\r\n\r\n", b"HTTP/1.1 403")

    def test_a_request_that_is_not_for_a_proxy_is_refused(self):
        self.assertRefused(b"GET /index.html HTTP/1.1\r\nHost: allowed.example\r\n\r\n", b"HTTP/1.1 400")
        self.assertRefused(b"GET https://allowed.example/ HTTP/1.1\r\n\r\n", b"HTTP/1.1 400")

    def test_a_client_that_says_nothing_is_dropped(self):
        with mock.patch.object(sandbox_net, "HEAD_TIMEOUT", 0.3):
            conn = self.connect()
            self.assertEqual(read_all(conn), b"")  # the proxy closed it; without a timeout this times out instead

    def test_a_name_with_bytes_that_are_not_part_of_one_is_refused_before_the_list(self):
        # The reproduced escape: `*.icp0.io` matched `example.com\0.icp0.io`, and getaddrinfo cut the name at the NUL.
        hostile = [
            b"example.com\x00.icp0.io", b"example.com\x00.icp0.io.", b"example.com\t.icp0.io", b"example.com\x0b.icp0.io",
            b"example.com\x1b[2J.icp0.io", b"example.com\xa0.icp0.io", b"example.com\xff.icp0.io", b"\xc3\xa9.icp0.io",
            b"example.com\x7f.icp0.io", b"[::1]", b"127.0.0.1", b"..icp0.io", b"-.icp0.io", b"a_b.icp0.io",
        ]
        for host in hostile:
            for request in (b"CONNECT " + host + b":443 HTTP/1.1\r\n\r\n", b"GET http://" + host + b"/ HTTP/1.1\r\n\r\n"):
                answer = self.ask(request)
                self.assertFalse(answer.startswith(b"HTTP/1.1 200"), request)
                self.assertTrue(answer.startswith(b"HTTP/1.1 40"), request)
        self.assertEqual(self.echo.connections, 0, "the proxy connected upstream")
        self.assertTrue(all(m.isprintable() for m in self.logged), self.logged)  # no ESC, NL or NUL of the client's in a log line

    def test_spaces_and_line_ends_in_the_request_line_are_refused(self):
        for request in [b"CONNECT example.com evil.icp0.io:443 HTTP/1.1\r\n\r\n", b"CONNECT a.icp0.io:443 HTTP/1.1 x\r\n\r\n",
                        b"CONNECT a.icp0.io:443\r\n\r\n"]:
            self.assertRefused(request)

    def test_a_host_is_not_hidden_in_the_userinfo_or_the_path_of_a_url(self):
        for url in [b"http://plain.example@evil.example/", b"http://plain.example%40evil.example/", b"http://evil.example#@plain.example/",
                    b"http://evil.example?@plain.example/", b"http://plain.example:80@evil.example/", b"http://plain.example\\@evil.example/"]:
            self.assertRefused(b"GET " + url + b" HTTP/1.1\r\n\r\n", b"HTTP/1.1 40")


class PlainHttpTest(ProxyCase):
    def test_get_is_forwarded_to_the_server_in_origin_form(self):
        self.ask(b"GET http://plain.example/a/b?x=1 HTTP/1.1\r\nHost: plain.example\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n")
        sent = self.echo.received[0].decode()
        self.assertTrue(sent.startswith("GET /a/b?x=1 HTTP/1.1\r\n"), sent)
        self.assertIn("Accept: */*\r\n", sent)
        self.assertIn("Connection: close\r\n", sent)
        self.assertNotIn("keep-alive", sent)

    def test_the_host_header_is_the_one_of_the_url(self):
        self.ask(b"GET http://plain.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n")
        sent = self.echo.received[0].decode()
        self.assertIn("\r\nHost: plain.example\r\n", sent)
        self.assertNotIn("evil.example", sent)

    def test_head_is_forwarded(self):
        self.ask(b"HEAD http://plain.example/ HTTP/1.1\r\n\r\n")
        self.assertTrue(self.echo.received[0].startswith(b"HEAD / HTTP/1.1\r\n"))

    def test_other_methods_are_refused(self):
        for method in [b"POST", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE", b"GET\x00"]:
            self.assertRefused(method + b" http://plain.example/ HTTP/1.1\r\nContent-Length: 0\r\n\r\n")

    def test_a_host_listed_for_https_only_is_refused_over_http(self):
        self.assertRefused(b"GET http://allowed.example/ HTTP/1.1\r\n\r\n", b"HTTP/1.1 403")

    def test_another_port_is_refused(self):
        self.assertRefused(b"GET http://plain.example:8080/ HTTP/1.1\r\n\r\n", b"HTTP/1.1 403")


# ---- addresses ------------------------------------------------------------------------------------------------------


def addrinfo(address, port=443):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    return (family, socket.SOCK_STREAM, 6, "", (address, port))


class AddressTest(SocketCase):
    def test_what_is_public(self):
        for address in ["8.8.8.8", "2001:4860:4860::8888", "64:ff9b::808:808", "::ffff:8.8.8.8", "2002:808:808::"]:
            self.assertTrue(sandbox_net.is_public(address), address)

    def test_what_is_not(self):
        for address in [
            "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "::", "fe80::1%eth0", "fc00::1",
            "::ffff:127.0.0.1", "::ffff:10.0.0.1",  # IPv4-mapped
            "64:ff9b::7f00:1", "64:ff9b::a00:1", "64:ff9b::c0a8:101", "64:ff9b:1::1",  # NAT64 to a private IPv4, and the local one
            "::7f00:1", "::a00:1", "::c0a8:101", "::127.0.0.1",  # IPv4-compatible
            "2002:7f00:1::", "2002:a00:1::",  # 6to4 of 127.0.0.1 and 10.0.0.1
        ]:
            self.assertFalse(sandbox_net.is_public(address), address)

    def test_an_address_that_is_not_public_is_not_connected_to(self):
        echo = Echo()
        for address in ["127.0.0.1", "::1", "::ffff:127.0.0.1", "64:ff9b::7f00:1", "::7f00:1"]:
            infos = [addrinfo(address, echo.port)]
            with mock.patch.object(sandbox_net.socket, "getaddrinfo", lambda *a, **k: infos):
                with self.assertRaisesRegex(OSError, "not a public address"):
                    sandbox_net.connect_public("allowed.example", echo.port)
        # The connect, if it was made, was accepted by now.
        time.sleep(0.3)
        self.assertEqual(echo.connections, 0)

    def test_an_address_of_this_machine_is_not_connected_to(self):
        infos = [addrinfo("8.8.8.8")]
        with mock.patch.object(sandbox_net.socket, "getaddrinfo", lambda *a, **k: infos), \
                mock.patch.object(sandbox_net, "is_own_address", lambda address, family: True), \
                mock.patch.object(sandbox_net.socket.socket, "connect", side_effect=AssertionError("connected")):
            with self.assertRaisesRegex(OSError, "an address of this machine"):
                sandbox_net.connect_public("allowed.example", 443)

    def test_is_own_address(self):
        self.assertTrue(sandbox_net.is_own_address("127.0.0.1", socket.AF_INET))
        self.assertFalse(sandbox_net.is_own_address("203.0.113.7", socket.AF_INET))  # TEST-NET-3

    def test_ipv4_is_tried_before_ipv6(self):
        infos = [addrinfo("2001:4860:4860::8888"), addrinfo("8.8.8.8"), addrinfo("2001:4860:4860::8844"), addrinfo("8.8.4.4")]
        with mock.patch.object(sandbox_net.socket, "getaddrinfo", lambda *a, **k: list(infos)), \
                mock.patch.object(sandbox_net, "is_own_address", lambda address, family: False), \
                mock.patch.object(sandbox_net.socket.socket, "connect", side_effect=OSError("down")) as connect:
            with self.assertRaises(OSError):
                sandbox_net.connect_public("allowed.example", 443)
        self.assertEqual([c.args[0][0] for c in connect.call_args_list],
                         ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"])


# ---- what the sandbox writes ---------------------------------------------------------------------------------------


class SandboxSocketTest(SocketCase):
    """connect_sandbox_socket: the sandbox can write the folder, so it can have put a link to one of our sockets there."""

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.accepted = []
        self.listeners = {}

    def listen(self, name):
        path = os.path.join(self.dir.name, name)
        listener = sandbox_net.listen_unix(path)
        self.addCleanup(listener.close)

        def accept():
            while True:
                conn, _ = listener.accept()
                self.accepted.append(name)
                conn.sendall(b"hello from " + name.encode())
                conn.close()

        threading.Thread(target=accept, daemon=True).start()
        return path

    def test_a_socket_is_connected_to(self):
        path = self.listen("real.sock")
        conn = sandbox_net.connect_sandbox_socket(path)
        self.addCleanup(conn.close)
        self.assertEqual(read_all(conn), b"hello from real.sock")

    def test_a_link_to_a_socket_of_ours_is_not_followed(self):
        ours = self.listen("host-only.sock")  # the session bus, an agent, a container daemon
        link = os.path.join(self.dir.name, "publish-1234.sock")
        os.symlink(ours, link)
        with self.assertRaises(OSError):
            sandbox_net.connect_sandbox_socket(link)
        time.sleep(0.3)
        self.assertEqual(self.accepted, [], "the proxy reached the socket behind the link")

    def test_a_relative_link_and_a_link_to_a_link_are_not_followed_either(self):
        ours = self.listen("host-only.sock")
        os.symlink(os.path.basename(ours), os.path.join(self.dir.name, "relative.sock"))
        os.symlink(os.path.join(self.dir.name, "relative.sock"), os.path.join(self.dir.name, "twice.sock"))
        for name in ["relative.sock", "twice.sock"]:
            with self.assertRaises(OSError):
                sandbox_net.connect_sandbox_socket(os.path.join(self.dir.name, name))
        time.sleep(0.3)
        self.assertEqual(self.accepted, [])

    def test_what_is_not_a_socket_is_not_connected_to(self):
        regular = os.path.join(self.dir.name, "file")
        open(regular, "w").close()
        folder = os.path.join(self.dir.name, "folder")
        os.mkdir(folder)
        for path in [regular, folder, os.path.join(self.dir.name, "missing")]:
            with self.assertRaises(OSError):
                sandbox_net.connect_sandbox_socket(path)

    def test_a_published_port_leads_to_the_socket_and_not_to_a_link(self):
        for make_link in (False, True):
            self.accepted.clear()
            name = "link.sock" if make_link else "real2.sock"
            if make_link:
                os.symlink(self.listen("host-only2.sock"), os.path.join(self.dir.name, name))
            else:
                self.listen(name)
            handler = sandbox_net.forward_to(lambda: sandbox_net.connect_sandbox_socket(os.path.join(self.dir.name, name)))
            client, server = socket.socketpair()
            self.addCleanup(client.close)
            threading.Thread(target=run_handler, args=(handler, server), daemon=True).start()
            data = read_all(client)
            if make_link:
                self.assertEqual((data, self.accepted), (b"", []))
            else:
                self.assertEqual(data, b"hello from real2.sock")


# ---- serving --------------------------------------------------------------------------------------------------------


class FakeListener:
    """accept() raises what it is told to, or returns a connection, then waits."""

    def __init__(self, *events):
        self.events = list(events)
        self.idle = threading.Event()

    def accept(self):
        if self.events:
            event = self.events.pop(0)
            if isinstance(event, Exception):
                raise event
            return event, None
        self.idle.wait()


class ServeTest(SocketCase):
    def start(self, listener, handler):
        threading.Thread(target=sandbox_net.serve, args=(listener, handler), daemon=True).start()

    def test_a_failed_accept_does_not_end_the_listener(self):
        # Reproduced with ulimit -n 32: EMFILE once, and the proxy took no connection any more.
        served = threading.Event()
        client, server = socket.socketpair()
        self.addCleanup(client.close)
        with mock.patch.object(sandbox_net, "ACCEPT_RETRY", 0.01):
            self.start(FakeListener(OSError(errno.EMFILE, "Too many open files"), OSError(errno.ENFILE, "x"), server), lambda conn: served.set())
            self.assertTrue(served.wait(SOCKET_TIMEOUT), "the connection after the failures was not served")

    def test_no_more_than_the_maximum_are_served_at_a_time(self):
        pairs = [socket.socketpair() for _ in range(3)]
        for client, _ in pairs:
            self.addCleanup(client.close)
        release = threading.Event()
        started = []
        self.addCleanup(release.set)

        def handler(conn):
            started.append(conn)
            release.wait(SOCKET_TIMEOUT)

        with mock.patch.object(sandbox_net, "MAX_CONNECTIONS", 2):
            self.start(FakeListener(*[server for _, server in pairs]), handler)
            time.sleep(0.5)
            self.assertEqual(len(started), 2, "the third connection was served while two were")
            release.set()
            deadline = time.time() + SOCKET_TIMEOUT
            while len(started) < 3 and time.time() < deadline:
                time.sleep(0.05)
            self.assertEqual(len(started), 3, "the third connection was not served when a slot was free")


class ListenTest(unittest.TestCase):
    def test_the_address_decides_the_family(self):
        v4 = sandbox_net.listen_tcp("127.0.0.1", 0)
        self.addCleanup(v4.close)
        self.assertEqual(v4.family, socket.AF_INET)
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            self.skipTest("no IPv6 on this machine")
        v6 = sandbox_net.listen_tcp("::1", 0)
        self.addCleanup(v6.close)
        self.assertEqual(v6.family, socket.AF_INET6)

    def test_publish_spec(self):
        self.assertEqual(sandbox_net.publish_port("8000"), ("127.0.0.1", 8000))
        self.assertEqual(sandbox_net.publish_port("0.0.0.0:8000"), ("0.0.0.0", 8000))
        self.assertEqual(sandbox_net.publish_port(":::8000"), ("::", 8000))
        self.assertEqual(sandbox_net.publish_port("[::1]:8000"), ("::1", 8000))

    def test_unix_socket_to_tcp_port_and_back(self):
        echo = Echo()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "reach.sock")
            listener = sandbox_net.listen_unix(path)
            self.addCleanup(listener.close)
            handler = sandbox_net.forward_to(lambda: sandbox_net.connect_tcp("127.0.0.1", echo.port))
            threading.Thread(target=sandbox_net.serve, args=(listener, handler), daemon=True).start()
            conn = sandbox_net.connect_unix(path)
            self.addCleanup(conn.close)
            conn.sendall(b"ping")
            self.assertEqual(read_all(conn), b"echo:ping")


# ---- the shell part and the lists ----------------------------------------------------------------------------------


def sandbox_scripts():
    return [p for p in glob.glob(os.path.join(REPO, "**", "sandbox.sh"), recursive=True)
            if os.sep + "node_modules" + os.sep not in p and os.sep + "spikes" + os.sep not in p]


class NetShTest(unittest.TestCase):
    def bash(self, script):
        done = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60, cwd=HERE)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_descriptors_are_closed_before_bwrap_gets_them(self):
        out = self.bash(f". '{HERE}/net.sh'; exec 7</; exec 8</dev/null; net_close_fds; "
                        "for fd in 7 8; do [ -e /proc/self/fd/$fd ] && echo open $fd; done; [ -e /proc/self/fd/2 ] && echo kept 2")
        self.assertEqual(out.split(), ["kept", "2"])

    def test_the_socket_folder_is_read_only_and_the_scripts_too(self):
        # Without --publish nothing of the folder is writable; with it, only publish/.
        out = self.bash(f". '{HERE}/net.sh'; net_start sdk; printf '%s\\n' \"${{NET_BWRAP[@]}}\"").split("\n")
        self.assertEqual(out[0], "--ro-bind")
        self.assertEqual(out[2], "/run/ipp-net")
        self.assertNotIn("--bind", out)
        out = self.bash(f". '{HERE}/net.sh'; net_start sdk --publish 127.0.0.1:0; printf '%s\\n' \"${{NET_BWRAP[@]}}\"").split("\n")
        binds = [i for i, word in enumerate(out) if word == "--bind"]
        self.assertEqual([(out[i + 1].endswith("/publish"), out[i + 2]) for i in binds], [(True, "/run/ipp-net/publish")])
        mounted = {out[i + 1] for i, word in enumerate(out) if word == "--ro-bind" and out[i + 1] == out[i + 2]}
        for script in sandbox_scripts():
            self.assertIn(script, mounted, f"{script} is not mounted read-only")
        self.assertIn(HERE, mounted)
        self.assertIn(os.path.join(REPO, "canisters", "scripts", "deploy-hardware-key.sh"), mounted)  # it asks for a PIN, here

    def test_every_sandbox_script_is_among_those_that_net_sh_finds(self):
        for script in sandbox_scripts():
            depth = os.path.relpath(script, REPO).count(os.sep)
            self.assertLessEqual(depth, 2, f"{script}: net.sh looks two folders deep")

    def test_no_sandbox_script_writes_a_file_from_the_host(self):
        # The folders they bind are writable by sandboxed code: a link planted there would make the script, which
        # runs on the host, write wherever it points.
        redirect = re.compile(r"(?<![0-9&<>])>{1,2}\s*[\"']?\$")
        for script in sandbox_scripts() + [os.path.join(HERE, "net.sh")]:
            with open(script) as f:
                for number, line in enumerate(f, 1):
                    if not line.lstrip().startswith("#"):
                        self.assertIsNone(redirect.search(line), f"{script}:{number}: {line.strip()}")


    def test_the_port_that_a_sandbox_may_reach_does_not_come_from_a_file(self):
        # sdk/sandbox.sh used to read it from canisters.json, which the canisters sandbox wrote.
        for script in sandbox_scripts():
            with open(script) as f:
                for number, line in enumerate(f, 1):
                    if "--reach" in line and not line.lstrip().startswith("#"):
                        self.assertNotRegex(line, r"(?i)json|python|cat |<", f"{script}:{number}: {line.strip()}")


class AllowListsTest(unittest.TestCase):
    def test_every_sandbox_names_an_allow_list_that_exists(self):
        named = {}
        for script in sandbox_scripts():
            with open(script) as f:
                found = re.findall(r"^\s*net_start (\S+)", f.read(), re.M)
            if found:
                named[script] = found
        self.assertGreaterEqual(len(named), 5, named)
        for script, names in named.items():
            for name in names:
                self.assertTrue(os.path.exists(os.path.join(HERE, "hosts", f"{name}.txt")), f"{script}: {name}")

    def test_csca_update_may_reach_every_source_of_sources_json(self):
        with open(os.path.join(HERE, "hosts", "csca-update.txt")) as f:
            allow = sandbox_net.AllowList(f.read())
        with open(os.path.join(REPO, "tools", "csca-update", "sources.json")) as f:
            sources = json.load(f)["sources"]
        self.assertGreaterEqual(len(sources), 4)
        for source in sources:
            url = urllib.parse.urlsplit(source["url"])
            self.assertTrue(allow.allows(url.scheme, sandbox_net.clean_host(url.hostname)), source["url"])

    def test_hosts_are_listed_as_plain_names_without_a_scheme_or_path(self):
        for path in glob.glob(os.path.join(HERE, "hosts", "*.txt")):
            with open(path) as f:
                for line in f:
                    line = line.split("#")[0].strip()
                    if line:
                        self.assertRegex(line, r"^(http://)?(\*\.)?[a-z0-9.-]+$", f"{path}: {line}")
                        self.assertIsNotNone(sandbox_net.clean_host(line.replace("http://", "").replace("*.", "")), f"{path}: {line}")


if __name__ == "__main__":
    unittest.main()
