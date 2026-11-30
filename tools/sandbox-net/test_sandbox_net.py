"""Tests of the allow-listing proxy and of the allow-lists. Run: python3 -m unittest discover -s tools/sandbox-net"""
import glob
import json
import os
import re
import socket
import tempfile
import threading
import unittest
import urllib.parse
from unittest import mock

import sandbox_net

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))


def allow_list(name):
    with open(os.path.join(HERE, "hosts", f"{name}.txt")) as f:
        return sandbox_net.AllowList(f.read())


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
        self.assertTrue(self.allow.allows("https", "GitHub.com."))

    def test_lookalikes_are_refused(self):
        for host in ["evilgithub.com", "github.com.evil.net", "gist.github.com", "github.co", "", "127.0.0.1"]:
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


def read_all(conn):
    data = b""
    while chunk := conn.recv(65536):
        data += chunk
    return data


class Echo:
    """A TCP server on 127.0.0.1 that answers every connection with what it received (up to the end of the headers
    for a request, or the first chunk), and remembers it."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.received = []
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        while True:
            conn, _ = self.listener.accept()
            data = conn.recv(65536)
            self.received.append(data)
            conn.sendall(b"echo:" + data)
            conn.close()


class ProxyTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.echo = Echo()
        allow = sandbox_net.AllowList("allowed.example\nhttp://plain.example")
        self.path = os.path.join(self.dir.name, "proxy.sock")
        listener = sandbox_net.listen_unix(self.path)
        handler = lambda conn: sandbox_net.handle_proxy(conn, allow)  # noqa: E731
        threading.Thread(target=sandbox_net.serve, args=(listener, handler), daemon=True).start()
        # The real connect_public refuses a loopback address; the tests' upstream is the echo server on one.
        for name, replacement in [("connect_public", lambda host, port: sandbox_net.connect_tcp("127.0.0.1", self.echo.port)),
                                  ("log", lambda message, quiet=False: None)]:
            patch = mock.patch.object(sandbox_net, name, replacement)
            patch.start()
            self.addCleanup(patch.stop)
        self.addCleanup(self.dir.cleanup)

    def connect(self):
        conn = sandbox_net.connect_unix(self.path)
        self.addCleanup(conn.close)
        return conn

    def ask(self, request):
        conn = self.connect()
        conn.sendall(request)
        return read_all(conn)

    def test_connect_to_an_allowed_host_tunnels(self):
        conn = self.connect()
        conn.sendall(b"CONNECT allowed.example:443 HTTP/1.1\r\nHost: allowed.example:443\r\n\r\n")
        self.assertTrue(conn.recv(100).startswith(b"HTTP/1.1 200"))
        conn.sendall(b"hello")
        self.assertEqual(read_all(conn), b"echo:hello")

    def test_connect_to_another_host_is_refused_and_named(self):
        answer = self.ask(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403"))
        self.assertIn(b"evil.example", answer)
        self.assertEqual(self.echo.received, [])

    def test_connect_to_another_port_is_refused(self):
        answer = self.ask(b"CONNECT allowed.example:22 HTTP/1.1\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403"))

    def test_plain_http_is_forwarded_to_the_server_in_origin_form(self):
        self.ask(b"GET http://plain.example/a/b?x=1 HTTP/1.1\r\nHost: plain.example\r\nProxy-Connection: keep-alive\r\nConnection: keep-alive\r\nAccept: */*\r\n\r\n")
        sent = self.echo.received[0].decode()
        self.assertTrue(sent.startswith("GET /a/b?x=1 HTTP/1.1\r\n"), sent)
        self.assertIn("Host: plain.example\r\n", sent)
        self.assertIn("Accept: */*\r\n", sent)
        self.assertIn("Connection: close\r\n", sent)
        self.assertNotIn("keep-alive", sent)

    def test_plain_http_to_a_host_listed_for_https_only_is_refused(self):
        answer = self.ask(b"GET http://allowed.example/ HTTP/1.1\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 403"))

    def test_a_request_that_is_not_for_a_proxy_is_refused(self):
        answer = self.ask(b"GET /index.html HTTP/1.1\r\nHost: allowed.example\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 400"))
        self.assertEqual(self.echo.received, [])

    def test_https_url_is_not_forwarded_as_plain_http(self):
        answer = self.ask(b"GET https://allowed.example/ HTTP/1.1\r\n\r\n")
        self.assertTrue(answer.startswith(b"HTTP/1.1 400"))


class ConnectPublicTest(unittest.TestCase):
    def test_an_address_of_this_machine_or_its_network_is_refused(self):
        for host in ["127.0.0.1", "localhost", "192.168.1.1", "10.0.0.1", "169.254.169.254"]:
            with self.assertRaises(OSError, msg=host):
                sandbox_net.connect_public(host, 443)


class ForwardingTest(unittest.TestCase):
    """--reach and --publish: a unix socket in front of a TCP port, and the other way round."""

    def test_unix_socket_to_tcp_port_and_back(self):
        echo = Echo()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "reach.sock")
            listener = sandbox_net.listen_unix(path)
            handler = sandbox_net.forward_to(lambda: sandbox_net.connect_tcp("127.0.0.1", echo.port))
            threading.Thread(target=sandbox_net.serve, args=(listener, handler), daemon=True).start()
            conn = sandbox_net.connect_unix(path)
            self.addCleanup(conn.close)
            conn.sendall(b"ping")
            self.assertEqual(read_all(conn), b"echo:ping")

    def test_publish_spec(self):
        self.assertEqual(sandbox_net.publish_port("8000"), ("127.0.0.1", 8000))
        self.assertEqual(sandbox_net.publish_port("0.0.0.0:8000"), ("0.0.0.0", 8000))


class AllowListsTest(unittest.TestCase):
    def test_every_sandbox_names_an_allow_list_that_exists(self):
        scripts = glob.glob(os.path.join(REPO, "**", "sandbox.sh"), recursive=True)
        named = {}
        for script in scripts:
            if os.sep + "spikes" + os.sep in script:  # phase 0 experiments, not maintained
                continue
            with open(script) as f:
                found = re.findall(r"^\s*net_start (\S+)", f.read(), re.M)
            if found:
                named[script] = found
        self.assertGreaterEqual(len(named), 5, named)
        for script, names in named.items():
            for name in names:
                self.assertTrue(os.path.exists(os.path.join(HERE, "hosts", f"{name}.txt")), f"{script}: {name}")

    def test_csca_update_may_reach_every_source_of_sources_json(self):
        allow = allow_list("csca-update")
        with open(os.path.join(REPO, "tools", "csca-update", "sources.json")) as f:
            sources = json.load(f)["sources"]
        self.assertGreaterEqual(len(sources), 4)
        for source in sources:
            url = urllib.parse.urlsplit(source["url"])
            self.assertTrue(allow.allows(url.scheme, url.hostname), source["url"])

    def test_hosts_are_listed_without_a_scheme_or_path(self):
        for path in glob.glob(os.path.join(HERE, "hosts", "*.txt")):
            with open(path) as f:
                for line in f:
                    line = line.split("#")[0].strip()
                    if line:
                        self.assertRegex(line, r"^(http://)?(\*\.)?[a-z0-9.-]+$", f"{path}: {line}")


if __name__ == "__main__":
    unittest.main()
