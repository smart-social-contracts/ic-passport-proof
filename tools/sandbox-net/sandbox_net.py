#!/usr/bin/env python3
"""The network of a bubblewrap sandbox that has none (tools/sandbox-net/README.md). Python standard library only.

A sandbox runs with its own, empty network namespace (bwrap --unshare-net): it cannot reach the host's abstract unix
sockets (X11, the session bus) and has no route out. What it may reach, it reaches through a folder of unix sockets that
the sandbox script binds into it, with one program on each side:

  proxy   on the host, started by the sandbox script. On DIR/proxy.sock an HTTP proxy that tunnels (CONNECT, port 443)
          and forwards (http://, port 80) to the hosts of an allow-list and refuses every other one. It never looks
          inside a tunnel. Besides: --reach PORT lets the sandbox connect to PORT on the host's 127.0.0.1 (a local IC),
          and --publish [BIND:]PORT opens PORT on the host, which leads to PORT on the sandbox's 127.0.0.1 (a gateway
          that the host's browser or a phone uses).
  bridge  in the sandbox, in front of the command: 127.0.0.1:3128 leads to the proxy, 127.0.0.1:PORT to the host's
          PORT, and the published ports lead out. Then it runs the command.

  sandbox_net.py proxy --dir DIR (--allow FILE | --discover) [--log FILE] [--reach PORT]... [--publish [BIND:]PORT]...
  sandbox_net.py bridge --dir DIR [--reach PORT]... [--publish [BIND:]PORT]... -- COMMAND...
"""
import argparse
import functools
import ipaddress
import os
import shutil
import signal
import socket
import sys
import threading
import time
import urllib.parse

PROXY_PORT = 3128  # inside the sandbox, whose network namespace is private: the number can be fixed
CONNECT_TIMEOUT = 20
MAX_HEAD = 16384
LOG_FILE = None


def log(message, quiet=False):
    """To the log file, if there is one, and to the terminal unless quiet."""
    if LOG_FILE:
        with open(LOG_FILE, "a") as f:
            f.write(message + "\n")
    if not quiet:
        sys.stderr.write(f"sandbox-net: {message}\n")
        sys.stderr.flush()


# ---- the allow-list -------------------------------------------------------------------------------------------------


class AllowList:
    """One host per line. `host` is for https (CONNECT to port 443); `http://host` for plain http (port 80). `*.host`
    stands for every subdomain, not for host itself. `#` starts a comment."""

    def __init__(self, text):
        self.patterns = {"https": [], "http": []}
        for line in text.splitlines():
            line = line.split("#")[0].strip().lower()
            if line.startswith("http://"):
                self.patterns["http"].append(line[len("http://"):])
            elif line:
                self.patterns["https"].append(line)

    def allows(self, scheme, host):
        host = host.lower().rstrip(".")
        for pattern in self.patterns[scheme]:
            if host == pattern or (pattern.startswith("*.") and host.endswith(pattern[1:])):
                return True
        return False


class AllowEverything:
    """--discover: to find out which hosts a build needs. Everything is logged."""

    def allows(self, scheme, host):
        return True


# ---- sockets --------------------------------------------------------------------------------------------------------


def listen_unix(path):
    s = socket.socket(socket.AF_UNIX)
    s.bind(path)
    s.listen(64)
    return s


def listen_tcp(host, port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)
    return s


def connect_unix(path):
    s = socket.socket(socket.AF_UNIX)
    s.connect(path)
    return s


def connect_tcp(host, port):
    s = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    s.settimeout(None)
    return s


def connect_public(host, port):
    """A connection to host:port, but only to an address of the public internet: a name on the allow-list must not
    lead to this machine or to its network."""
    error = OSError(f"{host} has no address")
    for family, kind, proto, _, address in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        if not ipaddress.ip_address(address[0].split("%")[0]).is_global:
            error = OSError(f"{host} is {address[0]}, which is not a public address")
            continue
        s = socket.socket(family, kind, proto)
        s.settimeout(CONNECT_TIMEOUT)
        try:
            s.connect(address)
        except OSError as e:
            s.close()
            error = e
            continue
        s.settimeout(None)
        return s
    raise error


def copy(source, destination):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            destination.sendall(data)
    except OSError:
        pass
    try:
        destination.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def relay(a, b):
    """Copy in both directions until both have finished, then close b (the caller closes a)."""
    back = threading.Thread(target=copy, args=(b, a), daemon=True)
    back.start()
    copy(a, b)
    back.join()
    b.close()


def serve(listener, handler):
    """Run handler(connection) in a thread for every connection, for ever."""
    def run(conn):
        try:
            handler(conn)
        except Exception as e:  # one connection's trouble must not end the server
            log(f"connection failed: {e!r}")
        finally:
            conn.close()

    while True:
        conn, _ = listener.accept()
        threading.Thread(target=run, args=(conn,), daemon=True).start()


def forward_to(connect):
    """A handler that connects the client to whatever connect() opens."""
    def handler(conn):
        try:
            upstream = connect()
        except OSError as e:
            log(f"cannot connect: {e}")
            return
        relay(conn, upstream)

    return handler


# ---- the proxy ------------------------------------------------------------------------------------------------------


def reply(conn, status, text):
    body = (text + "\n").encode()
    head = f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    conn.sendall(head.encode() + body)


def read_head(conn):
    """The request line and headers (text), and what came after them."""
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk or len(data) > MAX_HEAD:
            return None, b""
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


def split_host_port(target, default_port):
    host, colon, port = target.rpartition(":")
    if not colon or not port.isdigit():
        return target.strip("[]"), default_port
    return host.strip("[]"), int(port)


def origin_form(method, version, headers, url):
    """The request as the server itself takes it: the path instead of the whole URL, and Connection: close. The close
    matters: it makes this connection one request to this one host, so that a client cannot send a request for another
    host over it."""
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    dropped = ("connection", "proxy-connection", "proxy-authorization")
    kept = [h for h in headers if h.split(":")[0].strip().lower() not in dropped]
    return "\r\n".join([f"{method} {path} {version}"] + kept + ["Connection: close", "", ""]).encode("latin-1")


def handle_proxy(conn, allow):
    head, rest = read_head(conn)
    if head is None:
        return
    request_line, *headers = head.split("\r\n")
    parts = request_line.split(" ")
    if len(parts) != 3:
        return reply(conn, "400 Bad Request", "not an HTTP request")
    method, target, version = parts
    url = None
    if method == "CONNECT":
        scheme, port_wanted = "https", 443
        host, port = split_host_port(target, 443)
    elif target.lower().startswith("http://"):
        scheme, port_wanted = "http", 80
        url = urllib.parse.urlsplit(target)
        host, port = url.hostname or "", url.port or 80
    else:
        return reply(conn, "400 Bad Request", "this proxy takes CONNECT and http:// requests only")
    name = f"{scheme}://{host}:{port}"
    if port != port_wanted or not allow.allows(scheme, host):
        log(f"REFUSED {name}: it is not on this sandbox's allow-list")
        return reply(conn, "403 Forbidden", f"sandbox-net: {name} is not on this sandbox's allow-list")
    try:
        upstream = connect_public(host, port)
    except OSError as e:
        log(f"FAILED {name}: {e}")
        return reply(conn, "502 Bad Gateway", f"sandbox-net: {name}: {e}")
    log(f"allowed {name}", quiet=True)
    if url is None:
        conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    else:
        upstream.sendall(origin_form(method, version, headers, url))
    if rest:
        upstream.sendall(rest)
    relay(conn, upstream)


# ---- the two sides --------------------------------------------------------------------------------------------------


def publish_port(spec):
    """[BIND:]PORT -> (the address to bind, the port)"""
    bind, colon, port = spec.rpartition(":")
    return (bind if colon else "127.0.0.1"), int(port)


def sock(args, name):
    return os.path.join(args.dir, name)


def run_proxy(args):
    global LOG_FILE
    LOG_FILE = args.log
    if args.discover:
        allow = AllowEverything()
        print("sandbox-net: DISCOVERY MODE: every host is allowed. Pin the hosts in the allow-list, then run without it.", file=sys.stderr)
    else:
        with open(args.allow) as f:
            allow = AllowList(f.read())
    listeners = [(listen_unix(sock(args, "proxy.sock")), functools.partial(handle_proxy, allow=allow))]
    for port in args.reach:
        to_host = forward_to(functools.partial(connect_tcp, "127.0.0.1", port))
        listeners.append((listen_unix(sock(args, f"reach-{port}.sock")), to_host))
    for spec in args.publish:
        bind, port = publish_port(spec)
        to_sandbox = forward_to(functools.partial(connect_unix, sock(args, f"publish-{port}.sock")))
        listeners.append((listen_tcp(bind, port), to_sandbox))
    for listener, handler in listeners:
        threading.Thread(target=serve, args=(listener, handler), daemon=True).start()
    open(sock(args, "ready"), "w").close()  # for the sandbox script, which waits for it
    # The sandbox script ends in `exec bwrap`, so its process, our parent, lasts as long as the sandbox does.
    # (A background process of a script ignores Ctrl-C, so this is how the proxy ends, whatever ends the sandbox.)
    parent = os.getppid()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    try:
        while os.getppid() == parent:
            time.sleep(0.2)
    finally:
        shutil.rmtree(args.dir, ignore_errors=True)


def run_bridge(args, command):
    to_proxy = forward_to(functools.partial(connect_unix, sock(args, "proxy.sock")))
    listeners = [(listen_tcp("127.0.0.1", PROXY_PORT), to_proxy)]
    for port in args.reach:
        to_host = forward_to(functools.partial(connect_unix, sock(args, f"reach-{port}.sock")))
        listeners.append((listen_tcp("127.0.0.1", port), to_host))
    for spec in args.publish:
        _, port = publish_port(spec)
        to_gateway = forward_to(functools.partial(connect_tcp, "127.0.0.1", port))
        listeners.append((listen_unix(sock(args, f"publish-{port}.sock")), to_gateway))
    if os.fork() == 0:
        # The child serves, and ends with the sandbox: when the command ends, so does the sandbox's first process.
        for listener, handler in listeners:
            threading.Thread(target=serve, args=(listener, handler), daemon=True).start()
        threading.Event().wait()
    # Python ignores these two signals; the command must not inherit that.
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    signal.signal(signal.SIGXFSZ, signal.SIG_DFL)
    os.execvp(command[0], command)


def main(argv):
    command = []
    if "--" in argv:
        split = argv.index("--")
        argv, command = argv[:split], argv[split + 1:]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("role", choices=["proxy", "bridge"])
    parser.add_argument("--dir", required=True)
    parser.add_argument("--reach", action="append", type=int, default=[])
    parser.add_argument("--publish", action="append", default=[])
    parser.add_argument("--allow")
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--log")
    args = parser.parse_args(argv)
    if args.role == "proxy":
        if bool(args.allow) == args.discover:
            parser.error("proxy takes an allow-list (--allow FILE) or --discover")
        run_proxy(args)
    else:
        if not command:
            parser.error("bridge takes the command to run after --")
        run_bridge(args, command)


if __name__ == "__main__":
    main(sys.argv[1:])
