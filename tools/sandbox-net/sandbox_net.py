#!/usr/bin/env python3
"""The network of a bubblewrap sandbox that has none (tools/sandbox-net/README.md). Python standard library only.

A sandbox runs with its own, empty network namespace (bwrap --unshare-net): it cannot reach the host's abstract unix
sockets (X11, the session bus) and has no route out. What it may reach, it reaches through a folder of unix sockets that
the sandbox script binds into it, with one program on each side:

  proxy   on the host, started by the sandbox script. On DIR/proxy.sock an HTTP proxy that tunnels (CONNECT, port 443)
          and forwards (GET and HEAD of http://, port 80) to the hosts of an allow-list and refuses every other one. It
          never looks inside a tunnel. Besides: --reach PORT lets the sandbox connect to PORT on the host's 127.0.0.1
          (a local IC), and --publish [BIND:]PORT opens PORT on the host, which leads to PORT on the sandbox's 127.0.0.1
          (a gateway that the host's browser or a phone uses).
  bridge  in the sandbox, in front of the command: 127.0.0.1:3128 leads to the proxy, 127.0.0.1:PORT to the host's
          PORT, and the published ports lead out. Then it runs the command.

The sandbox sees DIR read-only, except DIR/publish, where it makes the sockets of the published ports. Whatever it
writes there, the host does not trust: see connect_sandbox_socket.

  sandbox_net.py proxy --dir DIR (--allow FILE | --discover) [--log FILE] [--reach PORT]... [--publish [BIND:]PORT]...
  sandbox_net.py bridge --dir DIR [--reach PORT]... [--publish [BIND:]PORT]... -- COMMAND...
"""
import argparse
import functools
import ipaddress
import os
import re
import shutil
import signal
import socket
import stat
import sys
import threading
import time
import urllib.parse

PROXY_PORT = 3128  # inside the sandbox, whose network namespace is private: the number can be fixed
ADDRESS_TIMEOUT = 5  # seconds to connect to one address
HEAD_TIMEOUT = 30  # seconds for a client to send its request line and headers
ACCEPT_RETRY = 0.5  # seconds to wait after a failed accept (no free descriptor, say) before trying again
MAX_CONNECTIONS = 100  # at a time, per listener
MAX_HEAD = 16384
LOG_FILE = None

LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST_NAME = re.compile(rf"{LABEL}(?:\.{LABEL})*")
# Addresses that carry an IPv4 address: it is that address that counts. (NAT64, and the deprecated ::a.b.c.d.)
NAT64 = ipaddress.ip_network("64:ff9b::/96")
IPV4_COMPATIBLE = ipaddress.ip_network("::/96")
LOCAL_NAT64 = ipaddress.ip_network("64:ff9b:1::/48")


def log(message, quiet=False):
    """To the log file, if there is one, and to the terminal unless quiet."""
    if LOG_FILE:
        with open(LOG_FILE, "a") as f:
            f.write(message + "\n")
    if not quiet:
        sys.stderr.write(f"sandbox-net: {message}\n")
        sys.stderr.flush()


# ---- host names and addresses ---------------------------------------------------------------------------------------


def clean_host(host):
    """The host as a plain lowercase DNS name without its final dot, or None. Nothing else may reach the allow-list or
    the resolver: a NUL ends a name for getaddrinfo but not for a comparison (`evil.example\\0.icp0.io` is `*.icp0.io`
    to the one and `evil.example` to the other), and the name is written to the log."""
    if not host.isascii():
        return None
    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if len(host) > 253 or not HOST_NAME.fullmatch(host):
        return None
    return host


def is_public(address):
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6:
        if ip in LOCAL_NAT64:
            return False
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and (ip in NAT64 or ip in IPV4_COMPATIBLE):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None:
            ip = embedded
    return ip.is_global


def is_own_address(address, family):
    """Whether the address is one of this machine's: it can be bound only if it is."""
    s = socket.socket(family, socket.SOCK_STREAM)
    try:
        s.bind((address.split("%")[0], 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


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
        """host is a clean_host."""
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
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(64)
    return s


def connect_unix(path):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(path)
    except OSError:
        s.close()
        raise
    return s


def connect_sandbox_socket(path):
    """Connect to a socket that the sandbox made. The sandbox can write where it is, so it can have put a symbolic link
    there, to the session bus, an agent or a container daemon of ours, and a plain connect would follow it. The path
    is opened without following links, checked to be a socket, and connected to through that descriptor, which stays
    what it was checked to be."""
    fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
    try:
        if not stat.S_ISSOCK(os.fstat(fd).st_mode):
            raise OSError(f"{path} is not a socket")
        return connect_unix(f"/proc/self/fd/{fd}")
    finally:
        os.close(fd)


def connect_tcp(host, port):
    s = socket.create_connection((host, port), timeout=ADDRESS_TIMEOUT)
    s.settimeout(None)
    return s


def connect_public(host, port):
    """A connection to host:port, but only to an address of the public internet that is not this machine's: a name on
    the allow-list must not lead to this machine or to its network. IPv4 is tried first, so that an IPv6 route that
    leads nowhere does not stall every connection."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    infos.sort(key=lambda info: info[0] == socket.AF_INET6)
    error = OSError(f"{host} has no address")
    for family, kind, proto, _, address in infos:
        if not is_public(address[0]):
            error = OSError(f"{host} is {address[0]}, which is not a public address")
            continue
        if is_own_address(address[0], family):
            error = OSError(f"{host} is {address[0]}, an address of this machine")
            continue
        s = None
        try:
            s = socket.socket(family, kind, proto)
            s.settimeout(ADDRESS_TIMEOUT)
            s.connect(address)
        except OSError as e:
            if s:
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
    """Run handler(connection) in a thread for every connection, for ever, at most MAX_CONNECTIONS at a time."""
    slots = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def run(conn):
        try:
            handler(conn)
        except Exception as e:  # one connection's trouble must not end the server
            log(f"connection failed: {e!r}")
        finally:
            conn.close()
            slots.release()

    while True:
        slots.acquire()
        conn = None
        try:
            conn, _ = listener.accept()
            threading.Thread(target=run, args=(conn,), daemon=True).start()
        except (OSError, RuntimeError) as e:  # no descriptor or thread to spare: wait, do not give up
            if conn:
                conn.close()
            slots.release()
            log(f"cannot take a connection: {e}")
            time.sleep(ACCEPT_RETRY)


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
    """The request line and headers (text), and what came after them. None if the client is too slow or says nothing."""
    data = b""
    conn.settimeout(HEAD_TIMEOUT)
    try:
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk or len(data) > MAX_HEAD:
                return None, b""
            data += chunk
    except OSError:
        return None, b""
    conn.settimeout(None)
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin-1"), rest


def split_host_port(target, default_port):
    host, colon, port = target.rpartition(":")
    if not colon:
        return target, default_port
    if not (port.isascii() and port.isdigit() and 0 < int(port) < 65536):
        raise ValueError("port")
    return host, int(port)


def origin_form(method, version, headers, url, host, port):
    """The request as the server itself takes it: the path instead of the whole URL, the Host of the URL (not the one
    the client wrote), and Connection: close, which asks the server to end after the one response. Whatever the client
    sends after this request goes to the same server, since the connection is to this host only."""
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    dropped = ("connection", "proxy-connection", "proxy-authorization", "host")
    kept = [h for h in headers if h.split(":")[0].strip().lower() not in dropped]
    host_header = f"Host: {host}" + (f":{port}" if port != 80 else "")
    return "\r\n".join([f"{method} {path} {version}", host_header] + kept + ["Connection: close", "", ""]).encode("latin-1")


def handle_proxy(conn, allow):
    head, rest = read_head(conn)
    if head is None:
        return
    request_line, *headers = head.split("\r\n")
    parts = request_line.split(" ")
    if len(parts) != 3:
        return reply(conn, "400 Bad Request", "not an HTTP request")
    method, target, version = parts
    if not target.isascii() or any(c <= " " or c == "\x7f" for c in target):
        return reply(conn, "400 Bad Request", "not a URL")
    url = None
    try:
        if method == "CONNECT":
            scheme, port_wanted = "https", 443
            raw_host, port = split_host_port(target, 443)
        elif target.lower().startswith("http://"):
            if method not in ("GET", "HEAD"):
                return reply(conn, "405 Method Not Allowed", "this proxy forwards GET and HEAD of http:// URLs only")
            scheme, port_wanted = "http", 80
            url = urllib.parse.urlsplit(target)
            raw_host, port = url.hostname or "", url.port or 80
        else:
            return reply(conn, "400 Bad Request", "this proxy takes CONNECT and http:// requests only")
    except ValueError:
        return reply(conn, "400 Bad Request", "not a URL")
    host = clean_host(raw_host)
    name = f"{scheme}://{host or ascii(raw_host)[:100]}:{port}"  # ascii(): the client's bytes do not reach the log as they are
    if host is None:
        log(f"REFUSED {name}: it is not a plain host name")
        return reply(conn, "403 Forbidden", f"sandbox-net: {name} is not a plain host name")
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
        upstream.sendall(origin_form(method, version, headers, url, host, port))
    if rest:
        upstream.sendall(rest)
    relay(conn, upstream)


# ---- the two sides --------------------------------------------------------------------------------------------------


def publish_port(spec):
    """[BIND:]PORT -> (the address to bind, the port)"""
    bind, colon, port = spec.rpartition(":")
    return (bind.strip("[]") if colon else "127.0.0.1"), int(port)


def sock(args, *names):
    return os.path.join(args.dir, *names)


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
    if args.publish:
        os.mkdir(sock(args, "publish"))  # the one folder that the sandbox may write in
    for spec in args.publish:
        bind, port = publish_port(spec)
        to_sandbox = forward_to(functools.partial(connect_sandbox_socket, sock(args, "publish", f"{port}.sock")))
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
        listeners.append((listen_unix(sock(args, "publish", f"{port}.sock")), to_gateway))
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
