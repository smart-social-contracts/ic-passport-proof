"""What a sandbox can reach, tried from inside it. check.sh runs this (with python3 -I -c, so that it needs no path in the
sandbox). Connects only; no byte is sent to an abstract socket.

  selftest.py [--abstract @name]... [--allowed HOST] [--refused HOST]

  --abstract  an abstract unix socket of the host (X11, the session bus): connecting to it must fail
  --allowed   a host the proxy must tunnel to. Without it the sandbox must have no proxy at all.
  --refused   a host the proxy must refuse
"""
import argparse
import socket
import sys

PROXY = ("127.0.0.1", 3128)


def connects_to_abstract(name):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect("\0" + name[1:])
        return True
    except OSError:
        return False
    finally:
        s.close()


def connects_to(address):
    try:
        socket.create_connection(address, timeout=5).close()
        return True
    except OSError:
        return False


def connect_through_proxy(host):
    """The status line the proxy answers a CONNECT with. Nothing is sent through the tunnel."""
    with socket.create_connection(PROXY, timeout=30) as s:
        s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        return s.recv(200).split(b"\r\n")[0].decode(errors="replace")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--abstract", action="append", default=[])
    parser.add_argument("--allowed")
    parser.add_argument("--refused")
    args = parser.parse_args(sys.argv[1:])
    failed = 0

    def check(what, ok, detail=""):
        nonlocal failed
        print(f"  {'ok  ' if ok else 'FAIL'} {what}{(': ' + detail) if detail else ''}")
        failed += not ok

    for name in args.abstract:
        check(f"cannot connect to the host's {name}", not connects_to_abstract(name))
    check("has no route out (1.1.1.1:443)", not connects_to(("1.1.1.1", 443)))
    if args.allowed:
        status = connect_through_proxy(args.allowed)
        check(f"the proxy tunnels to {args.allowed}", " 200 " in status, status)
        if args.refused:
            status = connect_through_proxy(args.refused)
            check(f"the proxy refuses {args.refused}", " 403 " in status, status)
    else:
        check("has no proxy", not connects_to(PROXY))
    return 1 if failed else 0


sys.exit(main())
