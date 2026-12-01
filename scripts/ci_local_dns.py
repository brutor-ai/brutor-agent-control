#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The resolver the jobs of scripts/ci-local.sh ask, as a GitHub-hosted Ubuntu runner's
systemd-resolved answers: every name under `.localhost` (and `localhost` itself) is the loopback
address (`localhost` is a special-use domain name reserved for loopback), and every other question
goes to the Docker host's own resolver.
A plain container resolves `egress-destination.localhost` nowhere, and a test that names a
loopback server that way fails there and nowhere else.

    ci_local_dns.py --listen 127.0.0.53 [--upstream <address>]

The upstream defaults to the first nameserver of /etc/resolv.conf. UDP and TCP, standard library
only; it runs in the runner image, in the Docker host's network.
"""

import argparse
import socket
import socketserver
import struct
import sys
import threading

TYPE_A, TYPE_AAAA, TYPE_ANY, CLASS_IN = 1, 28, 255, 1


def parse_question(msg):
    """(id, flags, qname (lower case, no trailing dot), qtype, qclass, end of the question), or None."""
    if len(msg) < 12:
        return None
    qid, flags, qd = struct.unpack(">HHH", msg[:6])
    if qd != 1 or flags & 0x8000:
        return None
    i, labels = 12, []
    while True:
        if i >= len(msg):
            return None
        n = msg[i]
        if n & 0xC0:
            return None
        i += 1
        if n == 0:
            break
        labels.append(msg[i:i + n].decode("ascii", "replace").lower())
        i += n
    if i + 4 > len(msg):
        return None
    qtype, qclass = struct.unpack(">HH", msg[i:i + 4])
    return qid, flags, ".".join(labels), qtype, qclass, i + 4


def is_loopback_name(name):
    return name == "localhost" or name.endswith(".localhost")


def loopback_answer(msg, parsed):
    """The answer to a question about a loopback name: A 127.0.0.1, AAAA ::1, others no data."""
    qid, flags, name, qtype, qclass, end = parsed
    answers = []
    if qclass == CLASS_IN and qtype in (TYPE_A, TYPE_ANY):
        answers.append(struct.pack(">HHHIH", 0xC00C, TYPE_A, CLASS_IN, 0, 4) + socket.inet_aton("127.0.0.1"))
    if qclass == CLASS_IN and qtype in (TYPE_AAAA, TYPE_ANY):
        answers.append(struct.pack(">HHHIH", 0xC00C, TYPE_AAAA, CLASS_IN, 0, 16) + socket.inet_pton(socket.AF_INET6, "::1"))
    rd = flags & 0x0100
    head = struct.pack(">HHHHHH", qid, 0x8000 | 0x0400 | rd | 0x0080, 1, len(answers), 0, 0)
    return head + msg[12:end] + b"".join(answers)


def forward_udp(msg, upstream):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(5)
        s.sendto(msg, (upstream, 53))
        data, _ = s.recvfrom(65535)
        return data


def forward_tcp(msg, upstream):
    with socket.create_connection((upstream, 53), timeout=5) as s:
        s.sendall(struct.pack(">H", len(msg)) + msg)
        n = struct.unpack(">H", _read(s, 2))[0]
        return _read(s, n)


def _read(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("the upstream closed the connection")
        buf += chunk
    return buf


def answer(msg, upstream, tcp=False):
    parsed = parse_question(msg)
    if parsed and is_loopback_name(parsed[2]):
        return loopback_answer(msg, parsed)
    return forward_tcp(msg, upstream) if tcp else forward_udp(msg, upstream)


def nameserver(path="/etc/resolv.conf"):
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver" and ":" not in parts[1]:
                return parts[1]
    raise SystemExit("ci_local_dns: no IPv4 nameserver in %s" % path)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    p.add_argument("--listen", default="127.0.0.53")
    p.add_argument("--port", type=int, default=53)
    p.add_argument("--upstream")
    args = p.parse_args(argv)
    upstream = args.upstream or nameserver()
    if upstream == args.listen:
        raise SystemExit("ci_local_dns: the upstream is this resolver")

    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            data, sock = self.request
            try:
                sock.sendto(answer(data, upstream), self.client_address)
            except OSError:
                pass

    class TCP(socketserver.StreamRequestHandler):
        def handle(self):
            try:
                n = struct.unpack(">H", self.rfile.read(2))[0]
                out = answer(self.rfile.read(n), upstream, tcp=True)
                self.wfile.write(struct.pack(">H", len(out)) + out)
            except (OSError, struct.error):
                pass

    socketserver.ThreadingUDPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    udp = socketserver.ThreadingUDPServer((args.listen, args.port), UDP)
    tcp = socketserver.ThreadingTCPServer((args.listen, args.port), TCP)
    threading.Thread(target=tcp.serve_forever, daemon=True).start()
    print("resolving on %s:%d, upstream %s" % (args.listen, args.port, upstream), flush=True)
    udp.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
