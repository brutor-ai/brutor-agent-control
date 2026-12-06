#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Docker socket a job of scripts/ci-local.sh sees: a proxy to the daemon's socket that labels
every container, network and volume the job creates, so that the run removes them when the job
ends, pass or fail, whatever created them (a step's `docker run`, Compose, a buildx builder, a
script, a test).

    ci_local_docker_proxy.py --listen /sock/docker.sock --upstream /var/run/docker.sock \\
        --label brutor.ci-local.run=<run> --label brutor.ci-local.job=<run>-<n>

Each connection carries one request to the daemon: the request's head is read, a create
(`POST [/v1.NN]/containers/create`, `/networks/create`, `/volumes/create`) has the labels merged
into its JSON body, every other request goes as it came, with `Connection: close` (so that no
second request on the connection passes unread), and the rest of the connection is copied both
ways as it is: the response, a stream (logs, events, a build), or a hijacked connection (attach,
exec, buildx's session and gRPC upgrades). Standard library only; it runs in the runner image.
"""

import argparse
import json
import os
import re
import socket
import sys
import threading
import time

CREATE = re.compile(r"^POST (?:/v[0-9.]+)?/(containers|networks|volumes)/create(?:\?\S*)? HTTP/1\.[01]$")
HEAD_LIMIT = 1 << 20
BODY_LIMIT = 64 << 20


def read_head(conn):
    """(the request's head without its blank line, the bytes read after it), or (None, b'')."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = conn.recv(65536)
        if not chunk:
            return None, b""
        buf += chunk
        if len(buf) > HEAD_LIMIT:
            raise ValueError("request head over %d bytes" % HEAD_LIMIT)
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head.decode("latin-1"), rest


def read_exact(conn, rest, n):
    while len(rest) < n:
        chunk = conn.recv(min(65536, n - len(rest)))
        if not chunk:
            raise ValueError("the body ended before its Content-Length")
        rest += chunk
    return rest[:n], rest[n:]


def read_chunked(conn, rest):
    """The decoded body of a chunked request, and the bytes after it."""
    body = b""
    while True:
        while b"\r\n" not in rest:
            chunk = conn.recv(65536)
            if not chunk:
                raise ValueError("the chunked body ended early")
            rest += chunk
        line, rest = rest.split(b"\r\n", 1)
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            while b"\r\n" not in rest:      # trailers end with a blank line
                chunk = conn.recv(65536)
                if not chunk:
                    break
                rest += chunk
            _, _, rest = rest.partition(b"\r\n")
            return body, rest
        data, rest = read_exact(conn, rest, size + 2)
        body += data[:-2]
        if len(body) > BODY_LIMIT:
            raise ValueError("create body over %d bytes" % BODY_LIMIT)


def free_port():
    """A port no listener of this network namespace holds (the proxy runs in the Docker host's)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("0.0.0.0", 0))
        return s.getsockname()[1]


def with_labels(body, labels, kind="containers", pick_port=None):
    doc = json.loads(body or b"{}")
    merged = dict(doc.get("Labels") or {})
    merged.update(labels)
    doc["Labels"] = merged
    if kind == "containers" and pick_port is not None:
        # `-p 127.0.0.1::5050` leaves the host port to Docker. Docker Desktop's choice is reachable
        # from the Mac but not from its Linux VM's own network, where the job runs (as on a
        # runner, the job asks 127.0.0.1:<port>); a port chosen here, in that network, is both.
        for bindings in ((doc.get("HostConfig") or {}).get("PortBindings") or {}).values():
            for b in bindings or []:
                if isinstance(b, dict) and not str(b.get("HostPort") or "").strip():
                    b["HostPort"] = str(pick_port())
    return json.dumps(doc).encode()


def headers_of(head):
    lines = head.split("\r\n")
    return lines[0], lines[1:]


def without(headers, *names):
    low = {n.lower() for n in names}
    return [h for h in headers if h.split(":", 1)[0].strip().lower() not in low]


def header(headers, name):
    for h in headers:
        k, _, v = h.partition(":")
        if k.strip().lower() == name:
            return v.strip()
    return ""


def rewrite(head, conn, rest, labels, pick_port=None):
    """The bytes to send upstream for this request, and what is left of the client's bytes."""
    line, hdrs = headers_of(head)
    upgrade = "upgrade" in header(hdrs, "connection").lower() or header(hdrs, "upgrade")
    m = CREATE.match(line)
    if m:
        if header(hdrs, "transfer-encoding").lower() == "chunked":
            body, rest = read_chunked(conn, rest)
        else:
            n = int(header(hdrs, "content-length") or 0)
            if n > BODY_LIMIT:
                raise ValueError("create body over %d bytes" % BODY_LIMIT)
            body, rest = read_exact(conn, rest, n)
        body = with_labels(body, labels, m.group(1), pick_port)
        hdrs = without(hdrs, "content-length", "transfer-encoding", "connection")
        hdrs += ["Content-Length: %d" % len(body), "Connection: close"]
        return ("\r\n".join([line] + hdrs) + "\r\n\r\n").encode("latin-1") + body, rest
    if not upgrade:
        hdrs = without(hdrs, "connection") + ["Connection: close"]
    return ("\r\n".join([line] + hdrs) + "\r\n\r\n").encode("latin-1"), rest


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def serve(conn, upstream, labels, pick_port=None):
    up = None
    try:
        head, rest = read_head(conn)
        if head is None:
            return
        out, rest = rewrite(head, conn, rest, labels, pick_port)
        up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        up.connect(upstream)
        up.sendall(out + rest)
        back = threading.Thread(target=pipe, args=(up, conn), daemon=True)
        back.start()
        pipe(conn, up)
        back.join()
    except (OSError, ValueError) as e:
        msg = ("ci-local docker proxy: %s" % e).encode()
        try:
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nConnection: close\r\n"
                         b"Content-Length: %d\r\n\r\n%s" % (len(msg), msg))
        except OSError:
            pass
    finally:
        for s in (conn, up):
            if s is not None:
                s.close()


def watch_parent(pid, listen):
    """Exit once the parent is gone (this process is then another's child): a ci-local killed
    outright leaves no job socket behind."""
    while os.getppid() == pid:
        time.sleep(1)
    try:
        os.unlink(listen)
    except OSError:
        pass
    os._exit(0)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    p.add_argument("--listen", required=True)
    p.add_argument("--upstream", default="/var/run/docker.sock")
    p.add_argument("--label", action="append", default=[], help="key=value, repeated")
    p.add_argument("--pick-ports", action="store_true",
                   help="choose each host port a create leaves to Docker, in this network namespace")
    p.add_argument("--parent", type=int,
                   help="end when this process (ci-local, which started it) is gone, however it ended")
    args = p.parse_args(argv)
    if args.parent:
        threading.Thread(target=watch_parent, args=(args.parent, args.listen), daemon=True).start()
    labels = dict(kv.split("=", 1) for kv in args.label)
    try:
        os.unlink(args.listen)
    except FileNotFoundError:
        pass
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(args.listen + ".tmp")
    os.chmod(args.listen + ".tmp", 0o666)
    os.replace(args.listen + ".tmp", args.listen)   # the socket appears whole, ready
    srv.listen(256)
    print("listening on %s" % args.listen, flush=True)
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn, args.upstream, labels, free_port if args.pick_ports else None),
                         daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
