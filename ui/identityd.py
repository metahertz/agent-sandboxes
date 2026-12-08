#!/usr/bin/env python3
"""Which program in a workspace's container opened a connection to its nono
proxy: nono's process-identity webhook (network.process_policy, identity
source "webhook"; a nono with that feature, see docs/process-rules.md).

The container's nono proxy runs on the host, as the UI's user; the programs
connecting to it run in the container's network and PID namespaces, owned by
another user, so it can't look them up in /proc itself. This can:

  POST /identify {"peer": "172.30.5.2:41234", "local": "172.30.5.1:3128"}
  -> {"processes": [{"pid", "exe", "sha256", "ancestors"}]}

1. the container whose address is the peer's (Docker's API: its main
   process's PID);
2. that process's /proc/<pid>/net/tcp{,6}: the container's own connection
   table, where the client's socket is the row peer -> local;
3. every process in that network namespace holding that socket (after a
   fork() there can be several; nono requires all of them to be allowed);
4. for each: the executable as the container sees it, its SHA-256, and its
   parents' executables up to the container's first process.

[] when it can't tell; nono then refuses connections a rule covers.

Runs as root, but with only CAP_SYS_PTRACE (reading other users' /proc/<pid>/fd
and exe) and CAP_DAC_READ_SEARCH, no network, a read-only system
(systemd/agent-sandboxes-identity.service). The socket is the proxy user's
group's only: nothing in a sandbox, container or VM can reach it.
"""

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler

DOCKER_SOCK = "/var/run/docker.sock"
SOCK = "/run/agent-sandboxes-identity/identity.sock"
MAX_ANCESTORS = 64
MAX_BODY = 4096
CONTAINER_TTL = 10          # seconds a container address map is trusted before re-reading it
HASH_CACHE_MAX = 1024

_lock = threading.Lock()
_containers: dict[str, int] = {}     # IP -> PID of the container's main process
_containers_at = 0.0
_hashes: dict[tuple, str] = {}


# ----------------------------------------------------------------- Docker

class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path: str):
        super().__init__("localhost", timeout=5)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(5)
        s.connect(self._path)
        self.sock = s


def docker_get(path: str):
    c = _UnixHTTP(DOCKER_SOCK)
    try:
        c.request("GET", path)
        r = c.getresponse()
        if r.status != 200:
            raise OSError(f"docker {path}: {r.status}")
        return json.loads(r.read())
    finally:
        c.close()


def refresh_containers() -> dict[str, int]:
    out: dict[str, int] = {}
    for c in docker_get("/containers/json"):
        try:
            info = docker_get(f"/containers/{c['Id']}/json")
        except (OSError, ValueError):
            continue
        pid = info.get("State", {}).get("Pid") or 0
        if not pid:
            continue
        for net in (info.get("NetworkSettings", {}).get("Networks") or {}).values():
            for key in ("IPAddress", "GlobalIPv6Address"):
                if ip := net.get(key):
                    out[str(ipaddress.ip_address(ip))] = pid
    return out


def container_pid(ip: str) -> int | None:
    """The main process of the container with this address (cached, re-read on a miss)."""
    global _containers, _containers_at
    with _lock:
        fresh = time.monotonic() - _containers_at < CONTAINER_TTL
        if ip in _containers and fresh:
            return _containers[ip]
    try:
        m = refresh_containers()
    except (OSError, ValueError) as e:
        print(f"identityd: docker: {e}", file=sys.stderr)
        return None
    with _lock:
        _containers, _containers_at = m, time.monotonic()
        return m.get(ip)


# ----------------------------------------------------------------- /proc

def hex_addr(s: str) -> tuple[ipaddress._BaseAddress, int]:
    """'0100007F:1F90' or 32 hex digits + port, each 32-bit word printed as a native int."""
    ip, port = s.split(":")
    raw = b"".join(int(ip[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(ip), 8))
    return ipaddress.ip_address(raw), int(port, 16)


def canon(addr: ipaddress._BaseAddress) -> ipaddress._BaseAddress:
    return addr.ipv4_mapped or addr if addr.version == 6 else addr


def socket_inode(ns_pid: int, peer: tuple, local: tuple) -> int | None:
    """The inode of the row peer -> local in that process's network namespace."""
    want = ((canon(peer[0]), peer[1]), (canon(local[0]), local[1]))
    for table in ("tcp", "tcp6"):
        try:
            with open(f"/proc/{ns_pid}/net/{table}") as f:
                next(f)
                for line in f:
                    cols = line.split()
                    if len(cols) < 10:
                        continue
                    (la, lp), (ra, rp) = hex_addr(cols[1]), hex_addr(cols[2])
                    if ((canon(la), lp), (canon(ra), rp)) == want and cols[9] != "0":
                        return int(cols[9])
        except (OSError, ValueError, StopIteration):
            continue
    return None


def ns_id(pid: int, kind: str) -> int | None:
    try:
        return os.stat(f"/proc/{pid}/ns/{kind}").st_ino
    except OSError:
        return None


def exe_of(pid: int) -> str:
    try:
        return os.readlink(f"/proc/{pid}/exe").removesuffix(" (deleted)")
    except OSError:
        return "?"


def ppid_of(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/stat") as f:
            stat = f.read()
        return int(stat[stat.rindex(")") + 2:].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def sha256_of(pid: int) -> str | None:
    path = f"/proc/{pid}/exe"
    try:
        st = os.stat(path)
        key = (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)
        with _lock:
            if key in _hashes:
                return _hashes[key]
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1 << 16):
                h.update(chunk)
        digest = h.hexdigest()
        with _lock:
            if len(_hashes) >= HASH_CACHE_MAX:
                _hashes.clear()
            _hashes[key] = digest
        return digest
    except OSError:
        return None


def ancestors(pid: int, pidns: int | None) -> list[str]:
    """Parents' executables, nearest first, while still inside the container."""
    out = []
    cur = pid
    for _ in range(MAX_ANCESTORS):
        pp = ppid_of(cur)
        if not pp or ns_id(pp, "pid") != pidns:
            break
        out.append(exe_of(pp))
        cur = pp
    return out


def identify(peer: str, local: str) -> list[dict]:
    try:
        p_ip, p_port = peer.rsplit(":", 1)
        l_ip, l_port = local.rsplit(":", 1)
        p = (ipaddress.ip_address(p_ip.strip("[]")), int(p_port))
        l = (ipaddress.ip_address(l_ip.strip("[]")), int(l_port))
    except ValueError:
        return []
    root = container_pid(str(canon(p[0])))
    if not root:
        return []
    inode = socket_inode(root, p, l)
    if inode is None:
        return []
    netns, pidns = ns_id(root, "net"), ns_id(root, "pid")
    target = f"socket:[{inode}]"
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        if ns_id(pid, "net") != netns:
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except OSError:
            continue
        for fd in fds:
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") == target:
                    found.append({"pid": pid, "exe": exe_of(pid), "sha256": sha256_of(pid),
                                  "ancestors": ancestors(pid, pidns)})
                    break
            except OSError:
                continue
    return found


# ----------------------------------------------------------------- server

class Handler(BaseHTTPRequestHandler):
    server_version = "agent-sandboxes-identity"

    def address_string(self):
        return "unix"

    def log_message(self, fmt, *args):
        pass

    def do_POST(self):
        if self.path != "/identify":
            return self._send(404, {"error": "POST /identify"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("too long")
            body = json.loads(self.rfile.read(n) or b"{}")
            peer, local = str(body["peer"]), str(body["local"])
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": "expected {peer, local}"})
        t = time.monotonic()
        procs = identify(peer, local)
        print(f"identify peer={peer} local={local} pids={[x['pid'] for x in procs]} "
              f"exe={','.join(x['exe'] for x in procs) or '?'} ms={(time.monotonic() - t) * 1000:.0f}", flush=True)
        self._send(200, {"processes": procs})

    def _send(self, code: int, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--socket", default=SOCK)
    args = ap.parse_args()
    try:
        os.unlink(args.socket)
    except FileNotFoundError:
        pass
    # rw for the service's group (the proxy's user's: systemd's Group=), no
    # one else; it has no CAP_CHOWN, so the group comes from the process.
    old = os.umask(0o117)
    srv = Server(args.socket, Handler)
    os.umask(old)
    print(f"identityd: listening on {args.socket}", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
