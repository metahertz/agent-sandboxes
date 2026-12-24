#!/usr/bin/env python3
"""Agent Sandboxes network proxies (system unit agent-sandboxes-proxy).

The parts of the workspaces' network paths that run outside nono, kept out
of the web UI so that restarting the UI doesn't cut Claude's or the
containers' connections:
  - the HTTP API bridge (127.0.0.2:7100), for tokens on plain-HTTP APIs, and
    for Google grants whose checks need more than nono's endpoint rules
    (ui/gbroker.py: one Gmail label), which it sends on to Google over TLS;
  - each workspace's port filter (127.0.0.1:<sandbox port - 1000>), nono's
    upstream_proxy when the allowlist has host:port entries or the workspace
    has tokens this service swaps in itself (Discord, Slack): for their
    hosts it terminates TLS and replaces the placeholder in request headers
    and in the client's WebSocket frames;
  - for Container network "Same as Claude": the container's nono proxy on
    its Docker gateway, and 127.0.0.1:<sandbox port> forwarded to the
    container (MCP and the UI's sandbox view);
  - for microVM workspaces: the VM's nono proxy on 127.0.0.1:<sandbox port -
    2000>, and the vsock listener (port 3128) that the VMs' only way out
    goes through: the guest's CID, which the host assigns, picks the workspace.

What runs follows the workspace files the UI writes (workspaces/*.env and
policies): rescanned every RESCAN seconds, and at once when the UI asks on
the control socket ($XDG_RUNTIME_DIR/agent-sandboxes/proxyd.sock: one JSON
request, one JSON reply). Per-connection decisions (allowed ports, token
upstreams) read the files each time. The container proxies' profiles, CAs
and passwords are the UI's to write; this only runs them.

Stdlib only. Restarting it drops the connections open through it.
"""

import asyncio
import collections
import ipaddress
import json
import os
import re
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import (CONTAINER_PROXY_PORT, HTTP_BRIDGE, MAX_HEAD, NAME_RE, NONO_LOGS, PROXYD_SOCK, RUNTIME,  # noqa: E402
                    VM_BROWSER_PORT, VM_RELAY_PORT, all_ws, container_ca_paths, container_filtered, container_net,
                    container_password_path, container_profile_path, die_with_parent, egress_port, is_dormant,
                    is_microvm, load_policy, load_ws, parse_net_entry, proxyd_source_version, token_meta, unsafe_ip,
                    vm_browser, vm_cid, vm_proxy_port, wants_ws_proxy)
from common import CONTAINER_PROXY_SECRETS, substitution_tokens, substitutions  # noqa: E402
from common import APPROVALS, APPROVAL_TIMEOUT, ROOT, approval_sock  # noqa: E402
from common import claude_endpoint  # noqa: E402
import netpolicy  # noqa: E402
import keypolicy  # noqa: E402
import gbroker  # noqa: E402
import builds  # noqa: E402
import mailbox  # noqa: E402

BROKER_LOG = NONO_LOGS.parent / "google-broker.log"   # one JSON line per decision (no tokens, no query values)
BROKER_HOSTS = {"gmail.googleapis.com", "www.googleapis.com"}
TLS = ssl.create_default_context()


VERSION = proxyd_source_version()
STARTED = time.time()
RESCAN = 10                     # seconds between checks of the workspace files
egress_listeners: dict[str, asyncio.Server] = {}
bridge_server: asyncio.Server | None = None
problems: dict[tuple[str, str], str] = {}      # (workspace, part) -> current error
logged: set[tuple[str, str]] = set()
denied: dict[str, int] = {}                     # port-filter denials per workspace since start
# Requests with the tokens swapped here, per token: the token's audit view (ui/server.py)
token_requests: dict[str, collections.deque] = {}
denied_recent: dict[str, collections.deque] = {}  # the port filter's last denials, per workspace (Access tab)
sync_lock = asyncio.Lock()


def problem(name: str, part: str, msg: str | None):
    """Remember what's wrong with one part of a workspace (None: nothing now).
    Logged once, if it's still so at the next attempt: e.g. while the UI
    recreates a container, Docker holds its port for a moment."""
    key = (name, part)
    if msg is None:
        problems.pop(key, None)
        logged.discard(key)
    elif problems.get(key) != msg:
        problems[key] = msg
        logged.discard(key)
    elif key not in logged:
        logged.add(key)
        print(msg, flush=True)


# --------------------------------------------------------------- egress port filter
# nono's proxy allowlists hosts but not ports. When a workspace has host:port
# allow entries its profile sets this as nono's upstream_proxy: nono checks
# the host as usual, then sends us "CONNECT host:port" (plain HTTP too), and
# we refuse ports those entries don't list. Only nono's proxy can reach this
# listener: the sandbox may connect to its own open_port and the proxy alone.

def host_matches(pattern: str, host: str) -> bool:
    return host == pattern or pattern.startswith("*.") and host.endswith(pattern[1:])


def egress_allowed(name: str, host: str, port: int) -> bool:
    """Entries naming this exact host decide, else wildcard ones; one without
    a port allows any (nono already allowed the host itself)."""
    entries = [parse_net_entry(x, "", True) for x in load_policy(name)["network"]["allow"]
               if not netpolicy.is_url_entry(x)]       # path rules: nono's own (allow_domain endpoints)
    hits = [e for e in entries if e[0] == host] or [e for e in entries if host_matches(e[0], host)]
    return not hits or any(not lo or lo <= port <= hi for _, lo, hi in hits)


async def egress_connect(host: str, port: int, tls: bool = False):
    """Like nono, never this host or link-local, also when a name resolves there.
    tls: verified TLS to host (the bridge's Google requests)."""
    infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addrs = [i for i in infos if not unsafe_ip(ipaddress.ip_address(i[4][0].split("%")[0]))]
    if not addrs:
        raise OSError(f"{host} resolves to this host or link-local only")
    err = None
    for family, _, _, _, sockaddr in addrs:
        try:
            return await asyncio.wait_for(asyncio.open_connection(
                sockaddr[0], port, **({"ssl": TLS, "server_hostname": host} if tls else {})), 15)
        except (OSError, asyncio.TimeoutError) as e:
            err = e
    raise OSError(str(err))


async def handle_egress(reader, w, name: str):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        m = re.match(rb"CONNECT (\S+):([0-9]{1,5}) HTTP/1\.[01]\r\n", head)
        if not m:
            w.write(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            return
        host, port = m[1].decode("latin-1").strip("[]").lower(), int(m[2])
        try:
            host = ipaddress.ip_address(host).compressed
        except ValueError:
            pass
        if not egress_allowed(name, host, port):
            denied[name] = denied.get(name, 0) + 1
            denied_recent.setdefault(name, collections.deque(maxlen=200)).append(
                {"ts": time.time(), "host": host, "port": port})
            print(f"port-filter workspace={name} decision=deny host={host} port={port}", flush=True)
            w.write(f"HTTP/1.1 403 Forbidden: port {port} is not allowed for {host}\r\n\r\n".encode())
            return
        subs = {ph: real for pattern, ph, real in substitutions(name) if host_matches(pattern, host)}
        if subs and port == 443:
            await substitute_tunnel(reader, w, name, host, subs)
            return
        try:
            up_r, up_w = await egress_connect(host, port)
        except OSError as e:
            w.write(f"HTTP/1.1 502 Bad Gateway: {e}\r\n\r\n".encode("latin-1", "replace"))
            return
        w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await w.drain()

        async def pump(src, dst):
            try:
                while data := await src.read(65536):
                    dst.write(data)
                    await dst.drain()
                if dst.can_write_eof():
                    dst.write_eof()
            except OSError:
                pass

        try:
            await asyncio.gather(pump(reader, up_w), pump(up_r, w))
        finally:
            up_w.close()
    except (OSError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
        pass
    finally:
        w.close()


# --------------------------------------------------------------- token substitution
# For a substituted token's hosts (ui/common.py): TLS terminated here with a
# certificate from the workspace's proxy CA (which the sandbox, container or
# VM trusts), then one HTTP/1.1 request per connection with the placeholder
# swapped in its head, or a WebSocket whose client frames get the same swap
# (the placeholder is as long as the token, so no frame or body changes size).
# The server's frames pass through untouched.

leaf_contexts: dict[tuple[str, str], tuple[float, ssl.SSLContext, float]] = {}
MAX_WS_FRAME = 16 << 20


def leaf_context(name: str, host: str) -> ssl.SSLContext:
    """A server context with a certificate for host, from the workspace's CA
    (made at most once a day per host and kept in memory)."""
    key = (name, host)
    ca_crt, ca_key = container_ca_paths(name)
    ca_made = ca_crt.stat().st_mtime if ca_crt.is_file() else 0
    if (hit := leaf_contexts.get(key)) and hit[0] > time.time() and hit[2] == ca_made:
        return hit[1]
    d = CONTAINER_PROXY_SECRETS / f"{name}.leaf"
    d.mkdir(mode=0o700, exist_ok=True)
    crt, lkey, conf = d / f"{host}.crt", d / f"{host}.key", d / f"{host}.cnf"
    # remade weekly, when the CA is newer, or when it's below the key policy (P-384 / SHA-384)
    if not crt.is_file() or time.time() - crt.stat().st_mtime > 7 * 86400 or crt.stat().st_mtime < ca_made \
            or not keypolicy.tls_ok(lkey):
        conf.write_text(f"subjectAltName=DNS:{host}\nbasicConstraints=CA:FALSE\n"
                        "keyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n")
        old = os.umask(0o077)
        try:
            subprocess.run(["openssl", "req", "-new", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{keypolicy.TLS_CURVE}",
                            "-nodes", "-keyout", str(lkey), "-subj", f"/CN={host}", "-out", str(d / f"{host}.csr")],
                           check=True, capture_output=True, timeout=30)
            subprocess.run(["openssl", "x509", "-req", "-in", str(d / f"{host}.csr"), "-CA", str(ca_crt),
                            "-CAkey", str(ca_key), "-CAcreateserial", "-days", "30", keypolicy.TLS_DIGEST,
                            "-extfile", str(conf), "-out", str(crt)], check=True, capture_output=True, timeout=30)
        finally:
            os.umask(old)
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ctx.set_ecdh_curve(keypolicy.TLS_GROUP)
    ctx.load_cert_chain(crt, lkey)
    ctx.set_alpn_protocols(["http/1.1"])
    leaf_contexts[key] = (time.time() + 86400, ctx, ca_made)
    return ctx


def xor_mask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return data
    m = (mask * (len(data) // 4 + 1))[:len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(m, "big")).to_bytes(len(data), "big")


def swap(data: bytes, subs: dict[bytes, bytes]) -> tuple[bytes, int]:
    n = 0
    for ph, real in subs.items():
        if ph in data:
            n += data.count(ph)
            data = data.replace(ph, real)
    return data, n


async def relay_client_frames(reader, up_w, subs: dict[bytes, bytes]) -> int:
    """Client -> server WebSocket frames, unmasked, swapped, masked again."""
    swapped = 0
    while True:
        h = await reader.readexactly(2)
        length = h[1] & 0x7F
        ext = b""
        if length == 126:
            ext = await reader.readexactly(2)
            length = struct.unpack("!H", ext)[0]
        elif length == 127:
            ext = await reader.readexactly(8)
            length = struct.unpack("!Q", ext)[0]
        if length > MAX_WS_FRAME:
            raise ValueError("WebSocket frame too large")
        masked = h[1] & 0x80
        mask = await reader.readexactly(4) if masked else b""
        payload = await reader.readexactly(length)
        if masked:
            payload = xor_mask(payload, mask)
        payload, n = swap(payload, subs)
        swapped += n
        if masked:
            mask = os.urandom(4)
            payload = xor_mask(payload, mask)
        up_w.write(h + ext + mask + payload)
        await up_w.drain()
        if h[0] & 0x0F == 0x8:          # close
            return swapped


def check_token_rules(w, name: str, host: str, request_line: str, head: bytes) -> bool:
    """A swapped token's method/path rules (ui/netpolicy.py), for the request
    whose head carries its placeholder: False (and a 403 sent) if they refuse
    it. A WebSocket's frames aren't checked, only the request that opens it."""
    parts = request_line.split(" ")
    if len(parts) < 2:
        return True
    method, target = parts[0], parts[1]
    path = urllib.parse.urlsplit(target).path if "://" in target else target.split("?", 1)[0]
    ok = True
    for tid, meta, ph in substitution_tokens(name):
        if ph not in head:
            continue
        rules = meta.get("rules")
        decision, rule = netpolicy.decide(rules, method, path, netpolicy.RULE_PRESETS.get(meta["service"])) \
            if rules and rules["mode"] != "off" else ("allow", "")
        enforce = bool(rules and rules["mode"] == "enforce")
        refused = enforce and decision != "allow"
        token_requests.setdefault(tid, collections.deque(maxlen=2000)).append(
            {"ts": time.time(), "ws": name, "host": host, "method": method, "path": path,
             "decision": "deny" if refused else "allow", "rule": rule})
        if refused:
            print(f"token-rules workspace={name} token={tid} decision=deny method={method} path={path} "
                  f"rule={rule!r}", flush=True)
            ok = False
    if not ok:
        send_json_error(w, 403, "Forbidden", f"agent-sandboxes: {method} {path} isn't allowed with this token "
                                             "(its rules, under Keys & tokens)")
    return ok


async def substitute_tunnel(reader, w, name: str, host: str, subs: dict[bytes, bytes]):
    up_w = None
    try:
        ctx = await asyncio.to_thread(leaf_context, name, host)
    except (OSError, subprocess.SubprocessError, ssl.SSLError) as e:
        problem(name, "substitute", f"No certificate for {host} (workspace '{name}'): {e}")
        w.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        return
    problem(name, "substitute", None)
    w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
    await w.drain()
    try:
        await w.start_tls(ctx)
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 60)
        lines = head[:-4].decode("latin-1").split("\r\n")
        upgrade = any(x.lower().startswith("upgrade:") and "websocket" in x.lower() for x in lines[1:])
        headers = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
        out = [lines[0]]
        for x in lines[1:]:
            k = x.partition(":")[0].strip().lower()
            # no compressed frames (they couldn't be searched); one request per connection
            if k in ("sec-websocket-extensions", "proxy-connection", "keep-alive") or \
                    (k == "connection" and not upgrade):
                continue
            out.append(x)
        if not upgrade:
            out.append("Connection: close")
        if not check_token_rules(w, name, host, lines[0], head):
            return
        new_head, n = swap(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"), subs)
        up_r, up_w = await egress_connect(host, 443, tls=True)
        up_w.write(new_head)
        if not upgrade:
            await copy_body(reader, up_w, headers)
        print(f"substitute workspace={name} host={host} {lines[0].split(' ')[0]} "
              f"{'websocket' if upgrade else 'http'} swapped={n}", flush=True)

        async def down():
            try:
                while data := await up_r.read(65536):
                    w.write(data)
                    await w.drain()
            except OSError:
                pass
            finally:
                w.close()

        if not upgrade:
            await down()
            return
        task = asyncio.create_task(down())
        try:
            # Only after the server accepted the upgrade are the client's bytes frames
            swapped = await relay_client_frames(reader, up_w, subs)
            print(f"substitute workspace={name} host={host} websocket closed swapped={swapped}", flush=True)
        except (asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            up_w.close()
            await task
    except (OSError, ssl.SSLError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError,
            asyncio.TimeoutError):
        pass
    finally:
        if up_w:
            up_w.close()
        w.close()


async def open_egress_filter(ws: dict[str, str]):
    name, port = ws["WS_NAME"], egress_port(ws)
    try:
        egress_listeners[name] = await asyncio.start_server(
            lambda r, w: handle_egress(r, w, name), "127.0.0.1", port, limit=MAX_HEAD)
    except OSError as e:
        problem(name, "port-filter", f"Can't run the port filter for '{name}' on 127.0.0.1:{port}: {e.strerror}")
        return
    problem(name, "port-filter", None)


def close_egress_filter(name: str):
    if s := egress_listeners.pop(name, None):
        s.close()


# --------------------------------------------------------------- live approvals
# A workspace with "Ask me instead of blocking" has nono's approval webhook
# pointed at a Unix socket here (approval_sock): for a host its allowlist
# doesn't have, or a request a token's "Ask me" rule covers, nono POSTs the
# request and waits for {"decision": "granted" | "denied" | "timeout"}. The
# request waits here for the UI (control ops approvals / decide), so a UI
# restart doesn't lose it; this service restarting drops the connection, and
# nono refuses. An "always" answer covers the rest of that agent session.

APPROVAL_LOG = ROOT / "ui" / "approvals.log"
approval_servers: dict[str, asyncio.Server] = {}
pending: dict[str, dict] = {}                     # id -> the request, as the UI sees it
pending_futures: dict[str, asyncio.Future] = {}
session_grants: set[tuple] = set()                # (workspace, session, scope): "always" answers


def approval_scope(name: str, r: dict) -> tuple:
    if r.get("capability_type") == "network":
        return (name, r.get("session_id"), "net", str(r.get("host", "")).lower(), r.get("port"))
    return (name, r.get("session_id"), "ep", r.get("route_id"), r.get("upstream"), r.get("method"),
            r.get("rule_label") or r.get("path"))


def approval_log(msg: str):
    line = f"{time.strftime('%Y-%m-%dT%H:%M:%S%z')} {msg}"
    print(f"approval {msg}", flush=True)
    try:
        with APPROVAL_LOG.open("a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def on_allowlist(name: str, host: str, port: int) -> bool:
    for x in load_policy(name)["network"]["allow"]:
        if netpolicy.is_url_entry(x):
            continue
        h, lo, hi = parse_net_entry(x, "", True)
        if host_matches(h, host) and (not lo or lo <= port <= hi):
            return True
    return False


def describe(r: dict) -> str:
    if r.get("capability_type") == "network":
        return f"{r.get('host')}:{r.get('port')}"
    return f"{r.get('method')} {r.get('upstream')}{r.get('path')} ({r.get('route_id')})"


async def handle_approval(reader, w, name: str):
    """One webhook request from nono (HTTP/1.1 POST, JSON body)."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 15)
        lines = head[:-4].decode("latin-1").split("\r\n")
        headers = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
        body = json.loads(await asyncio.wait_for(read_body(reader, headers, 64 << 10), 15))
        r = body.get("request") or {}
        kind = r.get("capability_type")
        try:
            budget = float(headers.get("x-nono-timeout-secs") or APPROVAL_TIMEOUT)
        except ValueError:
            budget = APPROVAL_TIMEOUT
        if kind not in ("network", "endpoint"):
            decision = {"decision": "denied", "reason": "agent-sandboxes only answers network and endpoint requests"}
        elif kind == "network" and on_allowlist(name, str(r.get("host", "")).lower(), int(r.get("port") or 0)):
            decision = {"decision": "granted"}     # allowed since the agent started (e.g. "Always allow")
            approval_log(f"workspace={name} {describe(r)} granted (on the allowlist now)")
        elif approval_scope(name, r) in session_grants:
            decision = {"decision": "granted"}
            approval_log(f"workspace={name} {describe(r)} granted (always, this session)")
        else:
            rid = str(r.get("request_id") or os.urandom(8).hex())[:64]
            item = {"id": rid, "workspace": name, "type": kind, "created": time.time(),
                    "deadline": time.time() + max(1.0, budget - 2), "reason": r.get("reason"),
                    **{k: r.get(k) for k in ("host", "port", "route_id", "credential_route", "upstream", "method",
                                             "path", "rule_label", "session_id")}}
            fut = asyncio.get_running_loop().create_future()
            pending[rid], pending_futures[rid] = item, fut
            approval_log(f"workspace={name} {describe(r)} waiting id={rid}")
            try:
                ans = await asyncio.wait_for(fut, max(1.0, budget - 2))
                decision = {"decision": "granted" if ans["grant"] else "denied",
                            **({} if ans["grant"] else {"reason": "refused in agent-sandboxes"})}
                if ans["grant"] and ans.get("always"):
                    session_grants.add(approval_scope(name, r))
                approval_log(f"workspace={name} {describe(r)} {decision['decision']}"
                             f"{' (always)' if ans.get('always') else ''} id={rid}")
            except asyncio.TimeoutError:
                decision = {"decision": "timeout"}
                approval_log(f"workspace={name} {describe(r)} timed out id={rid}")
            finally:
                pending.pop(rid, None)
                pending_futures.pop(rid, None)
        out = json.dumps(decision).encode()
        w.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                + f"Content-Length: {len(out)}\r\n\r\n".encode() + out)
        await w.drain()
    except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
        pass
    finally:
        w.close()


def decide(rid: str, grant: bool, always: bool) -> bool:
    fut = pending_futures.get(rid)
    if not fut or fut.done():
        return False
    fut.set_result({"grant": grant, "always": always})
    return True


async def open_approvals(name: str):
    path = approval_sock(name)
    try:
        APPROVALS.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.unlink(missing_ok=True)
        old = os.umask(0o077)
        try:
            approval_servers[name] = await asyncio.start_unix_server(
                lambda r, w: handle_approval(r, w, name), str(path), limit=MAX_HEAD)
        finally:
            os.umask(old)
    except OSError as e:
        problem(name, "approvals", f"Can't listen for '{name}''s approvals on {path}: {e.strerror}")
        return
    problem(name, "approvals", None)


def close_approvals(name: str):
    if s := approval_servers.pop(name, None):
        s.close()
        approval_sock(name).unlink(missing_ok=True)
    for rid, item in list(pending.items()):
        if item["workspace"] == name:
            decide(rid, False, False)
    for g in [g for g in session_grants if g[0] == name]:
        session_grants.discard(g)


# --------------------------------------------------------------- HTTP API bridge
# A token for an http:// API gets the nono route http://127.0.0.2:7100/<id><path>;
# nono adds the token and we relay to the real host. One request per
# connection (Connection: close both ways), so nono's keep-alive can't carry a
# request for one token on to another token's host. Only nono's proxy can
# reach this: it's not one of the sandbox's ports.

HOP_HEADERS = {"host", "connection", "keep-alive", "proxy-connection", "expect", "upgrade", "te"}


async def copy_body(reader, writer, headers: dict[str, str]):
    """The request body, by Content-Length or chunked framing (and nothing after it)."""
    if "chunked" in headers.get("transfer-encoding", "").lower():
        while True:
            line = await reader.readuntil(b"\r\n")
            writer.write(line)
            size = int(line.split(b";", 1)[0].strip() or b"0", 16)
            if size == 0:
                while (trailer := await reader.readuntil(b"\r\n")) != b"\r\n":
                    writer.write(trailer)
                writer.write(b"\r\n")
                break
            writer.write(await reader.readexactly(size + 2))
            await writer.drain()
    else:
        left = int(headers.get("content-length") or 0)
        while left > 0:
            data = await reader.read(min(left, 65536))
            if not data:
                raise asyncio.IncompleteReadError(b"", left)
            writer.write(data)
            await writer.drain()
            left -= len(data)
    await writer.drain()


def send_json_error(w, status: int, reason: str, msg: str):
    body = json.dumps({"error": {"code": status, "message": msg}}).encode()
    w.write(f"HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n".encode() + body)


async def read_response(up_r, method: str, limit: int = 1 << 20) -> tuple[int, bytes]:
    """A whole (small) response: status and body."""
    class Buf:
        def __init__(self):
            self.data = bytearray()

        def write(self, b):
            self.data += b
            if len(self.data) > limit:
                raise ValueError("response too large")

        async def drain(self):
            pass
    while True:
        resp = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"), 60)
        if not re.match(rb"HTTP/1\.[01] 1\d\d", resp):
            break
    rlines = resp[:-4].decode("latin-1").split("\r\n")
    rheaders = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in rlines[1:])}
    buf = Buf()
    if method != "HEAD":
        if "content-length" in rheaders or "chunked" in rheaders.get("transfer-encoding", "").lower():
            await asyncio.wait_for(copy_body(up_r, buf, rheaders), 60)
        else:
            while data := await up_r.read(65536):
                buf.write(data)
    return int(rlines[0].split()[1]), bytes(buf.data)


async def broker_lookup(host: str, auth: str, target: str) -> tuple[int, bytes]:
    """One GET to Google for the broker's own check (a message's labels)."""
    up_r, up_w = await egress_connect(host, 443, tls=True)
    try:
        up_w.write((f"GET {target} HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth}\r\n"
                    "Accept: application/json\r\nConnection: close\r\n\r\n").encode("latin-1"))
        await up_w.drain()
        return await read_response(up_r, "GET")
    finally:
        up_w.close()


async def read_body(reader, headers: dict[str, str], limit: int) -> bytes:
    """A request body, de-chunked."""
    body = bytearray()
    if "chunked" in headers.get("transfer-encoding", "").lower():
        while True:
            size = int((await reader.readuntil(b"\r\n")).split(b";", 1)[0].strip() or b"0", 16)
            if size == 0:
                while await reader.readuntil(b"\r\n") != b"\r\n":
                    pass
                break
            body += (await reader.readexactly(size + 2))[:-2]
            if len(body) > limit:
                raise ValueError("body too large")
    else:
        n = int(headers.get("content-length") or 0)
        if n > limit:
            raise ValueError("body too large")
        body += await reader.readexactly(n)
    return bytes(body)


async def bridge_builds(reader, w, m, lines: list[str]):
    """/~build: the aio-builds MCP server (ui/builds.py), for workspaces with
    Apple builds on. nono added the workspace's key; the UI gets the
    workspace's name instead, on a socket only this service can reach."""
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    ws = builds.workspace_for_key(headers.get("x-aio-build", ""))
    if ws and not load_policy(ws)["builds"]:
        ws = ""
    if not ws:
        send_json_error(w, 403, "Forbidden", "agent-sandboxes builds: Apple builds aren't on for this workspace "
                                             "(its Access tab), or the key is wrong")
        return
    body = await asyncio.wait_for(read_body(reader, headers, 4 << 20), 60)
    try:
        up_r, up_w = await asyncio.open_unix_connection(str(builds.MCP_SOCK))
    except OSError:
        send_json_error(w, 502, "Bad Gateway", "agent-sandboxes builds: the web UI isn't running")
        return
    try:
        keep = [x for x in lines[1:] if x.partition(":")[0].strip().lower() not in
                HOP_HEADERS | {"x-aio-build", "x-aio-workspace", "content-length", "transfer-encoding"}]
        up_w.write(("\r\n".join([f"{m[1]} {m[2] or '/'} HTTP/1.1", "Host: builds", *keep,
                                  f"X-AIO-Workspace: {ws}", f"Content-Length: {len(body)}", "Connection: close"])
                    + "\r\n\r\n").encode("latin-1") + body)
        await up_w.drain()
        while data := await asyncio.wait_for(up_r.read(65536), 300):    # build_status may wait 100 s
            w.write(data)
            await w.drain()
    finally:
        up_w.close()


async def bridge_mailbox(reader, w, m, lines: list[str]):
    """/~mailbox: the aio-mailbox MCP server (ui/mailbox.py), for workspaces in an
    operator-granted pair. nono added the workspace's key; the UI gets the
    workspace's name instead, on a socket only this service can reach."""
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    ws = mailbox.workspace_for_key(headers.get("x-aio-mailbox", ""))
    if ws and not mailbox.participates(ws):
        ws = ""
    if not ws:
        send_json_error(w, 403, "Forbidden", "agent-sandboxes mailbox: this workspace isn't connected to any "
                                             "other (ask the operator), or the key is wrong")
        return
    body = await asyncio.wait_for(read_body(reader, headers, 1 << 20), 60)
    try:
        up_r, up_w = await asyncio.open_unix_connection(str(mailbox.MCP_SOCK))
    except OSError:
        send_json_error(w, 502, "Bad Gateway", "agent-sandboxes mailbox: the web UI isn't running")
        return
    try:
        keep = [x for x in lines[1:] if x.partition(":")[0].strip().lower() not in
                HOP_HEADERS | {"x-aio-mailbox", "x-aio-workspace", "content-length", "transfer-encoding"}]
        up_w.write(("\r\n".join([f"{m[1]} {m[2] or '/'} HTTP/1.1", "Host: mailbox", *keep,
                                  f"X-AIO-Workspace: {ws}", f"Content-Length: {len(body)}", "Connection: close"])
                    + "\r\n\r\n").encode("latin-1") + body)
        await up_w.drain()
        while data := await asyncio.wait_for(up_r.read(65536), 60):
            w.write(data)
            await w.drain()
    finally:
        up_w.close()


async def bridge_forward(reader, w, method: str, path: str, target, tls: bool, lines: list[str],
                         headers: dict[str, str], drop: frozenset = frozenset()):
    """Send the request on to target (one request, Connection: close), without
    hop-by-hop headers and those in drop; relay the response."""
    up_w = None
    try:
        out = [f"{method} {path} HTTP/1.1", f"Host: {target.netloc}"]
        for line in lines[1:]:
            if line.partition(":")[0].strip().lower() not in HOP_HEADERS | drop:
                out.append(line)
        out.append("Connection: close")
        try:
            up_r, up_w = await egress_connect(target.hostname, target.port or (443 if tls else 80), tls=tls)
        except OSError as e:
            w.write(f"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\nX-Bridge-Error: {e}\r\n\r\n"
                    .encode("latin-1", "replace"))
            return
        if headers.get("expect", "").lower() == "100-continue":
            w.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        up_w.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1"))
        await copy_body(reader, up_w, headers)
        while True:     # skip interim 1xx responses, then rewrite the final head
            resp = await asyncio.wait_for(up_r.readuntil(b"\r\n\r\n"), 300)
            if not re.match(rb"HTTP/1\.[01] 1\d\d", resp):
                break
        rlines = resp[:-4].decode("latin-1").split("\r\n")
        rheaders = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in rlines[1:])}
        rlines = [rlines[0]] + [x for x in rlines[1:] if x.partition(":")[0].strip().lower()
                                not in ("connection", "keep-alive")] + ["Connection: close"]
        w.write(("\r\n".join(rlines) + "\r\n\r\n").encode("latin-1"))
        status = int(rlines[0].split()[1])
        if method == "HEAD" or status in (204, 304):
            pass
        elif "content-length" in rheaders or "chunked" in rheaders.get("transfer-encoding", "").lower():
            await copy_body(up_r, w, rheaders)    # even if the server ignores Connection: close
        else:
            while data := await up_r.read(65536):
                w.write(data)
                await w.drain()
        await w.drain()
    finally:
        if up_w:
            up_w.close()


async def bridge_llm(reader, w, m, lines: list[str]):
    """A workspace's Claude model endpoint (server.py: render_profile, route
    "anthropic"). nono added the real key in the endpoint's header; Claude Code's
    apiKeyHelper sent the placeholder in both x-api-key and Authorization, and
    nono 0.82 removes only the header it fills, so the other goes here."""
    ep = claude_endpoint(token_meta(m[2]))
    if not ep:
        w.write(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
        return
    upstream, header, _ = ep
    target = urllib.parse.urlsplit(upstream)
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    other = {"authorization", "x-api-key"} - {header.lower()}
    await bridge_forward(reader, w, m[1], target.path.rstrip("/") + (m[3] or "/"), target,
                         target.scheme == "https", lines, headers, frozenset(other))


async def handle_bridge(reader, w):
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
        lines = head[:-4].decode("latin-1").split("\r\n")
        if mb := re.match(r"^([A-Z]+) /~build(/[^ ]*)? HTTP/1\.[01]$", lines[0]):
            return await bridge_builds(reader, w, mb, lines)
        if mm := re.match(r"^([A-Z]+) /~mailbox(/[^ ]*)? HTTP/1\.[01]$", lines[0]):
            return await bridge_mailbox(reader, w, mm, lines)
        if ml := re.match(r"^([A-Z]+) /~llm/([a-z0-9][a-z0-9-]{0,39})(/[^ ]*)? HTTP/1\.[01]$", lines[0]):
            return await bridge_llm(reader, w, ml, lines)
        m = re.match(r"^([A-Z]+) /([a-z0-9][a-z0-9-]{0,39})(/[^ ]*)? HTTP/1\.[01]$", lines[0])
        meta = token_meta(m[2]) if m else None
        broker = bool(meta and meta.get("service") == "google" and meta.get("broker"))
        if not meta or not (broker or meta.get("upstream", "").startswith("http://")):
            w.write(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
            return
        target = urllib.parse.urlsplit(meta["upstream"])
        path = m[3] or "/"
        headers = {}
        for line in lines[1:]:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()
        if broker:
            # A Google grant narrower than nono's rules can say: check, maybe
            # look the message up, then send it on over TLS (nono added the token)
            if target.hostname not in BROKER_HOSTS or target.scheme != "https":
                send_json_error(w, 502, "Bad Gateway", "grant has an unexpected upstream")
                return
            log = {"grant": m[2], "method": m[1], "path": path.partition("?")[0]}
            decision = gbroker.check_request(meta, m[1], path)
            if decision[0] == "verify":
                status, body = await broker_lookup(target.hostname, headers.get("authorization", ""), decision[2])
                if status != 200 or not gbroker.lookup_allows(meta, decision[3], body):
                    decision = ("deny", "not in this grant's label" if status == 200
                                else f"lookup failed ({status})")
            if decision[0] == "deny":
                gbroker.audit({**log, "decision": "deny", "reason": decision[1]}, BROKER_LOG)
                send_json_error(w, 403, "Forbidden", f"agent-sandboxes Google grant '{m[2]}': {decision[1]}")
                return
            gbroker.audit({**log, "decision": "allow"}, BROKER_LOG)
            path = decision[1]
        await bridge_forward(reader, w, m[1], path, target, broker, lines, headers)
    except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError,
            ssl.SSLError):
        pass
    finally:
        w.close()


async def open_bridge():
    global bridge_server
    try:
        bridge_server = await asyncio.start_server(handle_bridge, *HTTP_BRIDGE, limit=MAX_HEAD)
    except OSError as e:
        problem("", "bridge", f"HTTP API bridge not running on {HTTP_BRIDGE[0]}:{HTTP_BRIDGE[1]}: {e.strerror}")
        return
    problem("", "bridge", None)


# --------------------------------------------------------------- container network
# Container network "Same as Claude" (policy "filtered"): the container sits on
# an internal Docker network and reaches the world only through a nono proxy
# on its gateway, run here with the profile the UI renders. Its password is
# also the token placeholder there. 127.0.0.1:<sandbox port> is forwarded to
# the container's .2:8080, so MCP and the UI reach it as before.

container_proxies: dict[str, asyncio.Task] = {}
container_proxy_procs: dict[str, asyncio.subprocess.Process] = {}
container_forwarders: dict[str, asyncio.Server] = {}


async def supervise_container_proxy(ws: dict[str, str]):
    """Keep the workspace's nono proxy running while the policy says filtered
    (or it's a microVM). A container's can only bind once Docker has created
    the network, so it retries."""
    name = ws["WS_NAME"]
    if is_microvm(ws):
        gw, port = "127.0.0.1", vm_proxy_port(ws)      # reached through the vsock listener
    else:
        (_, gw, _), port = container_net(ws), CONTAINER_PROXY_PORT
    last_err = None
    while (cur := load_ws(name)) and wants_ws_proxy(cur):
        ca_crt, ca_key = container_ca_paths(name)
        files = (container_profile_path(name), ca_crt, ca_key, container_password_path(name))
        if missing := [p.name for p in files if not p.is_file()]:
            msg = f"container-proxy {name}: waiting for {', '.join(missing)} (the web UI writes them)"
            if msg != last_err:
                print(msg, flush=True)
                last_err = msg
            await asyncio.sleep(3)
            continue
        # Standalone `nono proxy` keeps no audit trail; its log (every connection,
        # and its warnings) goes where the metrics exporter ships nono's logs.
        try:
            NONO_LOGS.mkdir(mode=0o700, parents=True, exist_ok=True)
            log = ["--log-file", str(NONO_LOGS / f"{name}.container.log")]
        except OSError as e:
            problem(name, "container-log", f"container-proxy {name}: no log file ({e.strerror}), logging to the journal")
            log = []
        proc = await asyncio.create_subprocess_exec(
            "nono", "proxy", *log, "--profile", str(container_profile_path(name)),
            "--listen", gw, "--port", str(port),
            "--proxy-ca-cert", str(ca_crt), "--proxy-ca-key", str(ca_key),
            env={**os.environ, "NONO_PROXY_PASS": container_password_path(name).read_text().strip(),
                 "RUST_LOG": "warn,nono_proxy::audit=info", "NONO_NO_UPDATE_CHECK": "1"},
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.PIPE, preexec_fn=die_with_parent)
        container_proxy_procs[name] = proc
        started = time.monotonic()
        while line := await proc.stderr.readline():
            msg = re.sub(r"\x1b\[[0-9;]*m", "", line.decode(errors="replace")).strip()
            if msg and msg != last_err:
                print(f"container-proxy {name}: {msg[:300]}", flush=True)
                last_err = msg
        await proc.wait()
        container_proxy_procs.pop(name, None)
        if time.monotonic() - started > 30:
            last_err = None      # it ran fine for a while: report the next failure again
        await asyncio.sleep(3)
    container_proxies.pop(name, None)


def ensure_container_proxy(ws: dict[str, str]):
    name = ws["WS_NAME"]
    if wants_ws_proxy(ws) and name not in container_proxies:
        container_proxies[name] = asyncio.create_task(supervise_container_proxy(ws))
    elif not wants_ws_proxy(ws):
        restart_container_proxy(name)      # the supervisor sees the policy and stops


def restart_container_proxy(name: str):
    """The supervisor starts it again with the current profile."""
    if proc := container_proxy_procs.get(name):
        try:
            proc.terminate()
        except ProcessLookupError:
            pass


def stop_container_proxy(name: str):
    if task := container_proxies.pop(name, None):
        task.cancel()
    restart_container_proxy(name)


async def splice(r1, w1, r2, w2):
    async def pump(src, dst):
        try:
            while data := await src.read(65536):
                dst.write(data)
                await dst.drain()
            if dst.can_write_eof():
                dst.write_eof()
        except OSError:
            pass
    try:
        await asyncio.gather(pump(r1, w2), pump(r2, w1))
    finally:
        w1.close()
        w2.close()


async def open_container_forwarder(ws: dict[str, str]):
    """127.0.0.1:<sandbox port> -> the filtered container, as Docker's
    published port would (internal networks can't publish)."""
    name, port = ws["WS_NAME"], int(ws["WS_PORT"])
    if name in container_forwarders:
        return
    _, _, ip = container_net(ws)

    async def forward(reader, writer):
        try:
            up_r, up_w = await asyncio.wait_for(asyncio.open_connection(ip, 8080), 10)
        except (OSError, asyncio.TimeoutError):
            writer.close()
            return
        await splice(reader, writer, up_r, up_w)

    try:
        container_forwarders[name] = await asyncio.start_server(forward, "127.0.0.1", port)
    except OSError as e:
        problem(name, "forwarder", f"Can't forward 127.0.0.1:{port} to '{name}''s container: {e.strerror}")
        return
    problem(name, "forwarder", None)


def close_container_forwarder(name: str):
    if s := container_forwarders.pop(name, None):
        s.close()


# --------------------------------------------------------------- microVMs' way out (vsock)
# A microVM has no network interface: the guest's relay connects to the host
# (CID 2) on VM_RELAY_PORT over vsock, and this hands the connection to the
# nono proxy of the workspace whose CID it comes from. The host's vhost-vsock
# sets the source CID, so a guest can't pose as another workspace.

vm_relay: asyncio.Server | None = None


async def handle_vm(reader, writer):
    cid = (writer.get_extra_info("peername") or (None,))[0]
    ws = next((w for w in all_ws() if is_microvm(w) and not is_dormant(w) and w.get("WS_PORT", "").isdigit()
               and vm_cid(w) == cid), None)
    if not ws:
        print(f"vm-relay: refused a connection from vsock CID {cid} (no microVM workspace has it)", flush=True)
        writer.close()
        return
    try:
        up_r, up_w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", vm_proxy_port(ws)), 10)
    except (OSError, asyncio.TimeoutError):
        writer.close()
        return
    await splice(reader, writer, up_r, up_w)


async def open_vm_forwarder(ws: dict[str, str]):
    """127.0.0.1:<sandbox port> -> the browser container in the VM (vsock port
    VM_BROWSER_PORT, which the guest's relay hands to the container), so the
    UI's sandbox views work as for a container on the host. Claude, inside the
    VM, reaches the container there directly."""
    name, port, cid = ws["WS_NAME"], int(ws["WS_PORT"]), vm_cid(ws)
    if name in container_forwarders:
        return

    async def forward(reader, writer):
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.setblocking(False)
        try:
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(s, (cid, VM_BROWSER_PORT)), 10)
            up_r, up_w = await asyncio.open_connection(sock=s)
        except (OSError, asyncio.TimeoutError):
            s.close()
            writer.close()
            return
        await splice(reader, writer, up_r, up_w)

    try:
        container_forwarders[name] = await asyncio.start_server(forward, "127.0.0.1", port)
    except OSError as e:
        problem(name, "forwarder", f"Can't forward 127.0.0.1:{port} to '{name}''s VM: {e.strerror}")
        return
    problem(name, "forwarder", None)


async def open_vm_relay():
    global vm_relay
    if vm_relay is not None:
        return
    try:
        s = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        s.bind((socket.VMADDR_CID_ANY, VM_RELAY_PORT))
        s.listen(128)
        vm_relay = await asyncio.start_server(handle_vm, sock=s, limit=MAX_HEAD)
    except OSError as e:
        problem("", "vm-relay", f"vm-relay: can't listen on vsock port {VM_RELAY_PORT} ({e.strerror}); "
                "microVM workspaces have no network (reinstall the proxy unit: it needs AF_VSOCK)")
        return
    problem("", "vm-relay", None)


# --------------------------------------------------------------- following the workspace files

async def sync(restart: list[str] = ()) -> dict[str, list[str]]:
    """Run what the workspace files ask for and stop the rest. `restart`:
    workspaces whose container proxy should reload its profile."""
    async with sync_lock:
        if bridge_server is None:
            await open_bridge()
        seen = set()
        for ws in all_ws():
            name = ws.get("WS_NAME", "")
            if not (NAME_RE.match(name) and ws.get("WS_PORT", "").isdigit()):
                continue           # e.g. being written
            if is_dormant(ws):
                continue           # archived, or Hermes switched off: none of its proxies run (stopped below)
            seen.add(name)
            if name not in egress_listeners:
                await open_egress_filter(ws)
            if load_policy(name)["network"].get("ask"):
                if name not in approval_servers:
                    await open_approvals(name)
            elif name in approval_servers:
                close_approvals(name)
            if is_microvm(ws):
                await open_vm_relay()
                if vm_browser(ws):
                    await open_vm_forwarder(ws)
                else:
                    close_container_forwarder(name)
                    problem(name, "forwarder", None)
                ensure_container_proxy(ws)
                if name in restart:
                    restart_container_proxy(name)
            elif container_filtered(name):
                await open_container_forwarder(ws)
                ensure_container_proxy(ws)
                if name in restart:
                    restart_container_proxy(name)
            else:
                close_container_forwarder(name)
                problem(name, "forwarder", None)
                stop_container_proxy(name)
        for name in (set(egress_listeners) | set(container_forwarders) | set(container_proxies)
                     | set(approval_servers)) - seen:
            close_egress_filter(name)
            close_approvals(name)
            close_container_forwarder(name)
            stop_container_proxy(name)
            denied.pop(name, None)
            denied_recent.pop(name, None)
        for key in [k for k in problems if k[0] and k[0] not in seen]:
            del problems[key]
            logged.discard(key)
        out: dict[str, list[str]] = {}
        for (name, _), msg in problems.items():
            out.setdefault(name, []).append(msg)
        return out


async def rescan():
    while True:
        await asyncio.sleep(RESCAN)
        await sync()


def status() -> dict:
    return {"version": VERSION, "started": STARTED, "pid": os.getpid(),
            "bridge": bridge_server is not None, "vm_relay": vm_relay is not None,
            "port_filters": sorted(egress_listeners), "forwarders": sorted(container_forwarders),
            "container_proxies": {n: "running" if n in container_proxy_procs else "starting"
                                  for n in sorted(container_proxies)},
            "port_filter_denied": denied, "problems": [m for m in problems.values()],
            "approvals": sorted(approval_servers), "pending_approvals": len(pending)}


async def handle_control(reader, w):
    try:
        req = json.loads(await asyncio.wait_for(reader.readline(), 10))
        if req.get("op") == "sync":
            restart = [n for n in req.get("restart", []) if isinstance(n, str)]
            res = {"ok": True, "errors": await sync(restart), "version": VERSION}
        elif req.get("op") == "status":
            res = status()
        elif req.get("op") == "approvals":
            res = {"approvals": sorted(pending.values(), key=lambda x: x["created"]), "now": time.time()}
        elif req.get("op") == "decide":
            res = {"ok": decide(str(req.get("id", "")), req.get("decision") == "grant", req.get("always") is True)}
        elif req.get("op") == "denials":
            res = {"denials": list(denied_recent.get(str(req.get("name", "")), ()))}
        elif req.get("op") == "traffic":
            res = {"requests": list(token_requests.get(str(req.get("token", "")), ()))}
        else:
            res = {"error": "unknown op"}
        w.write(json.dumps(res).encode() + b"\n")
        await w.drain()
    except (OSError, ValueError, AttributeError, asyncio.IncompleteReadError, asyncio.TimeoutError):
        pass
    finally:
        w.close()


async def main():
    RUNTIME.mkdir(mode=0o700, parents=True, exist_ok=True)
    PROXYD_SOCK.unlink(missing_ok=True)
    old = os.umask(0o077)
    try:
        control = await asyncio.start_unix_server(handle_control, str(PROXYD_SOCK))
    finally:
        os.umask(old)
    errors = await sync()
    print(f"Agent Sandboxes proxies {VERSION}: bridge {HTTP_BRIDGE[0]}:{HTTP_BRIDGE[1]}, "
          f"{len(egress_listeners)} port filter(s), {len(container_forwarders)} container forwarder(s)"
          + (f", {sum(map(len, errors.values()))} problem(s)" if errors else ""), flush=True)
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    tasks = [asyncio.create_task(rescan()), asyncio.create_task(control.serve_forever())]
    await stop.wait()
    for t in tasks:
        t.cancel()
    for name in list(container_proxies):
        stop_container_proxy(name)
    for proc in list(container_proxy_procs.values()):
        await proc.wait()
    PROXYD_SOCK.unlink(missing_ok=True)


if __name__ == "__main__":
    asyncio.run(main())
