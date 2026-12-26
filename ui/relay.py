"""The sharing relay: a reverse SSH tunnel from this host to your own VPS, so
guests reach the share listener with no port forward or static IP here.

  guest --https--> Caddy on the VPS (Let's Encrypt) --> VPS 127.0.0.1:RELAY_PORT
        --reverse SSH tunnel (run by the UI)--> the share listener, 127.0.0.1:SHARE_PORT

Everything is set up from Settings, Sharing relay: the names, the VPS, its
host key (pinned once you confirm the fingerprint), the tunnel key, and the
script to run on the VPS. The UI runs the tunnel itself and restarts it when
it drops, so it is up whenever the UI is.

The same VPS can carry Apple builds for Macs on other networks (Build
workers → Apple builds): a second tunnel forwards the build host's ssh port
to the VPS's 127.0.0.1:BUILD_PORT, and each Mac reaches it through a jump
account that may open that one port and nothing else. The VPS trusts one
signing key (ui/builds.py JUMP_CA) instead of each Mac's key, so adding a Mac
needs nothing there: each worker key gets a certificate from this host
(renewed through the build host). The VPS passes ssh along; it never sees
the code or the results.

  Mac --ssh (worker key + certificate)--> aio-buildjump@VPS --permitopen 127.0.0.1:BUILD_PORT-->
      --reverse SSH tunnel (run by the UI)--> the build host's sshd (aiogit's forced commands)
"""

import asyncio
import os
import re
import time
from pathlib import Path

import keypolicy
import shares
from common import ROOT, die_with_parent, read_env

DIR = ROOT / "secrets" / "relay"
KEY = DIR / "relay_key"            # RSA-4096 (the key policy)
OLD_KEY = DIR / "id_ed25519"        # from before: offered too, until the VPS takes the new one
KNOWN = DIR / "known_hosts"
RELAY_USER = "aio-relay"
JUMP_USER = "aio-buildjump"       # the Macs' way in: may only open BUILD_PORT on the VPS
BUILD_PORT = 18422                # the VPS end of the build tunnel (its 127.0.0.1)
VPS_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9.-]*[a-z0-9])?$|^[0-9a-f:]{2,39}$")
FP_RE = re.compile(r"^SHA256:[A-Za-z0-9+/]{43}$")


def settings() -> dict:
    try:
        env = read_env(shares.SHARE_ENV)
    except OSError:
        env = {}
    port = env.get("RELAY_SSH_PORT", "")
    return {"shareHost": env.get("SHARE_HOST", ""), "desktopHost": env.get("SHARE_DESKTOP_HOST", ""),
            "vps": env.get("RELAY", "").partition("@")[2], "sshPort": int(port) if port.isdigit() else 22,
            "tunnel": env.get("RELAY_ENABLED", "1") != "0", "cloudflare": env.get("SHARE_CLOUDFLARE") == "1"}


def clean(body: dict) -> dict:
    share = str(body.get("shareHost") or "").strip().lower()
    desktop = str(body.get("desktopHost") or "").strip().lower()
    vps = str(body.get("vps") or "").strip().lower()
    port = str(body.get("sshPort") or "22").strip()
    if not shares.HOST_RE.match(share):
        raise ValueError("Share name: a DNS name pointing at the VPS, e.g. share.example.com")
    if desktop and (not shares.HOST_RE.match(desktop) or desktop == share):
        raise ValueError("Desktop name: a second DNS name, e.g. share-desktop.example.com (or leave it empty)")
    if not VPS_RE.match(vps):
        raise ValueError("VPS: its hostname or IP address (what you ssh to)")
    if not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("SSH port: a number")
    return {"shareHost": share, "desktopHost": desktop, "vps": vps, "sshPort": int(port),
            "cloudflare": bool(body.get("cloudflare"))}


def write_env(cfg: dict, tunnel: bool):
    port = shares.config()["port"]
    DIR.parent.mkdir(mode=0o700, exist_ok=True)
    text = ("# The sharing relay: written by Settings, Sharing relay.\n"
            f"SHARE_HOST={cfg['shareHost']}\nSHARE_DESKTOP_HOST={cfg['desktopHost']}\nSHARE_PORT={port}\n"
            f"RELAY={RELAY_USER}@{cfg['vps']}\nRELAY_SSH_PORT={cfg['sshPort']}\n"
            f"RELAY_PORT={shares.RELAY_PORT}\nRELAY_ENABLED={1 if tunnel else 0}\n"
            f"SHARE_CLOUDFLARE={1 if cfg.get('cloudflare') else 0}\n")
    tmp = shares.SHARE_ENV.with_name(f".{shares.SHARE_ENV.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, shares.SHARE_ENV)


def set_tunnel(on: bool):
    write_env(settings(), on)


async def _run(*cmd: str, timeout: float = 20) -> tuple[int, str, str]:
    proc = await asyncio.create_subprocess_exec(*cmd, stdin=asyncio.subprocess.DEVNULL,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        return 124, "", "timed out"
    return proc.returncode, out.decode(errors="replace"), err.decode(errors="replace")


async def ensure_key() -> str:
    """The tunnel's key (made once; the VPS's authorized_keys holds its public half)."""
    if not KEY.is_file():
        DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
        rc, _, err = await _run("ssh-keygen", "-q", *keypolicy.SSH_KEYGEN, "-N", "", "-C",
                                f"agent-sandboxes relay {os.uname().nodename}", "-f", str(KEY))
        if rc != 0:
            raise RuntimeError(f"ssh-keygen: {err.strip()}")
    return KEY.with_suffix(".pub").read_text().strip()


def public_key() -> str:
    try:
        return KEY.with_suffix(".pub").read_text().strip()
    except OSError:
        return ""


def old_public_key() -> str:
    """The Ed25519 tunnel key from before the key policy, while it's still in use."""
    try:
        return OLD_KEY.with_suffix(".pub").read_text().strip() if OLD_KEY.is_file() else ""
    except OSError:
        return ""


def pinned_kind() -> str:
    """The pinned VPS host key's type: ssh-rsa once re-pinned after the key policy."""
    try:
        line = next(ln for ln in KNOWN.read_text().splitlines() if ln.strip())
        return line.split()[1]
    except (OSError, StopIteration, IndexError):
        return ""


def ssh_opts(old_key: bool) -> list[str]:
    """The key policy's ssh options, loosened only for what's still pinned or
    held from before it (an Ed25519 host key or tunnel key), until replaced."""
    first = []
    if old_key:
        first += ["-o", "PubkeyAcceptedAlgorithms=rsa-sha2-512,ssh-ed25519"]
    if pinned_kind() not in ("", "ssh-rsa"):
        first += ["-o", f"HostKeyAlgorithms={pinned_kind()}"]      # the one pinned, until re-pinned as RSA
    return first + keypolicy.SSH_OPTS


async def probe(user: str, key: Path, cert: Path | None = None) -> bool | None:
    """Does the VPS let `key` (with `cert`) in as `user`? True, False (refused)
    or None (couldn't tell: the VPS isn't reachable). Its forced command ends
    the session at once; only the login is tested."""
    env = settings()
    if not (env["vps"] and KNOWN.is_file()):
        return None
    cmd = ["ssh", "-F", "none", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-i", str(key),
           *(["-o", f"CertificateFile={cert}"] if cert else []), *ssh_opts(False),
           "-o", f"UserKnownHostsFile={KNOWN}", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=15",
           "-p", str(env["sshPort"]), f"{user}@{env['vps']}", "true"]
    # the pinned host key may still be Ed25519: ssh_opts(False) allows it then
    rc, _, err = await _run(*cmd, timeout=30)
    if "Permission denied" in err:
        return False
    return True if rc != 255 else None


async def key_fingerprint() -> str:
    pub = public_key()
    try:
        return await fingerprint(pub) if pub else ""
    except (RuntimeError, TimeoutError):
        return ""


async def scan(vps: str, port: int) -> tuple[str, str]:
    """The VPS's RSA host key (the key policy): (known_hosts line, its SHA256 fingerprint)."""
    rc, out, _ = await _run("ssh-keyscan", "-T", "10", "-p", str(port), "-t", "rsa", vps, timeout=20)
    lines = [ln for ln in out.splitlines() if ln and not ln.startswith("#")]
    if not lines:
        raise RuntimeError(f"Couldn't get {vps}'s SSH host key on port {port}: is it reachable from this host?")
    return lines[0], await fingerprint(lines[0])


async def fingerprint(line: str) -> str:
    proc = await asyncio.create_subprocess_exec("ssh-keygen", "-lf", "-", stdin=asyncio.subprocess.PIPE,
                                                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    out, _ = await asyncio.wait_for(proc.communicate((line + "\n").encode()), 10)
    m = re.search(r"SHA256:[A-Za-z0-9+/]{43}", out.decode())
    if not m:
        raise RuntimeError("Couldn't read the VPS's host key")
    return m[0]


async def pinned() -> dict:
    """{host, fingerprint} of the pinned VPS host key, or {}."""
    try:
        line = next(ln for ln in KNOWN.read_text().splitlines() if ln.strip())
    except (OSError, StopIteration):
        return {}
    try:
        return {"host": line.split()[0], "fingerprint": await fingerprint(line)}
    except (RuntimeError, TimeoutError):
        return {}


def pin(line: str):
    DIR.mkdir(parents=True, mode=0o700, exist_ok=True)
    fd = os.open(KNOWN, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(line + "\n")


def known_host(vps: str, port: int) -> str:
    return vps if port == 22 else f"[{vps}]:{port}"


def forget():
    for p in (shares.SHARE_ENV, KNOWN):
        try:
            p.unlink()
        except FileNotFoundError:
            pass


def caddy_cloudflare(names: str, p: int) -> str:
    """Behind Cloudflare's proxy: only its edge may reach the site (so the
    guest's CF-Connecting-IP can be trusted), with Let's Encrypt certificates
    for Cloudflare's SSL/TLS mode Full (strict)."""
    return f"""# 2. Caddy: HTTPS for {names} (Let's Encrypt), behind Cloudflare's proxy, to the tunnel.
#    Only Cloudflare's edge may connect, so its CF-Connecting-IP (the guest) can be trusted.
#    Cloudflare: SSL/TLS mode "Full (strict)" for these names, not "Flexible" (that loops on redirects).
command -v caddy >/dev/null 2>&1 || {{ apt-get update && apt-get install -y caddy; }}
command -v curl >/dev/null 2>&1 || {{ apt-get update && apt-get install -y curl; }}
cf=$(curl -fsS https://www.cloudflare.com/ips-v4; echo; curl -fsS https://www.cloudflare.com/ips-v6)
cf=$(echo $cf)
case $cf in *.*/*:*/*) ;; *) echo "couldn't fetch Cloudflare's address ranges" >&2; exit 1 ;; esac
cat > /etc/caddy/aio-share.caddy <<CADDY
{names} {{
	tls {{
		key_type p384
		curves secp384r1
	}}
	@notcloudflare not remote_ip $cf
	abort @notcloudflare
	reverse_proxy 127.0.0.1:{p} {{
		header_up X-Forwarded-For {{http.request.header.CF-Connecting-IP}}
	}}
}}
CADDY
"""


def vps_user_part(u: str, what: str, key_lines: list[str], match: list[str], fwd: str) -> str:
    """Step 1 of the VPS script. It also works on a server with its own sshd
    setup: the key sits in a root-owned file that sshd uses for this user
    alone (whatever its AuthorizedKeysFile, home directories or StrictModes),
    AllowUsers gets the user, a config that fails `sshd -t` is taken back
    out, and it ends by checking what sshd will really do for the user."""
    keys = f"/etc/ssh/{u}.authorized_keys"
    key_text = "\n".join(key_lines)
    # the jump account: exactly local forwarding (its keys can't refuse -R themselves); the
    # tunnel account as before (its keys limit what it may listen on)
    fwd_ok = "local" if fwd == "local" else f"yes|all|{fwd}"
    match_text = "\n    ".join(match)
    return f"""# {what}
#    Its keys are in {keys} (root's), which sshd uses for {u} alone.
nologin=/usr/sbin/nologin; [ -x $nologin ] || nologin=/bin/false
id {u} >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/{u} --shell $nologin {u}
usermod -p '*' {u}     # no password, but not "locked": sshd refuses locked accounts without PAM
cat > {keys} <<'KEY'
{key_text}
KEY
chown root:root {keys}
chmod 644 {keys}
block='Match User {u}
    AuthorizedKeysFile {keys}
    PubkeyAuthentication yes
    {match_text}
    PermitTTY no
    X11Forwarding no
    AllowAgentForwarding no
    PasswordAuthentication no'
cfg=/etc/ssh/sshd_config
# a copy of sshd's config first: if the result fails `sshd -t`, all of it goes back
before=$(mktemp -d /root/sshd-before-{u}.XXXXXX)
cp -a $cfg $before/
[ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d $before/
undo() {{
  cp -a $before/sshd_config $cfg
  if [ -d $before/sshd_config.d ]; then rm -rf /etc/ssh/sshd_config.d && cp -a $before/sshd_config.d /etc/ssh/; fi
}}
if [ -d /etc/ssh/sshd_config.d ] && grep -qiE '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config.d' $cfg; then
  printf '%s\\n' "$block" > /etc/ssh/sshd_config.d/{u}.conf
else
  # no sshd_config.d: the block at the end of sshd_config (where Match blocks belong), between markers
  sed -i '/^# >>> {u}/,/^# <<< {u}/d' $cfg
  printf '\\n# >>> {u} (agent-sandboxes relay)\\n%s\\n# <<< {u}\\n' "$block" >> $cfg
fi
for f in $cfg /etc/ssh/sshd_config.d/*.conf; do
  [ -f "$f" ] || continue
  if grep -qiE '^[[:space:]]*AllowUsers[[:space:]]' "$f" && ! grep -qiE '^[[:space:]]*AllowUsers[[:space:]].*[[:space:]]{u}([[:space:]]|$)' "$f"; then
    sed -i -E 's/^([[:space:]]*[Aa][Ll][Ll][Oo][Ww][Uu][Ss][Ee][Rr][Ss][[:space:]].*)$/\\1 {u}/' "$f"
    echo "Added {u} to AllowUsers in $f"
  fi
done
if ! sshd -t; then
  undo
  echo "sshd rejected the new config: all of it put back as it was ($before), nothing reloaded" >&2
  exit 1
fi
echo "sshd's config before this script: $before"
systemctl reload ssh 2>/dev/null || systemctl reload sshd
rm -f /var/lib/{u}/.ssh/authorized_keys     # from an older version of this script; {keys} is the one now

# What sshd will really do for {u}
eff=$(sshd -T -C user={u},host=relay-check,addr=127.0.0.1 2>&1) || true
problem() {{ echo "PROBLEM: $*" >&2; problems=1; }}
problems=0
echo "$eff" | grep -qx "authorizedkeysfile {keys}" ||
  problem "sshd doesn't read {keys} for {u} (an earlier Match block in its config sets AuthorizedKeysFile?)"
echo "$eff" | grep -qx "pubkeyauthentication yes" || problem "sshd has key logins off for {u}"
echo "$eff" | grep -qE "^allowtcpforwarding ({fwd_ok})$" || problem "sshd doesn't allow {u} {fwd} forwarding, or allows more"
if echo "$eff" | grep -q "^allowusers " && ! echo "$eff" | grep -qx "allowusers {u}"; then problem "AllowUsers leaves out {u}"; fi
echo "$eff" | grep -q "^allowgroups " && problem "sshd has AllowGroups: add {u} to one of those groups"
echo "$eff" | grep -qE "^deny(users|groups) " && echo "note: sshd has DenyUsers / DenyGroups: make sure {u} isn't in them" >&2
echo "Keys installed for {u}: $(ssh-keygen -lf {keys} | cut -d' ' -f2 | tr '\\n' ' ')"
[ $problems = 0 ] || exit 1
"""


HOST_KEY_PART = """# 0. The key policy: this VPS's RSA host key, 4096-bit (the tunnel and the Macs only accept RSA host keys).
#    Its other host keys stay for your own ssh clients.
hk=/etc/ssh/ssh_host_rsa_key
bits=$(ssh-keygen -lf $hk.pub 2>/dev/null | cut -d' ' -f1)
if [ "${bits:-0}" -lt 4096 ]; then
  rm -f $hk $hk.pub
  ssh-keygen -q -t rsa -b 4096 -N "" -f $hk
  systemctl reload ssh 2>/dev/null || systemctl reload sshd
  echo "Made a 4096-bit RSA host key (was ${bits:-none})"
fi
echo "This VPS's RSA host key: $(ssh-keygen -lf $hk.pub | cut -d' ' -f2)  (Settings, Sharing relay: Re-check host key, and compare)"
"""


def vps_script(build_cas: list[str] | None = None) -> str:
    """build_cas: while Macs elsewhere may build through the VPS, the public
    keys that sign their certificates (Build workers): the VPS trusts the new
    one, and an old one while Macs may still hold its certificates."""
    cfg, pub = settings(), public_key()
    if not cfg["shareHost"] or not pub:
        return ""
    names = cfg["shareHost"] + (f", {cfg['desktopHost']}" if cfg["desktopHost"] else "")
    u, p = RELAY_USER, shares.RELAY_PORT
    listen = [p] + ([BUILD_PORT] if build_cas is not None else [])
    opts = ("restrict,port-forwarding," + ",".join(f'permitlisten="127.0.0.1:{x}"' for x in listen)
            + ',command="/bin/false"')
    # the old Ed25519 tunnel key too, until the tunnel has moved to the RSA one
    user_part = vps_user_part(
        u, "1. A user that may only open the tunnels: no shell, no other forwards.",
        [f"{opts} {k}" for k in (pub, old_public_key()) if k],
        ["AllowTcpForwarding remote", "PermitListen " + " ".join(f"127.0.0.1:{x}" for x in listen)], "remote")
    if build_cas is not None:
        lines = [f'cert-authority,principals="{JUMP_USER}",restrict,port-forwarding,'
                 f'permitopen="127.0.0.1:{BUILD_PORT}",command="/bin/false" {" ".join(ca.split()[:2])} '
                 f'agent-sandboxes-build-ca{"" if i == 0 else "-old"}' for i, ca in enumerate(build_cas)]
        user_part += "\n" + vps_user_part(
            JUMP_USER, f"1b. Mac build workers' way to the build host: they may only open 127.0.0.1:{BUILD_PORT}"
            " (the build tunnel), with a certificate this host signs for each worker. Adding a Mac needs"
            " nothing here.", lines, ["AllowTcpForwarding local", f"PermitOpen 127.0.0.1:{BUILD_PORT}",
                                      "PermitListen none"], "local")
    user_part = HOST_KEY_PART + "\n" + user_part
    caddy = caddy_cloudflare(names, p) if cfg["cloudflare"] else f"""# 2. Caddy: HTTPS for {names} (Let's Encrypt), to the tunnel (it sets X-Forwarded-For itself)
command -v caddy >/dev/null 2>&1 || {{ apt-get update && apt-get install -y caddy; }}
cat > /etc/caddy/aio-share.caddy <<'CADDY'
{names} {{
	tls {{
		key_type p384
		curves secp384r1
	}}
	reverse_proxy 127.0.0.1:{p}
}}
CADDY
"""
    return f"""#!/bin/sh
# Agent Sandboxes sharing relay: run this on the VPS as root (Debian / Ubuntu).
# Needs DNS for {names} pointing at this VPS, and ports 80 and 443 open.
set -eu

{user_part}
{caddy}grep -q '^import /etc/caddy/aio-share.caddy' /etc/caddy/Caddyfile 2>/dev/null || \\
  printf '\\nimport /etc/caddy/aio-share.caddy\\n' >> /etc/caddy/Caddyfile
caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
systemctl reload caddy || systemctl restart caddy
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q '^Status: active'; then ufw allow 80/tcp; ufw allow 443/tcp; fi
echo "Relay ready: back in Settings, Sharing relay, check it from the internet."
"""


# ---------------------------------------------------------------- the tunnel

class Tunnel:
    """ssh -N -R, restarted with a growing delay when it exits; state for Settings.
    forward(): the -R spec, or None while it shouldn't run."""

    def __init__(self, label: str, forward, enabled=lambda: settings()["tunnel"]):
        self.label = label
        self.forward = forward
        self.enabled = enabled
        self.proc: asyncio.subprocess.Process | None = None
        self.task: asyncio.Task | None = None
        self.state = "off"
        self.error = ""
        self.since = 0.0

    def command(self) -> list[str]:
        env = settings()
        # the RSA key first; the old Ed25519 one too while the VPS may only have that
        keys = ["-i", str(KEY)] + (["-i", str(OLD_KEY)] if OLD_KEY.is_file() else [])
        return ["ssh", "-F", "none", "-N", "-T", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                *keys, *ssh_opts(OLD_KEY.is_file()), "-o", f"UserKnownHostsFile={KNOWN}", "-o", "StrictHostKeyChecking=yes",
                "-o", "ExitOnForwardFailure=yes", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                "-o", "ConnectTimeout=15", "-p", str(env["sshPort"]),
                "-R", self.forward(), f"{RELAY_USER}@{env['vps']}"]

    def ready(self) -> bool:
        env = settings()
        return bool(env["vps"] and env["shareHost"] and (KEY.is_file() or OLD_KEY.is_file()) and KNOWN.is_file())

    async def apply(self):
        """Start, restart or stop it to match the settings."""
        await self.stop()
        if OLD_KEY.is_file() and not KEY.is_file():
            await ensure_key()                     # the RSA key, offered first from now on
        if self.enabled() and self.ready() and self.forward():
            self.task = asyncio.create_task(self._loop())

    async def stop(self):
        task, self.task = self.task, None
        if task:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
        self.state, self.error = "off", ""

    async def _loop(self):
        delay = 5
        try:
            while True:
                self.state, self.since = "connecting", time.time()
                self.proc = await asyncio.create_subprocess_exec(
                    *self.command(), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.PIPE, preexec_fn=die_with_parent)
                watch = asyncio.create_task(self._up_after(self.proc))
                raw = b""
                while chunk := await self.proc.stderr.read(4096):
                    raw = (raw + chunk)[-4000:]
                err = raw.decode(errors="replace")
                rc = await self.proc.wait()
                watch.cancel()
                lived = time.time() - self.since
                msg = " ".join(ln for ln in err.strip().splitlines()
                               if not ln.startswith("Warning: Permanently added"))[-300:]
                self.error = msg or f"ssh exited ({rc})"
                self.state = "down"
                shares.log(f"{self.label} down after {lived:.0f} s: {self.error}")
                delay = 5 if lived > 120 else min(delay * 2, 120)
                await asyncio.sleep(delay)
        finally:
            if self.proc and self.proc.returncode is None:
                self.proc.terminate()
                try:
                    await asyncio.wait_for(self.proc.wait(), 5)
                except TimeoutError:
                    self.proc.kill()
            self.proc = None

    async def _up_after(self, proc):
        """ExitOnForwardFailure: still running a few seconds in means the forward is up."""
        await asyncio.sleep(6)
        if proc.returncode is None and proc is self.proc:
            self.state, self.error = "up", ""
            shares.log(f"{self.label} up")

    def status(self) -> dict:
        return {"state": self.state, "error": self.error, "since": int(self.since)}


tunnel = Tunnel("relay tunnel", lambda: f"127.0.0.1:{shares.RELAY_PORT}:127.0.0.1:{shares.config()['port']}")
build_target = {"to": None}          # (host, port) of the build host's sshd while Macs elsewhere may build


def _build_forward() -> str | None:
    if not build_target["to"]:
        return None
    h, p = build_target["to"]
    return f"127.0.0.1:{BUILD_PORT}:{f'[{h}]' if ':' in h else h}:{p}"


# its own ssh, so a VPS not yet set up for it (the script not run again) can't take sharing down;
# and it runs whether or not the sharing tunnel is switched on
build_tunnel = Tunnel("build tunnel", _build_forward, enabled=lambda: True)
