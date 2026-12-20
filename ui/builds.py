"""Apple builds: the web UI's side of the build host (buildhost/aio-buildd).

A workspace with "Apple builds" ticked gets an MCP server, aio-builds, that
the agent reaches like an API token route: nono's proxy adds the workspace's
key (X-AIO-Build) on the way to the proxy service's bridge (/~build), which
looks the key up and passes the request here, on a Unix socket only the
proxy service can reach, naming the workspace. The agent never holds a git
credential or a connection to the build host:

  submit   copy the commit out of the workspace's repo into a clean mirror
           here (secrets/builds/mirrors/<ws>.git; git's upload-pack, which is
           safe on an untrusted repo, and never the repo's hooks or config),
           tag it build/<id> with the job as the tag message, and push the tag
           to the build host over ssh with the UI's key
  watch    one long-running `ssh … watch`: the build host's state, kept here
           for the UI and the MCP tools
  …        log, result, file, cancel, abandon: one ssh command each (a shared
           ssh connection, ControlMaster)

The build host's key and address: secrets/builds/ (bin/install-buildhost
sets them up for a build host on this machine).
"""

import asyncio
import base64
import hmac
import json
import os
import re
import secrets
import shlex
import shutil
import time
from pathlib import Path

from common import RUNTIME, SECRETS

BUILDS_DIR = SECRETS / "builds"
CONFIG_FILE = BUILDS_DIR / "config.json"
UI_KEY = BUILDS_DIR / "ui_key"              # RSA-4096 (the key policy)
OLD_UI_KEY = BUILDS_DIR / "ui_ed25519"      # before it: used until the build host has the new key
KNOWN_HOSTS = BUILDS_DIR / "known_hosts"
MCP_KEYS = BUILDS_DIR / "mcp"               # one per workspace with builds on: what nono injects
WORKER_KEYS = BUILDS_DIR / "workers.json"   # {name: ssh public key}, as added here: vouches for seal keys
MIRRORS = BUILDS_DIR / "mirrors"
MCP_SOCK = RUNTIME / "builds-mcp.sock"      # the proxy service's bridge connects here
ROUTE = "aio_build"                          # nono route: $AIO_BUILD_BASE_URL, $AIO_BUILD_KEY
MCP_NAME = "aio-builds"

ID_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")
WS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,29}$")
REF_RE = re.compile(r"^(HEAD|[A-Za-z0-9][A-Za-z0-9._/-]{0,100})$")
HOST_RE = re.compile(r"^([a-z_][a-z0-9_-]{0,31}@)?([A-Za-z0-9][A-Za-z0-9.-]{0,252}|\[[0-9A-Fa-f:.]+\])$")
WORKER_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,29}$")
# The job spec; the build host and the worker check the same rules
SPEC_RULES = {
    "action": re.compile(r"^(build|test|run|screenshots|archive|export)$"),
    "scheme": re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.+-]{0,99}$"),
    "project": re.compile(r"^$|^(?![/-])(?!.*(^|/)\.\.(/|$))[A-Za-z0-9 _.+/-]{1,200}$"),
    "destination": re.compile(r"^$|^[A-Za-z0-9 _.,=:()+/-]{1,200}$"),
    "configuration": re.compile(r"^$|^[A-Za-z0-9_-]{1,40}$"),
}
FINAL = {"passed", "failed", "error", "cancelled", "timeout", "abandoned"}
TEAM_RE = re.compile(r"^[A-Z0-9]{10}$")
# A version label a worker declares (config.json "xcode"), and that a job may
# require: the build host routes a job with an "xcode" only to a worker that
# declares exactly that string. A free label (e.g. "16.2", "16.3 beta"); nothing
# builds a shell command from it.
XCODE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$")
METHODS = ("app-store-connect", "release-testing", "debugging", "enterprise")

# Screenshot plans (run and screenshots jobs), checked the same way by
# the UI, aio-buildd and the worker, which builds simctl commands from them
PLAN_KEYS = ("shots", "devices", "appearances", "locales", "status_bar", "grant", "only_testing")
PLAN_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")
PLAN_ARG_RE = re.compile(r"^[A-Za-z0-9 _.,=:/+@%()-]{0,200}$")
PLAN_ENV_RE = re.compile(r"^[A-Z_][A-Z0-9_]{0,63}$")
PLAN_URL_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]{0,30}:[A-Za-z0-9._~:/?#@!&()*+,;=%-]{1,300}$")
PLAN_DEVICE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ()._-]{0,59}$")
PLAN_LOCALE_RE = re.compile(r"^[a-z]{2,3}([_-][A-Za-z0-9]{2,8}){0,2}$")
PLAN_TEST_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,99}(/[A-Za-z_][A-Za-z0-9_]{0,99}){0,2}$")
MAX_SHOTS = 60          # screenshots per job
MAX_TEST_RUNS = 16      # device x locale x appearance runs of a screenshots job


def check_plan(spec: dict) -> str:
    """'' if the job's screenshot plan (if any) is acceptable, else why not."""
    action = spec.get("action")
    used = [k for k in PLAN_KEYS if k in spec]
    if used and action not in ("run", "screenshots"):
        return f"{', '.join(used)}: for run and screenshots jobs"

    def strs(k, rx, most):
        v = spec.get(k, [])
        return (isinstance(v, list) and len(v) <= most and len(set(v)) == len(v)
                and all(isinstance(x, str) and rx.match(x) for x in v))
    if not strs("devices", PLAN_DEVICE_RE, 4):
        return "devices: up to 4 Simulator device names, e.g. iPhone 16 Pro Max"
    if not strs("locales", PLAN_LOCALE_RE, 4):
        return "locales: up to 4, e.g. en_US, de_DE"
    if not strs("appearances", re.compile(r"^(light|dark)$"), 2):
        return "appearances: light and/or dark"
    if not strs("only_testing", PLAN_TEST_RE, 8):
        return "only_testing: up to 8 of Target, Target/Class or Target/Class/testMethod"
    if spec.get("only_testing") and action != "screenshots":
        return "only_testing: for screenshots jobs"
    if spec.get("status_bar", "clean") != "clean" or spec.get("grant", "all") != "all":
        return "status_bar: clean; grant: all"
    shots = spec.get("shots", [])
    if not isinstance(shots, list) or len(shots) > 12:
        return "shots: up to 12"
    if shots and action != "run":
        return "shots: for run jobs (a screenshots job's come from its UI tests)"
    names = set()
    for s in shots:
        if not isinstance(s, dict) or set(s) - {"name", "args", "env", "url", "wait"}:
            return "each shot: name, and optionally args, env, url, wait"
        if not isinstance(s.get("name"), str) or not PLAN_NAME_RE.match(s["name"]) or s["name"] in names:
            return "shot names: lowercase letters, digits and dashes, unique"
        names.add(s["name"])
        a = s.get("args", [])
        if not isinstance(a, list) or len(a) > 10 or not all(isinstance(x, str) and PLAN_ARG_RE.match(x) for x in a):
            return f"shot {s['name']}: args, up to 10 (letters, digits, spaces and _ . , = : / + @ % ( ) -)"
        e = s.get("env", {})
        if not isinstance(e, dict) or len(e) > 10 or not all(
                PLAN_ENV_RE.match(k) and isinstance(v, str) and PLAN_ARG_RE.match(v) for k, v in e.items()):
            return f"shot {s['name']}: env, up to 10 NAME: value"
        if "url" in s and not (isinstance(s["url"], str) and PLAN_URL_RE.match(s["url"])):
            return f"shot {s['name']}: url, a deep link such as myapp://notes/1"
        w = s.get("wait", 5)
        if not isinstance(w, int) or isinstance(w, bool) or not 0 <= w <= 60:
            return f"shot {s['name']}: wait, 0-60 seconds"
    runs = max(1, len(spec.get("devices", []))) * max(1, len(spec.get("locales", []))) \
        * max(1, len(spec.get("appearances", [])))
    if action == "run" and runs * max(1, len(shots)) > MAX_SHOTS:
        return f"at most {MAX_SHOTS} screenshots per job (devices x locales x appearances x shots)"
    if action == "screenshots" and runs > MAX_TEST_RUNS:
        return f"at most {MAX_TEST_RUNS} device x locale x appearance runs per job"
    return ""


class BuildError(Exception):
    pass


# ---------------------------------------------------------------- config
def config() -> dict:
    try:
        c = json.loads(CONFIG_FILE.read_text())
    except (OSError, ValueError):
        c = {}
    return {"host": c.get("host", ""), "port": int(c.get("port", 22) or 22), "remote": c.get("remote") is True}


def save_config(host: str, port: int, remote: bool | None = None):
    host, port = host.strip(), int(port)
    if host and not HOST_RE.match(host):
        raise BuildError("Build host: user@host, e.g. aiogit@127.0.0.1")
    if not 1 <= port <= 65535:
        raise BuildError("Port: 1-65535")
    old = config()
    remote = old["remote"] if remote is None else bool(remote)
    BUILDS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = CONFIG_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps({"host": host, "port": port, "remote": remote}) + "\n")
    tmp.chmod(0o600)
    tmp.replace(CONFIG_FILE)
    if (old["host"], old["port"]) != (host, port):
        KNOWN_HOSTS.unlink(missing_ok=True)         # a new host: trust its key on first contact


async def ensure_key() -> str:
    """This host's key for the build host (made once, RSA-4096). An older
    Ed25519 key stays in use until rotate_key() has handed the build host the
    new one."""
    import keypolicy
    BUILDS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not UI_KEY.is_file():
        p = await asyncio.create_subprocess_exec(
            "ssh-keygen", "-q", *keypolicy.SSH_KEYGEN, "-N", "", "-C", "agent-sandboxes-ui", "-f", str(UI_KEY),
            stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        await p.wait()
    try:
        return UI_KEY.with_suffix(".pub").read_text().strip()
    except OSError:
        return ""


def active_key() -> Path:
    return OLD_UI_KEY if OLD_UI_KEY.is_file() else UI_KEY


async def rotate_key() -> str:
    """While the old key is still in use: have the build host swap it for the
    new one (aio-buildd ui-key-replace, over the old key), check the new one
    works, then forget the old one. Returns what happened, or "" if nothing to do."""
    if not OLD_UI_KEY.is_file() or not config()["host"]:
        return ""
    new = await ensure_key()
    await call_json("ui-key-replace", input=new.encode())          # still over the old key
    for p in (OLD_UI_KEY, OLD_UI_KEY.with_suffix(".pub")):
        p.rename(p.with_name(p.name + ".retired"))                 # the new one, from here on
    try:
        await call_json("version")
    except BuildError:
        for p in (OLD_UI_KEY, OLD_UI_KEY.with_suffix(".pub")):     # put it back: the build host still has it?
            p.with_name(p.name + ".retired").rename(p)
        raise
    for p in (OLD_UI_KEY, OLD_UI_KEY.with_suffix(".pub")):
        p.with_name(p.name + ".retired").unlink(missing_ok=True)
    return "This host's key for the build host is now RSA-4096 (the key policy)"


def host_key() -> str:
    """The build host's key ("type base64") as this host pinned it on first
    contact: the worker's installer pins it on the Mac, under the name and
    port the Mac uses, so the Mac never trusts a key on first contact. Its
    RSA key: the only kind the key policy's ssh options accept."""
    try:
        lines = [ln.split() for ln in KNOWN_HOSTS.read_text().splitlines() if ln.strip() and not ln.startswith("#")]
    except OSError:
        return ""
    lines = [f for f in lines if len(f) >= 3]
    f = next((f for f in lines if f[1] == "ssh-rsa"), None)
    return f"{f[1]} {f[2]}" if f else ""


def target() -> tuple[str, int]:
    """Where this host reaches the build host's sshd (the build relay forwards there)."""
    c = config()
    host = c["host"].rpartition("@")[2].strip("[]")
    return host, c["port"]


def ssh_base() -> list[str]:
    import keypolicy
    c = config()
    key = active_key()
    # until rotate_key() has run, the old Ed25519 key must still be offered (that one key only)
    old = ["-o", "PubkeyAcceptedAlgorithms=rsa-sha2-512,ssh-ed25519"] if key == OLD_UI_KEY else []
    return ["ssh", "-F", "/dev/null", "-i", str(key), "-o", "IdentitiesOnly=yes", *old, *keypolicy.SSH_OPTS,
            "-o", f"UserKnownHostsFile={KNOWN_HOSTS}", "-o", "StrictHostKeyChecking=accept-new",
            "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=20",
            # per key: a connection made with the old key isn't reused after a rotation
            "-o", "ControlMaster=auto", "-o", f"ControlPath={RUNTIME}/builds-ssh-{'o' if key == OLD_UI_KEY else 'n'}-%C",
            "-o", "ControlPersist=300", "-p", str(c["port"])]


def repo_url(ws: str) -> str:
    c = config()
    user, _, host = c["host"].rpartition("@")
    return f"ssh://{user + '@' if user else ''}{host}:{c['port']}/{ws}.git"


async def call(*cmd: str, input: bytes | None = None, timeout: float = 30) -> bytes:
    if not config()["host"]:
        raise BuildError("No build host set up (Build workers → Apple builds)")
    p = await asyncio.create_subprocess_exec(
        *ssh_base(), config()["host"], " ".join(shlex.quote(c) for c in cmd),
        stdin=asyncio.subprocess.PIPE if input is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(p.communicate(input), timeout)
    except asyncio.TimeoutError:
        p.kill()
        raise BuildError(f"the build host didn't answer ({cmd[0]})")
    if p.returncode != 0:
        msg = err.decode(errors="replace").strip().splitlines()
        raise BuildError((msg[-1] if msg else f"ssh exited {p.returncode}").removeprefix("aio-buildd: "))
    return out


async def call_json(*cmd: str, input: bytes | None = None) -> dict:
    try:
        return json.loads(await call(*cmd, input=input))
    except ValueError:
        raise BuildError(f"the build host sent something that isn't JSON ({cmd[0]})")


# ---------------------------------------------------------------- monitor
class Monitor:
    """The build host's state, from one `ssh … watch` (it sends a snapshot on
    every change). Restarted when the config changes."""

    def __init__(self):
        self.state: dict = {}
        self.connected = False
        self.error = ""
        self.since = 0.0
        self.task: asyncio.Task | None = None
        self.changed = asyncio.Event()

    def start(self):
        if self.task:
            self.task.cancel()
        self.state, self.connected, self.error = {}, False, ""
        self.task = asyncio.create_task(self.run())

    async def run(self):
        delay = 2
        while True:
            if not config()["host"]:
                self.error = ""
                await asyncio.sleep(10)
                continue
            proc = None
            try:
                await ensure_key()
                if OLD_UI_KEY.is_file():
                    try:
                        if said := await rotate_key():
                            print(f"Apple builds: {said}", flush=True)
                    except BuildError as e:          # an older aio-buildd: run bin/install-buildhost there
                        self.error = f"couldn't move to this host's RSA-4096 key yet: {e}"
                proc = await asyncio.create_subprocess_exec(
                    *ssh_base(), config()["host"], "watch", stdin=asyncio.subprocess.DEVNULL,
                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, limit=16 << 20)
                while True:
                    line = await asyncio.wait_for(proc.stdout.readline(), 60)
                    if not line:
                        break
                    try:
                        msg = json.loads(line)
                    except ValueError:
                        continue
                    if msg.get("type") == "status":
                        self.state, self.connected, self.error, delay = msg, True, "", 2
                        self.since = time.time()
                        self.changed.set()
                        self.changed = asyncio.Event()
                err = (await proc.stderr.read()).decode(errors="replace").strip().splitlines()
                self.error = (err[-1] if err else "the build host closed the connection").removeprefix("aio-buildd: ")
            except asyncio.CancelledError:
                if proc and proc.returncode is None:
                    proc.kill()
                raise
            except (OSError, asyncio.TimeoutError, ValueError) as e:
                self.error = f"no answer from the build host ({e.__class__.__name__})"
            finally:
                if proc and proc.returncode is None:
                    proc.kill()
                    await proc.wait()
            self.connected = False
            await asyncio.sleep(delay)
            delay = min(delay * 2, 60)

    def jobs(self, ws: str) -> list[dict]:
        return list(self.state.get("repos", {}).get(ws, []))

    def job(self, ws: str, jid: str) -> dict | None:
        return next((j for j in self.jobs(ws) if j["id"] == jid), None)

    def workers(self) -> list[dict]:
        return list(self.state.get("workers", []))


monitor = Monitor()


def overview() -> dict:
    c = config()
    return {"host": c["host"], "port": c["port"], "connected": monitor.connected, "error": monitor.error,
            "workers": monitor.workers(), "version": monitor.state.get("version", ""),
            "repos": {k: len(v) for k, v in monitor.state.get("repos", {}).items()}}


async def wait_for_change(ws: str, jid: str, until: float):
    """Until the job is finished, or the time is up."""
    while time.time() < until:
        j = monitor.job(ws, jid)
        if j and j.get("state") in FINAL:
            return
        try:
            await asyncio.wait_for(monitor.changed.wait(), max(0.1, min(5, until - time.time())))
        except asyncio.TimeoutError:
            pass


# ---------------------------------------------------------------- submit
def mcp_key_path(ws: str) -> Path:
    return MCP_KEYS / f"{ws}.key"


def ensure_mcp_key(ws: str) -> Path:
    p = mcp_key_path(ws)
    if not p.is_file():
        MCP_KEYS.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("aiob_" + secrets.token_urlsafe(32))
    return p


def workspace_for_key(key: str) -> str:
    """The proxy service's lookup (constant time per key)."""
    found = ""
    for p in MCP_KEYS.glob("*.key"):
        try:
            if hmac.compare_digest(p.read_text().strip().encode(), key.strip().encode()) and key:
                found = p.stem
        except OSError:
            pass
    return found


def git_env(home: Path) -> dict:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "LANG": "C.UTF-8",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_TERMINAL_PROMPT": "0",
            "GIT_SSH_COMMAND": " ".join(shlex.quote(x) for x in ssh_base())}


async def git(*args: str, env: dict, input: bytes | None = None, timeout: float = 300) -> str:
    p = await asyncio.create_subprocess_exec(
        "git", *args, env=env, stdin=asyncio.subprocess.PIPE if input is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    try:
        out, err = await asyncio.wait_for(p.communicate(input), timeout)
    except asyncio.TimeoutError:
        p.kill()
        raise BuildError(f"git {args[0]} took too long")
    if p.returncode != 0:
        verb = next((a for i, a in enumerate(args) if not a.startswith("-")
                     and (i == 0 or args[i - 1] not in ("--git-dir", "-c"))), "")
        raise BuildError(f"git {verb}: {err.decode(errors='replace').strip()[-400:]}")
    return out.decode().strip()


def source_git_dir(ws_dir: str, sub: str) -> Path:
    """The workspace's repo, which the agent controls: a plain .git folder
    inside the project folder, not one that borrows objects from elsewhere
    (what's sent is only what that repo holds)."""
    root = Path(ws_dir).resolve()
    top = (root / sub).resolve() if sub else root
    if not top.is_relative_to(root):
        raise BuildError("repo: a folder inside the project")
    g = top / ".git"
    if g.is_symlink() or not g.is_dir():
        raise BuildError(f"No git repository at {top} (a .git folder; worktrees and submodule checkouts aren't "
                         "supported): git init and commit first")
    for f in ("commondir", "objects/info/alternates"):
        if (g / f).exists():
            raise BuildError(f"{g}/{f} exists: a repository that borrows objects from elsewhere can't be sent")
    if not g.resolve().is_relative_to(root):
        raise BuildError("the repository is outside the project folder")
    for d in ("objects", "refs"):
        if (g / d).is_symlink():
            raise BuildError(f"{g}/{d} is a symlink: not sending objects from elsewhere")
    for top_dir, dirs, files in os.walk(g / "objects"):
        if any(os.path.islink(os.path.join(top_dir, x)) for x in dirs + files):
            raise BuildError(f"{g}/objects holds symlinks: not sending objects from elsewhere")
    return g


def clean_spec(params: dict) -> dict:
    spec = {"v": 1}
    for k, rx in SPEC_RULES.items():
        v = params.get(k, "")
        v = "" if v is None else str(v).strip()
        if not rx.match(v):
            raise BuildError(f"{k}: {'required' if not v else 'not allowed: ' + v[:60]}")
        spec[k] = v
    if spec["action"] == "export":
        raise BuildError("an export is export_build's: it signs an archive build")
    if spec["action"] in ("test", "run", "screenshots") and not spec["destination"].startswith("platform="):
        raise BuildError(f"{spec['action']} needs a destination, e.g. platform=iOS Simulator,name=iPhone 16 Pro")
    spec.update(plan_from(params, spec))
    if why := check_plan(spec):
        raise BuildError(why)
    team = str(params.get("team") or "").strip()
    if team:
        if spec["action"] != "archive" or not TEAM_RE.match(team):
            raise BuildError("team: an archive's 10-character Apple team ID")
        spec["team"] = team
    xcode = str(params.get("xcode") or "").strip()
    if xcode:
        if not XCODE_RE.match(xcode):
            raise BuildError("xcode: a worker's declared version, e.g. 16.2")
        spec["xcode"] = xcode
    t = params.get("timeout_min", 60)
    try:
        t = int(t)
    except (TypeError, ValueError):
        raise BuildError("timeout_min: a number of minutes")
    if not 1 <= t <= 240:
        raise BuildError("timeout_min: 1-240")
    spec["timeout_min"] = t
    return spec


def plan_from(params: dict, spec: dict) -> dict:
    """The screenshot plan's fields from the tool's (or the form's) arguments."""
    def as_list(v):
        if v is None or v == "" or v == []:
            return []
        if isinstance(v, str):
            return [x.strip() for x in v.split(",") if x.strip()]
        return v if isinstance(v, list) else [v]
    plan = {}
    devices = as_list(params.get("devices"))
    if spec["action"] in ("run", "screenshots") and not devices \
            and not re.search(r"(?:^|,)name=[^,]+", spec["destination"]):
        raise BuildError(f"{spec['action']}: name a Simulator device, in the destination (name=…) or devices")
    appearances = as_list(params.get("appearances") or params.get("appearance"))
    if appearances == ["both"]:
        appearances = ["light", "dark"]
    for k, v in (("devices", devices), ("appearances", appearances), ("locales", as_list(params.get("locales"))),
                 ("only_testing", as_list(params.get("only_testing")))):
        if v:
            plan[k] = v
    if params.get("status_bar") in (True, "clean", "yes", "true"):
        plan["status_bar"] = "clean"
    if params.get("grant_permissions") in (True, "all", "yes", "true") or params.get("grant") == "all":
        plan["grant"] = "all"
    shots = params.get("shots")
    if isinstance(shots, str) and shots.strip():
        try:
            shots = json.loads(shots)
        except ValueError:
            raise BuildError("shots: a JSON list of {name, args, env, url, wait}") from None
    if shots:
        plan["shots"] = shots
    return plan


async def submit(ws: str, ws_dir: str, params: dict, by: str) -> dict:
    if not WS_RE.match(ws):
        raise BuildError("bad workspace")
    if not config()["host"]:
        raise BuildError("No build host is set up (Build workers → Apple builds)")
    spec = clean_spec(params)
    if want := spec.get("xcode"):
        # Route by version: the job will only be claimed by a worker that
        # declares this exact version. Catch a typo here (while we know the
        # workers) rather than letting it wait in the queue forever.
        have = sorted({w.get("xcode", "") for w in monitor.workers() if w.get("xcode")})
        if have and want not in have:
            raise BuildError(f"xcode {want}: no worker offers it. Available: {', '.join(have)}")
    ref = str(params.get("ref") or "HEAD").strip()
    sub = str(params.get("repo") or "").strip().strip("/")
    if not REF_RE.match(ref) or ".." in ref:
        raise BuildError("ref: a branch or tag name, or HEAD")
    if sub and not SPEC_RULES["project"].match(sub):
        raise BuildError("repo: a folder inside the project")
    src = source_git_dir(ws_dir, sub)
    await ensure_key()
    mirror = MIRRORS / f"{ws}.git"
    env = git_env(MIRRORS)
    if not (mirror / "HEAD").is_file():
        MIRRORS.mkdir(mode=0o700, parents=True, exist_ok=True)
        await git("init", "-q", "--bare", str(mirror), env=env)
    g = ("--git-dir", str(mirror), "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=always")
    jid = new_job_id()
    tmp_ref = f"refs/src/{jid}"
    await git(*g, "fetch", "-q", "--no-tags", "--no-write-fetch-head", f"file://{src}",
              f"+{ref}:{tmp_ref}", env=env, timeout=600)
    try:
        commit = await git(*g, "rev-parse", "--verify", f"{tmp_ref}^{{commit}}", env=env)
        await push_job(ws, jid, spec, commit, by)
    finally:
        try:
            await git(*g, "update-ref", "-d", tmp_ref, env=env)
        except BuildError:
            pass
    return {"workspace": ws, "id": jid, "commit": commit, "spec": spec, "state": "queued"}


def new_job_id() -> str:
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(3)


async def push_job(ws: str, jid: str, spec: dict, commit: str, by: str):
    """Tag the commit (already in the workspace's mirror) build/<id> with the
    job as the message, and push the tag."""
    mirror = MIRRORS / f"{ws}.git"
    env = git_env(MIRRORS)
    g = ("--git-dir", str(mirror), "-c", "core.hooksPath=/dev/null")
    spec.update(workspace=ws, commit=commit, by=by, submitted=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
    msg = json.dumps(spec, indent=1, sort_keys=True) + "\n"
    await git(*g, "-c", "user.name=agent-sandboxes", "-c", "user.email=builds@agent-sandboxes.invalid",
              "tag", "-a", "-F", "-", f"build/{jid}", commit, env=env, input=msg.encode())
    await git(*g, "push", "-q", repo_url(ws), f"refs/tags/build/{jid}", env=env, timeout=900)


# ---------------------------------------------------------------- exports (signing on a Mac)
def pinned_worker_keys() -> dict:
    try:
        return json.loads(WORKER_KEYS.read_text())
    except (OSError, ValueError):
        return {}


def pin_worker_key(name: str, key: str | None):
    keys = pinned_worker_keys()
    if key:
        keys[name] = " ".join(key.split()[:2])
    else:
        keys.pop(name, None)
    BUILDS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = WORKER_KEYS.with_suffix(".tmp")
    tmp.write_text(json.dumps(keys, indent=1) + "\n")
    tmp.chmod(0o600)
    tmp.replace(WORKER_KEYS)


async def synced_worker_keys() -> dict:
    pinned = pinned_worker_keys()
    missing = [w["name"] for w in monitor.workers() if w["name"] not in pinned]
    if missing:          # added before keys were pinned here: take the build host's once
        for k in (await call_json("worker-keys")).get("workers", []):
            if k["name"] in missing:
                pin_worker_key(k["name"], k["key"])
        pinned = pinned_worker_keys()
    return pinned


# ---------------------------------------------------------------- the VPS's jump account: certificates
# A Mac on another network gets through the sharing relay's VPS with its worker
# key and a certificate this host signs. The VPS trusts the signing key once
# (the VPS script), so adding a Mac needs nothing on the VPS. The certificate
# only lets that account forward to the build tunnel's port; the build host
# still checks the worker's own key. A removed worker's certificate isn't
# renewed: it stops working at the VPS when it expires.
JUMP_CA = BUILDS_DIR / "jump_signer"         # RSA-4096 (the key policy); its .pub goes in the VPS script
OLD_JUMP_CA = BUILDS_DIR / "jump_ca"         # Ed25519, from before: signs until the VPS trusts the new one
RETIRED_JUMP_CA = BUILDS_DIR / "jump_ca.retired"   # no longer signs; still in the VPS script for a week
RETIRE_DAYS = 7                              # workers fetch new certificates every few hours
JUMP_CERTS = BUILDS_DIR / "jump_certs.json"  # {name: {key, cert, expires, pushed, ca}}
JUMP_PRINCIPAL = "aio-buildjump"             # = relay.JUMP_USER
CERT_DAYS, RENEW_DAYS = 90, 30
CERT_RE = re.compile(r"^ssh-(rsa|ed25519)-cert-v01@openssh\.com [A-Za-z0-9+/]+=* ?[A-Za-z0-9 _.@-]{0,100}$")


def jump_ca_pub(create: bool = True) -> str:
    """The (new) signing key's public half ("type base64 comment"); made on first use."""
    import keypolicy
    if not JUMP_CA.is_file() and create:
        BUILDS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        subprocess_run(["ssh-keygen", "-q", *keypolicy.SSH_KEYGEN, "-N", "", "-C", "agent-sandboxes build CA",
                        "-f", str(JUMP_CA)])
    try:
        return JUMP_CA.with_suffix(".pub").read_text().strip()
    except OSError:
        return ""


def signer() -> Path:
    """The key that signs certificates now: the old one until the VPS trusts the new."""
    jump_ca_pub()
    return OLD_JUMP_CA if OLD_JUMP_CA.is_file() else JUMP_CA


def vps_trusted_cas() -> list[str]:
    """For the VPS script: the new signing key, plus an old one still in use or
    retired less than RETIRE_DAYS ago (so Macs can fetch their new certificate)."""
    out = [jump_ca_pub()]
    for p in (OLD_JUMP_CA, RETIRED_JUMP_CA):
        pub = p.with_name(p.name + ".pub") if p == RETIRED_JUMP_CA else p.with_suffix(".pub")
        if p.is_file() and pub.is_file() and (p == OLD_JUMP_CA or time.time() - p.stat().st_mtime < RETIRE_DAYS * 86400):
            out.append(pub.read_text().strip())
    return out


def probe_identity(d: Path) -> tuple[Path, Path]:
    """A throwaway key with a certificate from the new signing key, in d: to
    ask the VPS whether it trusts that key yet (relay.probe)."""
    import keypolicy
    jump_ca_pub()
    key = d / "probe"
    subprocess_run(["ssh-keygen", "-q", *keypolicy.SSH_KEYGEN, "-N", "", "-C", "agent-sandboxes probe", "-f", str(key)])
    subprocess_run(["ssh-keygen", "-q", "-s", str(JUMP_CA), *keypolicy.SSH_CERT_SIGN, "-I", "aio-probe",
                    "-n", JUMP_PRINCIPAL, "-V", "-5m:+10m", "-O", "clear", "-O", "force-command=/bin/false",
                    str(key) + ".pub"])
    return key, d / "probe-cert.pub"


def retire_old_ca():
    """The VPS trusts the new signing key: sign with it from now on (every
    certificate is signed again and handed out), keep the old for a week."""
    for src, dst in ((OLD_JUMP_CA, RETIRED_JUMP_CA),
                     (OLD_JUMP_CA.with_suffix(".pub"), RETIRED_JUMP_CA.with_name(RETIRED_JUMP_CA.name + ".pub"))):
        if src.is_file():
            src.rename(dst)
            os.utime(dst)


def subprocess_run(cmd: list[str], **kw):
    import subprocess
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=30, **kw)
    if p.returncode != 0:
        raise BuildError(f"{cmd[0]}: {(p.stderr or p.stdout).strip()[:300]}")
    return p


def jump_certs() -> dict:
    try:
        return json.loads(JUMP_CERTS.read_text())
    except (OSError, ValueError):
        return {}


def save_jump_certs(certs: dict):
    BUILDS_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = JUMP_CERTS.with_suffix(".tmp")
    tmp.write_text(json.dumps(certs, indent=1) + "\n")
    tmp.chmod(0o600)
    tmp.replace(JUMP_CERTS)


def sign_jump_cert(name: str, key: str) -> dict:
    """A certificate for the worker's key: principal aio-buildjump, port
    forwarding only (the VPS's own line also limits it to the build port)."""
    import tempfile
    import keypolicy
    ca = signer()
    alg = keypolicy.SSH_CERT_SIGN if ca == JUMP_CA else []          # RSA: rsa-sha2-512 signatures
    with tempfile.TemporaryDirectory(dir=BUILDS_DIR) as d:
        pub = Path(d) / "k.pub"
        pub.write_text(f"{key} aio-worker-{name}\n")
        subprocess_run(["ssh-keygen", "-q", "-s", str(ca), *alg, "-I", f"aio-worker-{name}", "-n", JUMP_PRINCIPAL,
                        "-V", f"-10m:+{CERT_DAYS}d", "-O", "clear", "-O", "permit-port-forwarding",
                        "-O", "force-command=/bin/false", str(pub)])
        cert = (Path(d) / "k-cert.pub").read_text().strip()
    return {"key": key, "cert": cert, "expires": int(time.time()) + CERT_DAYS * 86400, "pushed": False, "ca": ca.name}


async def renew_jump_certs() -> dict:
    """Sign (or renew) a certificate for every worker while Macs elsewhere may
    build, and hand each to the build host, where the worker picks it up over
    its working connection. Returns the certificates."""
    certs = jump_certs()
    if not config()["remote"]:
        return certs
    keys = await synced_worker_keys() if monitor.connected else pinned_worker_keys()
    changed = False
    for name in [n for n in certs if n not in keys]:
        certs.pop(name)
        changed = True
    for name, key in keys.items():
        c = certs.get(name)
        if not c or c.get("key") != key or c.get("expires", 0) - time.time() < RENEW_DAYS * 86400 \
                or c.get("ca", OLD_JUMP_CA.name) != signer().name:
            certs[name] = await asyncio.to_thread(sign_jump_cert, name, key)
            changed = True
    if changed:
        save_jump_certs(certs)
    if monitor.connected:
        for name, c in certs.items():
            if c.get("pushed"):
                continue
            try:
                await call_json("jump-cert", name, input=c["cert"].encode())
                c["pushed"] = True
                changed = True
            except BuildError as e:          # an older aio-buildd: the Mac keeps the cert it has
                print(f"Apple builds: couldn't hand {name}'s VPS certificate to the build host: {e}", flush=True)
                break
        if changed:
            save_jump_certs(certs)
    return certs


async def renew_jump_certs_daily():
    await asyncio.sleep(60)
    while True:
        try:
            await renew_jump_certs()
        except (BuildError, OSError) as e:
            print(f"Apple builds: VPS certificates: {e}", flush=True)
        await asyncio.sleep(6 * 3600)


async def seal_recipients() -> dict[str, str]:
    """Workers whose seal key is signed by their ssh key (as pinned here)."""
    import applesign
    pinned = await synced_worker_keys()
    out = {}
    for w in monitor.workers():
        if w.get("seal") and w["name"] in pinned and await asyncio.to_thread(
                applesign.verify_seal_key, w["name"], pinned[w["name"]], w["seal"]):
            out[w["name"]] = w["seal"]["pem"]
    return out


async def submit_export(ws: str, params: dict, policy: dict, asc_lookup, by: str) -> dict:
    """An export job: sign archive job `from` with an identity, on a Mac."""
    import applesign
    src_id = str(params.get("from") or params.get("id") or "").strip()
    check_job(ws, src_id)
    iid = str(params.get("identity") or "").strip()
    if iid not in policy["signing"]:
        raise BuildError(f"Signing identity {iid!r} isn't assigned to this workspace"
                         + (f" (it has: {', '.join(policy['signing'])})" if policy["signing"] else ""))
    method = str(params.get("method") or "app-store-connect")
    if method not in METHODS:
        raise BuildError(f"method: one of {', '.join(METHODS)}")
    upload = params.get("upload") in (True, "yes", "true")
    if upload and method != "app-store-connect":
        raise BuildError("Only an app-store-connect export can be uploaded")
    asc = None
    if upload:
        asc = asc_lookup()
        if not asc:
            raise BuildError("Uploading needs an App Store Connect API key assigned to this workspace (Keys & tokens)")
    src = await job(ws, src_id)
    if src.get("spec", {}).get("action") != "archive" or src.get("state") != "passed":
        raise BuildError(f"{src_id} isn't a passed archive build")
    if "build.xcarchive.zip" not in src.get("artifacts", []):
        raise BuildError(f"{src_id} has no build.xcarchive.zip")
    recipients = await seal_recipients()
    if not recipients:
        raise BuildError("No Mac worker has a verified seal key yet: update the worker (buildhost/aio-build-worker, "
                         "version 2+) and restart it; it registers one on start")
    try:
        files = await asyncio.to_thread(applesign.export_files, iid, method, asc)
        sealed = await asyncio.to_thread(applesign.seal, files, recipients)
    except applesign.SignError as e:
        raise BuildError(str(e)) from None
    jid = new_job_id()
    await call_json("seal", ws, jid, input=sealed)
    t = params.get("timeout_min", 30)
    spec = {"v": 1, "action": "export", "scheme": src["spec"].get("scheme", ""), "project": "", "destination": "",
            "configuration": "", "from": src_id, "method": method, "upload": "yes" if upload else "no",
            "identity": iid, "timeout_min": max(1, min(240, int(t) if str(t).isdigit() else 30))}
    await push_job(ws, jid, spec, src["commit"], by)
    return {"workspace": ws, "id": jid, "commit": src["commit"], "spec": spec, "state": "queued",
            "workers": sorted(recipients)}


# ---------------------------------------------------------------- job ops
def check_job(ws: str, jid: str):
    if not WS_RE.match(ws) or not ID_RE.match(jid):
        raise BuildError("No such build")


async def job(ws: str, jid: str) -> dict:
    check_job(ws, jid)
    return await call_json("result", ws, jid)


async def job_log(ws: str, jid: str, offset: int = 0) -> bytes:
    check_job(ws, jid)
    return await call("log", ws, jid, str(max(0, int(offset))), timeout=60)


async def job_file(ws: str, jid: str, path: str) -> bytes:
    check_job(ws, jid)
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,200}$", path) or ".." in path:
        raise BuildError("bad path")
    return await call("file", ws, jid, path, timeout=60)


async def artifact_stream(ws: str, jid: str, name: str):
    """(process, stdout) streaming the artifact; the caller reads and waits."""
    check_job(ws, jid)
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$", name):
        raise BuildError("bad artifact name")
    return await asyncio.create_subprocess_exec(
        *ssh_base(), config()["host"], f"artifact-get {ws} {jid} {name}",
        stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)


async def cancel(ws: str, jid: str, abandon: bool = False):
    check_job(ws, jid)
    await call_json("abandon" if abandon else "cancel", ws, jid)


async def add_worker(name: str, key: str):
    if not WORKER_RE.match(name):
        raise BuildError("Worker name: lowercase letters, digits and -")
    import keypolicy
    try:
        keypolicy.refuse_weak_ssh(key, "That worker key")
    except ValueError as e:
        raise BuildError(f"{e}. Install the worker again with the current install-worker: it makes an RSA-4096 key.") from None
    await call_json("add-worker", name, input=key.strip().encode())
    pin_worker_key(name, key)
    await renew_jump_certs()           # a Mac elsewhere: its certificate for the VPS


async def remove_worker(name: str):
    if not WORKER_RE.match(name):
        raise BuildError("bad worker name")
    await call_json("remove-worker", name)
    pin_worker_key(name, None)
    certs = jump_certs()
    if certs.pop(name, None):
        save_jump_certs(certs)


async def reprobe_worker(name: str):
    """Ask a worker to read its image's Xcode version again (it does so when a
    slot is free). Needs a worker new enough to auto-probe."""
    if not WORKER_RE.match(name):
        raise BuildError("bad worker name")
    await call_json("reprobe", name)


# ---------------------------------------------------------------- into the workspace
# The project folder is the agent's: any part of the path below it may be a
# symlink it planted. Every step is opened relative to the last with
# O_NOFOLLOW, and the file is written beside its final name and renamed.
OUT_DIR = ".aio-builds"            # in the project folder; ignored by git (its own .gitignore)
MAX_ARTIFACT = 4 << 30
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")


def ws_dir_fd(ws_dir: str, parts: list[str]) -> int:
    """An fd for <ws_dir>/<parts…>, made as needed, never through a symlink."""
    fd = os.open(ws_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for i, part in enumerate(parts):
            if part != OUT_DIR and not NAME_RE.match(part):
                raise BuildError(f"bad folder name {part!r}")
            try:
                os.mkdir(part, 0o755, dir_fd=fd)
                made = True
            except FileExistsError:
                made = False
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                raise BuildError(f"{'/'.join(parts[:i + 1])} in the project folder isn't a plain folder "
                                 "(a symlink?): not writing there") from None
            if made and i == 0 and part == OUT_DIR:
                gi = os.open(".gitignore", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=nfd)
                os.write(gi, b"# build outputs fetched by agent-sandboxes (aio-builds)\n*\n")
                os.close(gi)
            os.close(fd)
            fd = nfd
        return fd
    except BaseException:
        os.close(fd)
        raise


async def write_into_workspace(ws_dir: str, parts: list[str], name: str, chunks) -> str:
    """Write the async iterable chunks to <ws_dir>/<parts…>/<name>; returns the
    path relative to the project folder."""
    if not NAME_RE.match(name):
        raise BuildError("bad file name")
    dfd = ws_dir_fd(ws_dir, parts)
    tmp = f".{name}.{secrets.token_hex(4)}.part"
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=dfd)
        size = 0
        try:
            with os.fdopen(fd, "wb") as f:
                async for chunk in chunks:
                    size += len(chunk)
                    if size > MAX_ARTIFACT:
                        raise BuildError("bigger than 4 GB: not copied")
                    f.write(chunk)
            os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
            raise
    finally:
        os.close(dfd)
    return "/".join([*parts, name])


async def fetch_artifact(ws: str, ws_dir: str, jid: str, name: str) -> str:
    """A job's artifact into <project>/.aio-builds/<id>/<name>."""
    proc = await artifact_stream(ws, jid, name)
    err_box = []

    async def chunks():
        got = False
        while chunk := await proc.stdout.read(1 << 20):
            got = True
            yield chunk
        err = (await proc.stderr.read()).decode(errors="replace").strip()
        if await proc.wait() != 0 or not got:
            err_box.append(err.removeprefix("aio-buildd: ") or "empty artifact")
            raise BuildError(err_box[0])
    try:
        return await write_into_workspace(ws_dir, [OUT_DIR, jid], name, chunks())
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()


def screenshot_names(files: list[str]) -> list[str]:
    """A result's full-size screenshots (not thumbs/), by file name."""
    return [f.split("/", 1)[1] for f in files
            if re.fullmatch(r"screenshots/[a-z0-9][a-z0-9._-]{0,150}\.png", f)]


async def screenshot_index(ws: str, jid: str, files: list[str]) -> dict:
    if "screenshots/index.json" not in files:
        return {}
    try:
        index = json.loads(await job_file(ws, jid, "screenshots/index.json"))
        return {e["file"]: e for e in index if isinstance(e, dict) and isinstance(e.get("file"), str)}
    except (ValueError, BuildError, TypeError):
        return {}


def describe_shot(e: dict) -> str:
    return ", ".join(str(e[k]) for k in ("device", "locale", "appearance", "test") if e.get(k))


async def save_screenshots(ws: str, ws_dir: str, jid: str, folder: str, only=None) -> list[str]:
    """A job's screenshots into <project>/<folder>/ (made as needed; never
    through a symlink, like the artifacts)."""
    parts = [x for x in folder.strip().rstrip("/").split("/") if x != "."]
    if not parts or folder.strip().startswith("/") or "" in parts or len(parts) > 8 or not all(NAME_RE.match(x) and x != OUT_DIR for x in parts):
        raise BuildError("folder: a path in the project, e.g. docs/screenshots")
    j = await job(ws, jid)
    files = (j.get("summary") or {}).get("files", [])
    names = screenshot_names(files)
    if only:
        if not isinstance(only, list):
            raise BuildError("files: a list of names from build_result")
        missing = [x for x in only if x not in names]
        if missing:
            raise BuildError(f"No screenshot {', '.join(map(str, missing[:5]))} in {jid}")
        names = [n for n in names if n in only]
    if not names:
        raise BuildError(f"{jid} has no screenshots" + ("" if j.get("summary") else " (not finished yet)"))
    out = []
    for n in names:
        data = await job_file(ws, jid, f"screenshots/{n}")

        async def one(d=data):
            yield d
        out.append(await write_into_workspace(ws_dir, parts, n, one()))
    return out


def asc_key_for(ws: str) -> dict | None:
    """The first App Store Connect key assigned to the workspace: for an upload."""
    from common import load_policy, token_meta, SECRETS as S
    for tid in load_policy(ws)["tokens"]:
        if (m := token_meta(tid)) and m.get("service") == "appstoreconnect":
            return {"p8": (S / "tokens" / tid).read_bytes(), "key_id": m["key_id"], "issuer_id": m["issuer_id"]}
    return None


def open_in_workspace(ws_dir: str, rel: str) -> int:
    """A read-only fd for a regular file in the project, never through a symlink."""
    parts = [p for p in rel.strip().split("/") if p not in ("", ".")]
    if not parts or ".." in parts or rel.startswith("/") or len(parts) > 40:
        raise BuildError("path: a file inside the project folder, relative to it")
    fd = os.open(ws_dir, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in parts[:-1]:
            try:
                nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except OSError:
                raise BuildError(f"{part}: not a plain folder in the project") from None
            os.close(fd)
            fd = nfd
        try:
            ffd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd)
        except OSError:
            raise BuildError(f"{rel}: no such file (or a symlink)") from None
        import stat
        if not stat.S_ISREG(os.fstat(ffd).st_mode):
            os.close(ffd)
            raise BuildError(f"{rel}: not a regular file")
        return ffd
    finally:
        os.close(fd)


def remove_workspace(ws: str):
    mcp_key_path(ws).unlink(missing_ok=True)
    shutil.rmtree(MIRRORS / f"{ws}.git", ignore_errors=True)


# ---------------------------------------------------------------- MCP
# Streamable HTTP, JSON responses only (no SSE, no sessions): enough for
# Claude Code and Hermes. The bridge has already checked the workspace's key.

INSTRUCTIONS = (
    "Builds and tests Apple apps (iOS, macOS) with Xcode on a Mac build worker, each job in a fresh macOS "
    "VM that is deleted afterwards. It builds a commit of this workspace's git repository (HEAD by default): "
    "commit your changes first, uncommitted changes aren't sent. There may be several workers on different "
    "Xcode versions: build_status (no id) lists each worker's version, and apple_build's xcode argument pins a "
    "job to a worker that offers that version. Typical loop: apple_build, then "
    "build_status with wait_seconds until it finishes, then build_log / build_result. Builds are unsigned "
    "(ad-hoc). Signing, with an identity the user assigned to this workspace (you never get its keys): "
    "export_build signs an archive build on the Mac with Xcode, and can upload it to TestFlight; sign_ipa "
    "re-signs an .ipa or app on the host. get_artifact copies a build's output into the project. "
    "Screenshots (for docs, a README, the App Store): a run job takes a planned set (shots: launch arguments, "
    "env, a deep link, a wait; on several devices, light/dark, locales, a clean status bar); a screenshots job "
    "runs the app's UI tests, which navigate by tapping and attach screenshots (XCTAttachment). "
    "save_screenshots writes a job's screenshots into the project.")

TOOLS = [
    {"name": "apple_build",
     "description": "Queue an Xcode job for a commit of this workspace's repo. action: build, test (runs the "
                    "scheme's tests; needs a simulator destination), run (build, install and launch in the "
                    "Simulator, and take screenshots: one at launch, or the shots you plan), screenshots (build "
                    "the scheme's UI tests and run them; every screenshot they attach with XCTAttachment, lifetime "
                    ".keepAlways, is kept, named after the attachment: for screens reached by tapping), archive "
                    "(an unsigned .xcarchive, zipped, kept as an artifact). Up to 60 screenshots a job. "
                    "Returns the job id.",
     "inputSchema": {"type": "object", "required": ["action", "scheme"], "properties": {
         "action": {"type": "string", "enum": ["build", "test", "run", "screenshots", "archive"]},
         "scheme": {"type": "string", "description": "the Xcode scheme"},
         "project": {"type": "string", "description": "path in the repo to the .xcodeproj or .xcworkspace, or "
                                                      "a Swift package's folder; empty: xcodebuild finds it"},
         "destination": {"type": "string", "description": "xcodebuild -destination, e.g. "
                                                          "'platform=iOS Simulator,name=iPhone 16' or "
                                                          "'generic/platform=iOS Simulator'"},
         "configuration": {"type": "string", "description": "Debug or Release (the scheme's default if empty)"},
         "ref": {"type": "string", "description": "branch or tag to build (default HEAD)"},
         "repo": {"type": "string", "description": "the repo's folder within the project, if not the top"},
         "team": {"type": "string", "description": "archive only: the Apple team ID (DEVELOPMENT_TEAM), "
                                                   "e.g. that of the signing identity"},
         "xcode": {"type": "string", "description": "require a particular Xcode version, e.g. '16.2': the job "
                                                    "runs only on a worker that offers it (build_status with no "
                                                    "id lists each worker's version). Omit to use any worker."},
         "devices": {"type": "array", "items": {"type": "string"}, "maxItems": 4,
                     "description": "run / screenshots: Simulator device names to take screenshots on, e.g. "
                                    "['iPhone 16 Pro Max', 'iPad Pro 13-inch (M4)'] (the App Store sizes); "
                                    "default: the destination's name="},
         "appearances": {"type": "array", "items": {"type": "string", "enum": ["light", "dark"]},
                         "description": "run / screenshots: each in light and/or dark mode"},
         "locales": {"type": "array", "items": {"type": "string"}, "maxItems": 4,
                     "description": "run / screenshots: e.g. ['en_US', 'de_DE'] (run: -AppleLanguages/-AppleLocale "
                                    "launch arguments; screenshots: -testLanguage/-testRegion)"},
         "status_bar": {"type": "boolean", "description": "run / screenshots: a clean status bar (9:41, full "
                                                          "battery and signal)"},
         "grant_permissions": {"type": "boolean", "description": "run / screenshots: grant the app every "
                                                                 "privacy permission first, so no prompt covers it"},
         "shots": {"type": "array", "maxItems": 12, "description":
                   "run: the screenshots to take, each a fresh launch of the app (default: one, 'launch', after 8 "
                   "s). Steer the app to a screen with launch arguments or env (read with ProcessInfo; a debug-only "
                   "hook that seeds sample data and opens a named screen is the usual way) or a deep link. "
                   "File names: <device>[-<locale>][-<appearance>]-<name>.png",
                   "items": {"type": "object", "required": ["name"], "properties": {
                       "name": {"type": "string", "description": "lowercase letters, digits, dashes"},
                       "args": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
                       "env": {"type": "object", "additionalProperties": {"type": "string"}},
                       "url": {"type": "string", "description": "a deep link opened after launch, e.g. myapp://notes/1"},
                       "wait": {"type": "integer", "minimum": 0, "maximum": 60, "default": 5,
                                "description": "seconds before the screenshot"}}}},
         "only_testing": {"type": "array", "items": {"type": "string"}, "maxItems": 8,
                          "description": "screenshots: the UI tests to run, e.g. ['AppUITests/ScreenshotTests'] "
                                         "(default: all of the scheme's tests)"},
         "timeout_min": {"type": "integer", "minimum": 1, "maximum": 240, "default": 60}}}},
    {"name": "export_build",
     "description": "Sign a passed archive build with one of this workspace's Apple signing identities, on a Mac "
                    "with xcodebuild -exportArchive (a fresh VM; no project code runs; the keys are sealed for "
                    "that job). method app-store-connect (App Store / TestFlight), release-testing (ad hoc), "
                    "debugging (development) or enterprise picks the identity's profiles of that type. "
                    "upload: send it to App Store Connect (TestFlight) with the workspace's App Store Connect key; "
                    "otherwise the signed .ipa is the job's artifact (get_artifact). Returns the export's job id.",
     "inputSchema": {"type": "object", "required": ["from", "identity"], "properties": {
         "from": {"type": "string", "description": "the archive build's id"},
         "identity": {"type": "string", "description": "a signing identity assigned to this workspace"},
         "method": {"type": "string", "enum": ["app-store-connect", "release-testing", "debugging", "enterprise"],
                    "default": "app-store-connect"},
         "upload": {"type": "boolean", "default": False},
         "timeout_min": {"type": "integer", "minimum": 1, "maximum": 240, "default": 30}}}},
    {"name": "sign_ipa",
     "description": "Re-sign an app on the host with rcodesign and a signing identity assigned to this workspace, "
                    "embedding one of its provisioning profiles. Input: a file in the project (path: an .ipa, a "
                    "zipped .xcarchive or a zipped .app) or a build's artifact (id + name). The entitlements signed "
                    "in are the app's own as far as the profile grants them (what's dropped is reported). Writes "
                    ".aio-builds/signed/<name>.ipa (.zip for a macOS app) in the project.",
     "inputSchema": {"type": "object", "required": ["identity", "profile"], "properties": {
         "path": {"type": "string", "description": "a file in the project, relative to its folder"},
         "id": {"type": "string", "description": "or: a build's id …"},
         "name": {"type": "string", "description": "… and its artifact's name"},
         "identity": {"type": "string"},
         "profile": {"type": "string", "description": "the profile's UUID, name or bundle ID (the app's); "
                                                      "extensions use the identity's profile for their own bundle ID"},
         "output": {"type": "string", "description": "file name to write (default: <app>-<identity>.ipa)"}}}},
    {"name": "build_status",
     "description": "One build's state (queued, running, passed, failed, error, cancelled, timeout), or with no id "
                    "the recent builds and each Mac worker: whether it is online and the Xcode version it offers "
                    "(pass that to apple_build's xcode to pin a job to it). wait_seconds (up to 100) waits for "
                    "the build to finish first; call it again to keep waiting.",
     "inputSchema": {"type": "object", "properties": {
         "id": {"type": "string"}, "wait_seconds": {"type": "integer", "minimum": 0, "maximum": 100}}}},
    {"name": "build_log",
     "description": "A build's log (xcodebuild's output). By default the last 200 lines; offset (bytes) reads "
                    "from there, e.g. to follow a running build.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {
         "id": {"type": "string"}, "tail_lines": {"type": "integer", "minimum": 1, "maximum": 3000},
         "offset": {"type": "integer", "minimum": 0}}}},
    {"name": "build_result",
     "description": "A finished build's summary, its test results (action test), and its screenshots (run, "
                    "screenshots): the list, with small previews of up to 6 (preview: false for none). "
                    "save_screenshots writes them, full size, into the project.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {
         "id": {"type": "string"}, "preview": {"type": "boolean", "default": True}}}},
    {"name": "save_screenshots",
     "description": "Write a finished build's screenshots (full-size PNGs) into the project, e.g. for a README "
                    "or docs, replacing files of the same name. Returns the paths; commit them yourself.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {
         "id": {"type": "string"},
         "folder": {"type": "string", "default": "docs/screenshots",
                    "description": "a folder in the project, relative to its top"},
         "files": {"type": "array", "items": {"type": "string"},
                   "description": "only these (names from build_result); default: all"}}}},
    {"name": "get_artifact",
     "description": "Copy a finished build's artifact (e.g. build.xcarchive.zip from an archive build, or the "
                    ".ipa of an export) into this project, at .aio-builds/<id>/<name> (git ignores that folder). "
                    "build_result lists a build's artifacts.",
     "inputSchema": {"type": "object", "required": ["id", "name"], "properties": {
         "id": {"type": "string"}, "name": {"type": "string"}}}},
    {"name": "cancel_build",
     "description": "Cancel a queued or running build.",
     "inputSchema": {"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}}},
]


def text(s: str, error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": s}], **({"isError": True} if error else {})}


def job_line(j: dict) -> str:
    s = j.get("spec", {})
    extra = ""
    if j.get("summary", {}).get("seconds") is not None:
        extra = f", {j['summary']['seconds']} s"
    if j.get("worker"):
        extra += f", on {j['worker']}"
    return (f"{j['id']}: {j.get('state')} — {s.get('action')} {s.get('scheme')} at {j.get('commit', '')[:10]}"
            f"{extra}")


async def tool_call(ws: str, ws_dir: str, name: str, args: dict) -> dict:
    try:
        if name == "apple_build":
            j = await submit(ws, ws_dir, args, "agent")
            want = j["spec"].get("xcode")
            if want:
                ok = [w["name"] for w in monitor.workers() if w.get("online") and w.get("xcode") == want]
                note = "" if ok else (f" No online worker offers Xcode {want} right now: it waits in the "
                                      "queue until one does.")
            else:
                online = [w["name"] for w in monitor.workers() if w.get("online")]
                note = "" if online else " No Mac worker is online right now: it waits in the queue until one is."
            on = f", Xcode {want}" if want else ""
            return text(f"Queued build {j['id']} ({j['spec']['action']} {j['spec']['scheme']} at "
                        f"{j['commit'][:10]}{on}).{note} Next: build_status with id and wait_seconds.")
        if name == "build_status":
            jid = str(args.get("id") or "")
            if not jid:
                jobs = monitor.jobs(ws)[:15]
                ws_line = ", ".join(
                    f"{w['name']} ({'online' if w.get('online') else 'offline'}"
                    + (f", Xcode {w['xcode']}" if w.get("xcode") else "") + ")"
                    for w in monitor.workers()) or "none"
                head = (f"Build host: {'connected' if monitor.connected else 'not connected: ' + monitor.error}. "
                        f"Mac workers: {ws_line}.")
                return text(head + "\n" + ("\n".join(job_line(j) for j in jobs) or "No builds yet."))
            check_job(ws, jid)
            wait = max(0, min(100, int(args.get("wait_seconds") or 0)))
            if wait:
                await wait_for_change(ws, jid, time.time() + wait)
            j = monitor.job(ws, jid) or await job(ws, jid)
            out = job_line(j)
            if j.get("state") in ("queued", "running", "stale"):
                out += f"\nLog so far: {j.get('log_size', 0)} bytes (build_log)."
            if j.get("state") == "stale":
                out += "\nIts worker stopped sending heartbeats; it may be gone."
            if s := j.get("summary"):
                if s.get("error"):
                    out += f"\nError: {s['error']}"
                if s.get("xcode"):
                    out += f"\n{s['xcode']}"
            return text(out)
        if name == "build_log":
            jid = str(args.get("id") or "")
            check_job(ws, jid)
            if args.get("offset") is not None:
                data = (await job_log(ws, jid, int(args["offset"]))).decode(errors="replace")
                return text(data[-200_000:] or "(nothing more yet)")
            j = monitor.job(ws, jid)
            size = (j or {}).get("log_size", 0)
            data = (await job_log(ws, jid, max(0, size - 2_000_000))).decode(errors="replace")
            lines = data.splitlines()[-max(1, min(3000, int(args.get("tail_lines") or 200))):]
            return text("\n".join(lines) or "(no log yet)")
        if name == "build_result":
            jid = str(args.get("id") or "")
            j = await job(ws, jid)
            s = j.get("summary")
            if not s:
                return text(f"{job_line(j)}\nNot finished yet.")
            content = [{"type": "text", "text": job_line(j) + "\n" + json.dumps(
                {k: v for k, v in s.items() if k not in ("files",)}, indent=1)}]
            files = s.get("files", [])
            if "test-summary.json" in files:
                ts = (await job_file(ws, jid, "test-summary.json")).decode(errors="replace")
                content.append({"type": "text", "text": "Test results:\n" + ts[:50_000]})
            shots = screenshot_names(files)
            if shots:
                index = await screenshot_index(ws, jid, files)
                content.append({"type": "text", "text": f"Screenshots ({len(shots)}; save_screenshots writes them "
                                "into the project):\n" + "\n".join(
                                    f"- {n}" + (f" ({describe_shot(index[n])})" if n in index else "")
                                    for n in shots)})
                if args.get("preview", True) is not False:
                    for n in shots[:6]:
                        thumb = f"screenshots/thumbs/{n}"
                        data = await job_file(ws, jid, thumb if thumb in files else f"screenshots/{n}")
                        content.append({"type": "image", "data": base64.b64encode(data).decode(),
                                        "mimeType": "image/png"})
            if j.get("artifacts"):
                content.append({"type": "text", "text": "Artifacts (get_artifact copies one into the project): "
                                + ", ".join(j["artifacts"])})
            return {"content": content}
        if name == "export_build":
            from common import load_policy
            j = await submit_export(ws, args, load_policy(ws), lambda: asc_key_for(ws), "agent")
            return text(f"Queued export {j['id']} of {j['spec']['from']} ({j['spec']['method']}"
                        f"{', upload to App Store Connect' if j['spec']['upload'] == 'yes' else ''}), sealed for "
                        f"{', '.join(j['workers'])}. Next: build_status with id and wait_seconds"
                        + ("." if j["spec"]["upload"] == "yes" else "; then get_artifact for the .ipa."))
        if name == "sign_ipa":
            import applesign
            from common import load_policy
            try:
                rel, notes = await applesign.sign_on_host(ws, ws_dir, load_policy(ws), args)
            except applesign.SignError as e:
                return text(str(e), True)
            return text(f"Signed: {rel} in the project folder." + (f"\n{notes}" if notes else ""))
        if name == "save_screenshots":
            jid = str(args.get("id") or "")
            written = await save_screenshots(ws, ws_dir, jid, str(args.get("folder") or "docs/screenshots"),
                                             args.get("files"))
            return text(f"Wrote {len(written)} screenshot(s) into the project:\n" + "\n".join(written))
        if name == "get_artifact":
            jid, art = str(args.get("id") or ""), str(args.get("name") or "")
            rel = await fetch_artifact(ws, ws_dir, jid, art)
            return text(f"Copied to {rel} in the project folder.")
        if name == "cancel_build":
            jid = str(args.get("id") or "")
            await cancel(ws, jid)
            return text(f"Asked to cancel {jid}.")
        return text(f"No tool {name}", True)
    except (BuildError, ValueError) as e:
        return text(str(e), True)


async def mcp_rpc(ws: str, ws_dir: str, msg: dict) -> dict | None:
    mid, method = msg.get("id"), msg.get("method", "")
    if mid is None:
        return None                       # a notification
    if method == "initialize":
        want = (msg.get("params") or {}).get("protocolVersion", "")
        ver = want if want in ("2025-06-18", "2025-03-26", "2024-11-05") else "2025-06-18"
        result = {"protocolVersion": ver, "capabilities": {"tools": {}},
                  "serverInfo": {"name": MCP_NAME, "version": "1"}, "instructions": INSTRUCTIONS}
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        p = msg.get("params") or {}
        result = await tool_call(ws, ws_dir, str(p.get("name", "")), p.get("arguments") or {})
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


async def serve_mcp(load_ws, enabled):
    """The Unix socket the proxy service's bridge passes MCP requests to.
    load_ws(name) -> the workspace's env, or None; enabled(name): builds on."""
    MCP_SOCK.unlink(missing_ok=True)

    async def handle(reader, w):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
            lines = head[:-4].decode("latin-1").split("\r\n")
            method, path = (lines[0].split(" ") + ["", ""])[:2]
            h = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in lines[1:])}
            body = await reader.readexactly(min(int(h.get("content-length", "0") or 0), 4 << 20))
            ws = h.get("x-aio-workspace", "")
            env = load_ws(ws) if WS_RE.match(ws) else None
            if not env or not enabled(ws):
                return reply(w, 403, {"error": "unknown workspace"})
            if path.rstrip("/").split("?")[0] != "/mcp":
                return reply(w, 404, {"error": "the MCP endpoint is /mcp"})
            if method != "POST":
                return reply(w, 405, {"error": "POST JSON-RPC to /mcp"})
            try:
                msg = json.loads(body)
            except ValueError:
                return reply(w, 400, {"jsonrpc": "2.0", "id": None,
                                      "error": {"code": -32700, "message": "Parse error"}})
            if isinstance(msg, list):
                out = [r for r in [await mcp_rpc(ws, env["WS_DIR"], m) for m in msg if isinstance(m, dict)] if r]
            else:
                out = await mcp_rpc(ws, env["WS_DIR"], msg) if isinstance(msg, dict) else None
            if not out:
                return reply(w, 202, None)
            reply(w, 200, out)
        except (OSError, ValueError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
            pass
        finally:
            try:
                await w.drain()
            except OSError:
                pass
            w.close()

    server = await asyncio.start_unix_server(handle, str(MCP_SOCK), limit=64 * 1024)
    MCP_SOCK.chmod(0o600)
    return server


def reply(w, status: int, obj):
    body = b"" if obj is None else json.dumps(obj).encode()
    reason = {200: "OK", 202: "Accepted", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
              405: "Method Not Allowed"}.get(status, "OK")
    w.write(f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n".encode() + body)
