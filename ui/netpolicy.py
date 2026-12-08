"""Network rules: what the UI's method/path rules mean, and what nono makes of them.

nono enforces everything (its proxy, Landlock and seccomp); this module only
  - checks rule text from the UI and turns it into nono's endpoint_policy
    (token routes) and endpoint-scoped allow_domain entries (the allowlist);
  - evaluates rules the way nono does (deny, then ask, then allow, then the
    default; nono's path normalisation and globset matching), for the audit
    mode nono doesn't have and for the "would this be allowed" views;
  - warns about policy edits that widen access (lint);
  - reads nono's per-workspace logs (the exporter ships the same lines to Loki).

Stdlib only: the UI server, the proxy service and the exporter import it.
"""

import ipaddress
import json
import re
import subprocess
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

# ----------------------------------------------------------------- nono's version

NONO_RULES = (0, 82, 0)        # endpoint_policy on allow_domain, webhook approvals over a Unix socket
_nono: dict = {}


def nono_version() -> tuple[int, int, int] | None:
    """The installed nono's version (looked up once a minute)."""
    if _nono.get("at", 0) > time.time() - 60:
        return _nono["v"]
    v = None
    try:
        out = subprocess.run(["nono", "--version"], capture_output=True, text=True, timeout=10).stdout
        if m := re.search(r"(\d+)\.(\d+)\.(\d+)", out):
            v = tuple(int(x) for x in m.groups())
    except (OSError, subprocess.SubprocessError):
        pass
    _nono.update(at=time.time(), v=v)
    return v


def nono_processes() -> bool:
    """Whether the installed nono knows network.process_policy (not in a
    release yet: a build with docs/process-rules.md's patch). Its profile
    schema says so; looked up with the version."""
    if _nono.get("p_at", 0) > time.time() - 60:
        return _nono["p"]
    ok = False
    try:
        out = subprocess.run(["nono", "profile", "schema"], capture_output=True, text=True, timeout=10).stdout
        ok = '"process_policy"' in out
    except (OSError, subprocess.SubprocessError):
        pass
    _nono.update(p_at=time.time(), p=ok)
    return ok


def nono_caps() -> dict:
    v = nono_version()
    ok = bool(v and v >= NONO_RULES)
    return {"version": ".".join(map(str, v)) if v else "", "rules": ok, "approvals": ok,
            "processes": ok and nono_processes(), "need": ".".join(map(str, NONO_RULES))}


# ----------------------------------------------------------------- rules

METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
KINDS = ("allow", "ask", "deny")
MODES = ("off", "audit", "enforce")
MAX_RULES = 200
PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()+,;=:@%*/{}-]*$")


# Rule presets per token service: {id: {label, allow, ask, deny}}; a token's own
# rules are added to its preset's. Paths are the upstream host's full paths.
_ASC_TF = [
    *(f"GET {p}" for p in (
        "/v1/apps", "/v1/apps/*", "/v1/apps/*/builds", "/v1/apps/*/buildUploads", "/v1/apps/*/betaGroups",
        "/v1/apps/*/preReleaseVersions", "/v1/builds", "/v1/builds/*", "/v1/builds/*/betaGroups",
        "/v1/builds/*/buildBetaDetail", "/v1/builds/*/betaBuildLocalizations", "/v1/buildUploads/*",
        "/v1/buildUploads/*/buildUploadFiles", "/v1/buildUploadFiles/*", "/v1/betaGroups", "/v1/betaGroups/*",
        "/v1/betaGroups/*/builds", "/v1/betaGroups/*/betaTesters", "/v1/betaTesters", "/v1/betaTesters/*",
        "/v1/buildBetaDetails/*", "/v1/betaBuildLocalizations", "/v1/betaBuildLocalizations/*",
        "/v1/preReleaseVersions", "/v1/preReleaseVersions/*")),
    *(f"POST {p}" for p in (
        "/v1/buildUploads", "/v1/buildUploadFiles", "/v1/betaGroups", "/v1/betaTesters",
        "/v1/betaGroups/*/relationships/builds", "/v1/betaGroups/*/relationships/betaTesters",
        "/v1/builds/*/relationships/betaGroups", "/v1/betaBuildLocalizations",
        "/v1/betaAppReviewSubmissions", "/v1/buildBetaNotifications")),
    *(f"PATCH {p}" for p in (
        "/v1/buildUploads/*", "/v1/buildUploadFiles/*", "/v1/builds/*", "/v1/buildBetaDetails/*",
        "/v1/betaBuildLocalizations/*", "/v1/betaGroups/*")),
    "DELETE /v1/betaGroups/*/relationships/betaTesters"]
_READ = ["GET /**", "HEAD /**"]
_GH_ADMIN = ["DELETE /repos/*/*", "PATCH /repos/*/*", "* /repos/*/*/hooks/**", "* /repos/*/*/collaborators/**",
             "* /repos/*/*/keys/**", "* /repos/*/*/branches/*/protection/**", "* /repos/*/*/rulesets/**",
             "* /repos/*/*/actions/secrets/**", "* /repos/*/*/environments/**", "* /repos/*/*/transfer",
             "* /orgs/*/hooks/**", "* /orgs/*/members/**", "* /orgs/*/memberships/**",
             "* /orgs/*/actions/secrets/**", "* /user/keys/**", "* /user/gpg_keys/**", "* /admin/**"]
RULE_PRESETS: dict[str, dict[str, dict]] = {
    "github": {
        "readonly": {"label": "Read-only (REST GETs; gh commands that use GraphQL won't work)", "allow": _READ},
        "issues-prs": {"label": "Read, plus issues, pull requests, reviews and comments", "allow": _READ + [
            "POST /repos/*/*/issues", "PATCH /repos/*/*/issues/*", "POST /repos/*/*/issues/*/comments",
            "PATCH /repos/*/*/issues/comments/*", "POST /repos/*/*/issues/*/labels",
            "POST /repos/*/*/pulls", "PATCH /repos/*/*/pulls/*", "POST /repos/*/*/pulls/*/reviews",
            "POST /repos/*/*/pulls/*/comments", "POST /repos/*/*/pulls/*/requested_reviewers"]},
        "no-admin": {"label": "Everything except repository and org administration (webhooks, keys, "
                              "collaborators, branch protection, secrets, deleting or changing repos)",
                     "allow": ["* /**"], "deny": _GH_ADMIN},
    },
    "gitlab": {
        "readonly": {"label": "Read-only (GETs)", "allow": _READ},
    },
    "openai": {
        "inference": {"label": "Inference only (chat, responses, embeddings, models)", "allow": [
            "POST /v1/chat/completions", "POST /v1/completions", "POST /v1/responses", "GET /v1/responses/*",
            "POST /v1/embeddings", "GET /v1/models", "GET /v1/models/*"]},
    },
    "openrouter": {
        "inference": {"label": "Inference only (chat, completions, models)", "allow": [
            "POST /api/v1/chat/completions", "POST /api/v1/completions", "POST /api/v1/responses",
            "GET /api/v1/models", "GET /api/v1/models/**", "GET /api/v1/generation"]},
    },
    "appstoreconnect": {
        "testflight": {"label": "TestFlight: builds, uploads, beta groups and testers", "allow": _ASC_TF},
    },
}

RULE_PRESETS["github-app"] = RULE_PRESETS["github"]


# ----------------------------------------------------------------- programs
# "Only these programs" on a token: nono refuses its route to any other
# program (network.process_policy). Paths as the program's own system sees
# them: the host's for the agent, the container's for the AIO container. Git
# reaches HTTPS through its helpers, which are listed rather than "git and
# everything it starts" (that would include hooks, which can be any script).

_GIT = ["/usr/bin/git", "/usr/lib/git-core/git-remote-http", "/usr/lib/git-core/git-remote-https"]
PROGRAM_PRESETS: dict[str, dict[str, dict]] = {
    "github": {"gh-git": {"label": "gh and git", "programs": ["/usr/bin/gh", *_GIT]}},
    "gitlab": {"glab-git": {"label": "glab and git", "programs": ["/usr/bin/glab", *_GIT]}},
}
PROGRAM_PRESETS["github-app"] = PROGRAM_PRESETS["github"]
MAX_PROGRAMS = 30
PROGRAM_RE = re.compile(r"^/[^\s\x00-\x1f\\]{1,299}$")


def clean_programs(v) -> list[str]:
    """'Only these programs' from the form: absolute paths or globs (* within a
    path segment), one per line; a trailing ' +' also allows what that
    program starts."""
    if not v:
        return []
    lines = v.splitlines() if isinstance(v, str) else v
    if not isinstance(lines, list):
        raise ValueError("Only these programs: one path per line")
    out: list[str] = []
    for line in lines:
        line = " ".join(str(line).split("#", 1)[0].split())
        if not line:
            continue
        path, plus = (line[:-2].rstrip(), True) if line.endswith(" +") else (line, False)
        if not PROGRAM_RE.match(path) or "/../" in path + "/" or "//" in path:
            raise ValueError(f"Only these programs: {line!r}: an absolute path like /usr/bin/gh "
                             "(* matches within one path segment; ' +' after it also allows what it starts)")
        x = path + (" +" if plus else "")
        if x not in out:
            out.append(x)
    if len(out) > MAX_PROGRAMS:
        raise ValueError(f"Only these programs: at most {MAX_PROGRAMS}")
    return out


def programs_to_nono(programs: list[str]) -> list:
    """nono's matchers: a path, or {path, descendants} for 'path +'."""
    return [{"path": p[:-2], "descendants": True} if p.endswith(" +") else p for p in programs]


def parse_rule(line: str) -> tuple[str, str]:
    """'GET /repos/*/issues/**' or '/v1/**' (any method) -> (METHOD or *, path)."""
    parts = line.split()
    if len(parts) == 1:
        method, path = "*", parts[0]
    elif len(parts) == 2:
        method, path = parts[0].upper(), parts[1]
    else:
        raise ValueError(f"{line!r}: a method and a path, e.g. GET /repos/*/issues/**")
    if method not in METHODS + ("*",):
        raise ValueError(f"{line!r}: the method is one of {', '.join(METHODS)} or *")
    if not PATH_RE.match(path) or len(path) > 300 or "?" in path:
        raise ValueError(f"{line!r}: the path starts with / (* is one segment, ** any number, no query)")
    if path.count("{") != path.count("}") or "{{" in path:
        raise ValueError(f"{line!r}: unbalanced {{a,b}} in the path")
    return method, norm_pattern(path)


def fmt_rule(method: str, path: str) -> str:
    return f"{method} {path}"


def norm_pattern(path: str) -> str:
    """As nono builds an endpoint path pattern: trailing slashes go."""
    return path.rstrip("/") or "/"


def clean_rules(body, presets: dict | None = None) -> dict | None:
    """A token's rules from the form: {mode, preset, allow, ask, deny} (lines
    'METHOD /path'), checked; None when it has none."""
    if not body:
        return None
    if not isinstance(body, dict):
        raise ValueError("Rules: expected an object")
    mode = str(body.get("mode") or "off")
    if mode not in MODES:
        raise ValueError("Rules: off, audit or enforce")
    out: dict = {"mode": mode, "preset": "", "allow": [], "ask": [], "deny": []}
    preset = str(body.get("preset") or "")
    if preset:
        if not presets or preset not in presets:
            raise ValueError(f"Rules: no preset {preset!r} for this kind of token")
        out["preset"] = preset
    n = 0
    for kind in KINDS:
        v = body.get(kind) or []
        if isinstance(v, str):
            v = v.splitlines()
        if not isinstance(v, list):
            raise ValueError(f"Rules ({kind}): one rule per line")
        for line in v:
            line = " ".join(str(line).split("#", 1)[0].split())
            if not line:
                continue
            r = fmt_rule(*parse_rule(line))
            if r not in out[kind]:
                out[kind].append(r)
                n += 1
    if n > MAX_RULES:
        raise ValueError(f"Rules: at most {MAX_RULES}")
    if mode != "off" and not (out["allow"] or out["ask"] or out["deny"] or out["preset"]):
        raise ValueError("Rules: add a rule or pick a preset (or switch them off)")
    return out


def effective(rules: dict | None, presets: dict | None = None) -> dict:
    """The rule lists in force: the preset's, then the token's own."""
    out = {k: [] for k in KINDS}
    if not rules:
        return out
    if rules.get("preset") and presets and (p := presets.get(rules["preset"])):
        for kind in KINDS:
            out[kind] += list(p.get(kind, []))
    for kind in KINDS:
        out[kind] += [r for r in rules.get(kind, []) if r not in out[kind]]
    return out


def to_nono(rules: dict, presets: dict | None = None, ask_ok: bool = False) -> dict:
    """nono's EndpointPolicyConfig (default deny). Without live approvals for
    the workspace (ask_ok), ask rules deny."""
    eff = effective(rules, presets)
    if not ask_ok:
        eff = {"deny": eff["deny"] + eff["ask"], "ask": [], "allow": eff["allow"]}
    pol: dict = {"default": "deny"}
    for kind, key in (("deny", "deny"), ("ask", "approve"), ("allow", "allow")):
        if eff[kind]:
            pol[key] = [dict(zip(("method", "path"), r.split(" ", 1))) for r in eff[kind]]
    return pol


def route_rules(rules: dict, presets: dict | None = None, ask_ok: bool = False) -> tuple[str, object]:
    """What a credential route gets: allow-only rules as endpoint_rules (which
    every nono we support knows), anything else as endpoint_policy (0.82)."""
    pol = to_nono(rules, presets, ask_ok)
    if "deny" in pol or "approve" in pol:
        return "endpoint_policy", pol
    return "endpoint_rules", pol.get("allow", [])


def needs_policy(rules: dict | None, presets: dict | None = None) -> bool:
    eff = effective(rules, presets)
    return bool(rules and rules["mode"] == "enforce" and (eff["deny"] or eff["ask"]))


def normalize_path(path: str) -> str:
    """nono's normalize_path: no query, percent-decoded, // and dot-segments resolved."""
    path = path.split("?", 1)[0]
    path = urllib.parse.unquote(path, errors="replace")
    segs: list[str] = []
    for s in path.split("/"):
        if not s or s == ".":
            continue
        if s == "..":
            if segs:
                segs.pop()
            continue
        segs.append(s)
    return "/" + "/".join(segs)


_glob_cache: dict[str, re.Pattern] = {}


def _glob_re(pattern: str) -> re.Pattern:
    """globset with literal_separator: * and ? stay within a segment, a /**/
    component is any number of segments, {a,b} alternatives."""
    if (hit := _glob_cache.get(pattern)) is not None:
        return hit
    out, i, depth = [], 0, 0
    p = pattern
    while i < len(p):
        if p.startswith("/**", i) and (i + 3 == len(p) or p[i + 3] == "/"):
            out.append("(?:/.*)?" if i + 3 == len(p) else "(?:/[^/]+)*")
            i += 3
            continue
        if p.startswith("**", i) and i == 0:
            out.append(".*")
            i += 2
            continue
        c = p[i]
        if c == "*":
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        elif c == "{":
            out.append("(?:")
            depth += 1
        elif c == "}" and depth:
            out.append(")")
            depth -= 1
        elif c == "," and depth:
            out.append("|")
        else:
            out.append(re.escape(c))
        i += 1
    rx = re.compile("^" + "".join(out) + "$")
    if len(_glob_cache) < 4096:
        _glob_cache[pattern] = rx
    return rx


def glob_match(pattern: str, path: str) -> bool:
    """A request path against a rule's path, as nono matches them."""
    pattern = norm_pattern(pattern)
    if pattern == "/**":
        return True
    return bool(_glob_re(pattern).match(normalize_path(path)))


def rule_matches(rule: str, method: str, path: str) -> bool:
    m, p = rule.split(" ", 1)
    return (m == "*" or m == method.upper()) and glob_match(p, path)


def decide(rules: dict | None, method: str, path: str, presets: dict | None = None) -> tuple[str, str]:
    """('deny' | 'ask' | 'allow', the rule that decided or 'default'), in nono's order."""
    eff = effective(rules, presets)
    for kind in ("deny", "ask", "allow"):
        for r in eff[kind]:
            if rule_matches(r, method, path):
                return kind, r
    return "deny", "default"


# ----------------------------------------------------------------- allowlist entries with paths
# "https://github.com/my-org/**" or "GET api.example.com/v1/**": nono allows the
# host for matching requests only (it inspects TLS for that host).

URL_ENTRY_RE = re.compile(r"^(?:([A-Za-z]+)\s+)?(?:https://)?([a-z0-9*.-]+)(/\S*)$", re.I)


def is_url_entry(x: str) -> bool:
    return "/" in x.split("://", 1)[-1] or "://" in x


def parse_url_entry(x: str, domain_re: re.Pattern) -> tuple[str, str, str]:
    """-> (host, METHOD or *, path pattern)."""
    x = " ".join(x.split())
    if x.lower().startswith("http://") or re.match(r"^[A-Za-z]+\s+http://", x):
        raise ValueError(f"Allowed hosts: {x!r}: path rules work for https:// only")
    m = URL_ENTRY_RE.match(x)
    if not m:
        raise ValueError(f"Allowed hosts: {x!r}: a URL like https://github.com/my-org/** "
                         "(optionally after a method: GET api.example.com/v1/**)")
    host = m[2].lower()
    if host.startswith("*") or not domain_re.match(host):
        raise ValueError(f"Allowed hosts: {x!r}: path rules need one exact domain name")
    method, path = parse_rule(f"{m[1] or '*'} {m[3]}")
    return host, method, path


def format_url_entry(host: str, method: str, path: str) -> str:
    return f"https://{host}{path}" if method == "*" else f"{method} {host}{path}"


def url_entries(allow: list[str], domain_re: re.Pattern) -> dict[str, list[str]]:
    """Allowlist path entries by host: {host: ['METHOD /path', ...]}."""
    out: dict[str, list[str]] = {}
    for x in allow:
        if is_url_entry(x):
            host, method, path = parse_url_entry(x, domain_re)
            out.setdefault(host, [])
            if (r := fmt_rule(method, path)) not in out[host]:
                out[host].append(r)
    return out


# ----------------------------------------------------------------- warnings on edits that widen access

SHARED_SUFFIXES = (
    "amazonaws.com", "cloudfront.net", "github.io", "githubusercontent.com", "googleusercontent.com",
    "googleapis.com", "appspot.com", "web.app", "firebaseapp.com", "blob.core.windows.net",
    "azurewebsites.net", "workers.dev", "pages.dev", "vercel.app", "netlify.app", "herokuapp.com",
    "ngrok.io", "ngrok-free.app", "trycloudflare.com", "fly.dev", "onrender.com", "glitch.me",
    "repl.co", "gitlab.io", "s3.amazonaws.com", "digitaloceanspaces.com", "r2.dev", "deno.dev")
DROP_HOSTS = (
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "rentry.co", "transfer.sh", "file.io",
    "0x0.st", "temp.sh", "webhook.site", "requestbin.com", "pipedream.net", "beeceptor.com",
    "ptpb.pw", "termbin.com", "dpaste.org", "dpaste.com", "gofile.io", "catbox.moe", "anonfiles.com",
    "interactsh.com", "oast.fun", "oast.pro", "burpcollaborator.net", "requestcatcher.com")
RISKY_PORTS = {22: "ssh (tunnels, remote shells)", 23: "telnet", 25: "mail (SMTP)", 465: "mail (SMTP)",
               587: "mail (SMTP)", 3389: "remote desktop", 5900: "VNC", 1080: "a SOCKS proxy",
               3306: "a MySQL database", 5432: "a PostgreSQL database", 6379: "Redis", 27017: "MongoDB",
               9200: "Elasticsearch", 11211: "memcached"}
PRIVATE_NETS = [ipaddress.ip_network(n) for n in
                ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")]


def _w(level: str, entry: str, why: str) -> dict:
    return {"level": level, "entry": entry, "why": why}


def _host_port(x: str) -> tuple[str, int, int]:
    """'host', 'host:443', 'host:8000-8100', '[v6]:22' -> (host, lo, hi); ports 0 = any."""
    m = re.match(r"^\[([0-9a-f:.]+)\](?::(\d+)(?:-(\d+))?)?$", x) or \
        re.match(r"^([^:]+)(?::(\d+)(?:-(\d+))?)?$", x)
    if not m:
        return x, 0, 0
    lo = int(m[2] or 0)
    return m[1], lo, int(m[3] or lo)


def lint_entry(x: str) -> list[dict]:
    """Why one allowlist entry is risky, if it is."""
    out = []
    if is_url_entry(x):
        if x.endswith(("//**", ".com/**", ".org/**", ".net/**", ".io/**")) or re.match(r"^(\S+ )?(https://)?[^/]+/\*\*$", x):
            out.append(_w("warn", x, "this allows every path on the host; a plain host entry does the same "
                                     "without inspecting its TLS"))
        return out
    host, lo, hi = _host_port(x)
    bare = host[2:] if host.startswith("*.") else host
    if host.startswith("*."):
        if bare.count(".") == 0 or len(bare.split(".")[-1]) == 2 and bare.count(".") == 1 \
                or bare in ("co.uk", "com.au", "co.jp", "com.br"):
            out.append(_w("danger", x, "a wildcard over a whole top-level domain: nearly any site"))
        elif any(bare == s or bare.endswith("." + s) for s in SHARED_SUFFIXES):
            out.append(_w("danger", x, "anyone can host content under this domain, so the agent could send "
                                       "data to a server someone else controls"))
    if any(bare == d or bare.endswith("." + d) for d in DROP_HOSTS):
        out.append(_w("danger", x, "a paste, file-drop or request-capture site: an easy way to send data out"))
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if bare.endswith((".local", ".lan", ".internal", ".home.arpa", ".localdomain")):
            out.append(_w("danger", x, "a name on your local network: the agent could reach machines there"))
    else:
        if any(ip in n for n in PRIVATE_NETS):
            out.append(_w("danger", x, "an address on a private network (your LAN, a VPN): nono allows "
                                       "these, so the agent could reach machines there"))
        else:
            out.append(_w("warn", x, "an IP address: block lists by name don't apply to it"))
    if lo:
        if hi - lo >= 100:
            out.append(_w("warn", x, f"a range of {hi - lo + 1} ports"))
        for p, what in RISKY_PORTS.items():
            if lo <= p <= hi:
                out.append(_w("danger" if p in (22, 23, 25, 465, 587, 1080, 3389, 5900) else "warn", x,
                              f"port {p}: {what}"))
    return out


def lint(old: dict | None, new: dict) -> list[dict]:
    """Warnings for a workspace policy edit, about what it adds. old: the
    saved policy (None for a new one). Entries already allowed aren't repeated."""
    on, nn = (old or {}).get("network", {}), new.get("network", {})
    out: list[dict] = []
    before = set(on.get("allow", []))
    for x in nn.get("allow", []):
        if x not in before:
            out += lint_entry(x)
    if nn.get("mode") == "open" and on.get("mode") != "open":
        out.append(_w("danger", "Unfiltered internet", "any host at all: the allowlist no longer applies"))
    if nn.get("container") == "open" and on.get("container") == "filtered":
        out.append(_w("warn", "Container network: Unfiltered",
                      "the browser container reaches the internet directly, past the allowlist"))
    for x in sorted(set(on.get("deny", [])) - set(nn.get("deny", []))):
        out.append(_w("warn", x, "taken off the block list"))
    return out


def lint_rules(rules: dict | None, presets: dict | None = None) -> list[dict]:
    """Warnings for a token's rules."""
    if not rules or rules["mode"] == "off":
        return []
    out = []
    eff = effective(rules, presets)
    for r in eff["allow"]:
        if r == "* /**" and len(eff["allow"]) > 1:
            out.append(_w("warn", r, "allows every request: the other allow rules make no difference"))
    for a in eff["ask"]:
        m, p = a.split(" ", 1)
        for r in eff["allow"]:
            rm, rp = r.split(" ", 1)
            if (rm == "*" or m == "*" or rm == m) and (glob_match(rp, p.replace("**", "x").replace("*", "x"))
                                                        or glob_match(p, rp.replace("**", "x").replace("*", "x"))):
                out.append(_w("warn", a, f"overlaps the allow rule {r}: nono asks for requests both match"))
                break
    return out


# ----------------------------------------------------------------- nono's log

# "<ts>  INFO proxy request allowed mode=external host=\"…\" port=443 …", and claude-in's markers
LOG_LINE = re.compile(r"^(\d{4}-\d\d-\d\dT\S+Z)\s+(TRACE|DEBUG|INFO|WARN|ERROR|AIO)\s+(.*)$")
# nono 0.80 writes key="value" fields after the message, 0.81 key=value in it (reason may
# have spaces): a value runs to the next of these keys
LOG_KEY = re.compile(r"\s(mode|host|port|method|decision|reason|denial_category|target|path|status|"
                     r"endpoint_policy_action|endpoint_policy_rule|route_id|credential|action|pid|exe|rules)=")
LOG_EVENTS = {"proxy request allowed": "allow", "proxy request denied": "deny",
              "l7 proxy response": "allow", "l7 endpoint policy decision": None}   # None: its decision=
# A nono with process rules also logs "proxy request process" (host, pid, exe,
# decision) for each connection; not a request of its own, so not counted. Its
# refusals come as "proxy request denied ... denial_category=process_denied",
# with the program in the reason.
RECORD_KEYS = ("mode", "port", "method", "path", "status", "reason", "endpoint_policy_action",
               "endpoint_policy_rule", "route_id", "credential", "pid", "exe")


def unquote(v: str) -> str:
    if v.startswith('"'):
        try:
            return json.loads(v)
        except ValueError:
            return v.strip('"')
    return v


def parse_log_line(line: str) -> tuple[str, str, str, dict] | None:
    """(ts, level, message, fields) of one nono log line."""
    m = LOG_LINE.match(line)
    if not m:
        return None
    ts, level, text = m.groups()
    keys = list(LOG_KEY.finditer(text))
    msg = text[:keys[0].start()].strip() if keys else text.strip()
    f = {k.group(1): unquote(text[k.end():nxt.start() if nxt else len(text)].strip())
         for k, nxt in zip(keys, keys[1:] + [None])}
    return ts, level, msg, f


def network_record(msg: str, f: dict) -> dict | None:
    """A proxy event's fields as a record (decision, target, ...), or None."""
    if msg not in LOG_EVENTS:
        return None
    decision = LOG_EVENTS[msg] or str(f.get("decision", "")).lower()
    rec = {"type": "network", "decision": decision, "target": f.get("host") or f.get("target"),
           "event": msg}
    for k in RECORD_KEYS:
        if f.get(k) not in (None, ""):
            rec[k] = int(f[k]) if k in ("port", "status") and str(f[k]).isdigit() else f[k]
    cat = f.get("denial_category") or (
        "host_denied" if "not in the allowlist" in str(f.get("reason", "")) else "")   # 0.80
    if cat:
        rec["denial_category"] = cat
    return rec


def tail_records(files: list[Path], max_bytes: int = 1 << 20, since: float = 0) -> list[dict]:
    """Proxy events from the last max_bytes of each log, oldest first, each
    with 'ts' (epoch seconds) and 'log' (the file's stem)."""
    out = []
    for f in files:
        try:
            with f.open("rb") as fh:
                size = fh.seek(0, 2)
                fh.seek(max(0, size - max_bytes))
                chunk = fh.read()
        except OSError:
            continue
        lines = chunk.decode("utf-8", "replace").splitlines()
        if len(chunk) == max_bytes:
            lines = lines[1:]          # the first may be cut
        for line in lines:
            p = parse_log_line(line)
            if not p or p[1] != "INFO":
                continue
            rec = network_record(p[2], p[3])
            if not rec:
                continue
            t = parse_ts(p[0])
            if t is None or t < since:
                continue
            rec.update(ts=t, log=f.stem)
            out.append(rec)
    out.sort(key=lambda r: r["ts"])
    return out


def parse_ts(s: str) -> float | None:
    """RFC 3339 with up to nanoseconds, as nono writes it."""
    m = re.match(r"^(\S+?T\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s)
    if not m:
        return None
    frac = (m[2] or ".0")[:7]
    try:
        return datetime.fromisoformat(m[1] + frac + ("+00:00" if m[3] == "Z" else m[3])).timestamp()
    except ValueError:
        return None


ID_SEGMENT = re.compile(r"^(?:\d+|[0-9a-f]{7,}|[0-9a-f]{8}-[0-9a-f-]{27,}|[A-Za-z0-9_-]{20,})$", re.I)


def path_shape(path: str) -> str:
    """A request path with its IDs as *: groups /repos/x/y/issues/12 and /13."""
    segs = normalize_path(path).split("/")
    return "/".join("*" if s and ID_SEGMENT.match(s) else s for s in segs) or "/"
