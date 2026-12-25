"""Per-workspace Claude Code token usage and cost.

Claude Code writes periodic `cost-state` lines into each session transcript
(~/.claude/projects/<key>/<uuid>.jsonl). Each carries the session's cumulative
`totalCostUSD` and a per-model `modelUsage` breakdown (tokens + costUSD), so we
read Claude's own figures rather than pricing tokens ourselves.

Two extraction paths:
  - sandbox workspace: the agent runs on the host as the UI user with cwd=WS_DIR,
    so its transcripts are local at CLAUDE_HOME/projects/<key(WS_DIR)>/. Parsed
    directly (per-file memoized by mtime+size; only the active file re-parses).
  - microVM workspace: the agent runs inside the guest (cwd=/project), so its
    transcripts live in the VM at ~/.claude/projects/. Parsed by running REMOTE
    (this same cost-state logic) in the guest over vsock ssh; only a small JSON
    summary crosses the wire.

A reading is cumulative over all retained transcripts for the workspace, not a
time window — it reflects what Claude itself has checkpointed.
"""
from __future__ import annotations

import glob
import json
import os


def blank() -> dict:
    return {"costUSD": 0.0, "sessions": 0, "byModel": {}}


def _model_row() -> dict:
    return {"costUSD": 0.0, "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "thinking": 0}


def _add_model(dst: dict, model: str, u: dict) -> None:
    m = dst.setdefault(model, _model_row())
    m["costUSD"] += u.get("costUSD", 0) or 0
    m["input"] += u.get("inputTokens", 0) or 0
    m["output"] += u.get("outputTokens", 0) or 0
    m["cacheRead"] += u.get("cacheReadInputTokens", 0) or 0
    m["cacheWrite"] += u.get("cacheCreationInputTokens", 0) or 0
    m["thinking"] += u.get("thinkingTokens", 0) or 0


# A session file's cumulative usage = its highest-totalCostUSD cost-state line
# (they are monotonic, so the max is the latest). (total, modelUsage) or None.
def _file_usage(path: str):
    best_total, best_mu = -1.0, None
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                if b'"cost-state"' not in raw:        # cheap prefilter: skips ~every line
                    continue
                try:
                    o = json.loads(raw)
                except ValueError:
                    continue
                if o.get("type") != "cost-state":
                    continue
                t = o.get("totalCostUSD")
                if isinstance(t, (int, float)) and t > best_total:
                    best_total, best_mu = float(t), o.get("modelUsage") or {}
    except OSError:
        return None
    return None if best_mu is None else (best_total, best_mu)


_file_cache: dict[str, tuple] = {}     # path -> (mtime_ns, size, result)


def _file_usage_cached(path: str):
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (st.st_mtime_ns, st.st_size)
    hit = _file_cache.get(path)
    if hit and hit[0] == key[0] and hit[1] == key[1]:
        return hit[2]
    res = _file_usage(path)
    _file_cache[path] = (key[0], key[1], res)
    return res


def _merge(files) -> dict:
    tot = blank()
    for f in files:
        r = _file_usage_cached(f)
        if not r:
            continue
        total, mu = r
        tot["costUSD"] += total
        tot["sessions"] += 1
        for model, u in mu.items():
            if isinstance(u, dict):
                _add_model(tot["byModel"], model, u)
    return tot


def local_usage(project_dir: str) -> dict:
    """Parse a local Claude project folder (sandbox workspaces)."""
    return _merge(glob.glob(os.path.join(project_dir, "*.jsonl")))


# Run in a microVM guest over `bin/microvm ssh <name> -- python3 -` (fed on
# stdin). Scans the guest's ~/.claude/projects (one workspace per VM) and prints
# the same summary as local_usage as one JSON line. Kept dependency-free.
REMOTE = r'''
import glob, json, os
def fu(path):
    bt, bm = -1.0, None
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                if b'"cost-state"' not in raw: continue
                try: o = json.loads(raw)
                except ValueError: continue
                if o.get("type") != "cost-state": continue
                t = o.get("totalCostUSD")
                if isinstance(t,(int,float)) and t > bt: bt, bm = float(t), o.get("modelUsage") or {}
    except OSError: return None
    return None if bm is None else (bt, bm)
home = os.environ.get("CLAUDE_CONFIG_DIR") or os.path.join(os.path.expanduser("~"), ".claude")
tot = {"costUSD":0.0,"sessions":0,"byModel":{}}
for f in glob.glob(os.path.join(home,"projects","*","*.jsonl")):
    r = fu(f)
    if not r: continue
    total, mu = r
    tot["costUSD"] += total; tot["sessions"] += 1
    for model,u in mu.items():
        if not isinstance(u,dict): continue
        m = tot["byModel"].setdefault(model, {"costUSD":0.0,"input":0,"output":0,"cacheRead":0,"cacheWrite":0,"thinking":0})
        m["costUSD"]+=u.get("costUSD",0) or 0; m["input"]+=u.get("inputTokens",0) or 0
        m["output"]+=u.get("outputTokens",0) or 0; m["cacheRead"]+=u.get("cacheReadInputTokens",0) or 0
        m["cacheWrite"]+=u.get("cacheCreationInputTokens",0) or 0; m["thinking"]+=u.get("thinkingTokens",0) or 0
print(json.dumps(tot))
'''


def summary(u: dict) -> dict:
    """Compact totals for status_all / the exporter: cost + headline token counts."""
    by = u.get("byModel", {})
    tin = sum(m["input"] for m in by.values())
    tout = sum(m["output"] for m in by.values())
    cr = sum(m["cacheRead"] for m in by.values())
    cw = sum(m["cacheWrite"] for m in by.values())
    return {"costUSD": round(u.get("costUSD", 0.0), 4), "sessions": u.get("sessions", 0),
            "input": tin, "output": tout, "cacheRead": cr, "cacheWrite": cw,
            "tokens": tin + tout + cr + cw,
            "byModel": {k: {"costUSD": round(v["costUSD"], 4),
                            "tokens": v["input"] + v["output"] + v["cacheRead"] + v["cacheWrite"]}
                        for k, v in by.items()}}
