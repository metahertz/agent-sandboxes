"""Implementations of the sandbox_* MCP tools.

Schemas match the contract captured from the upstream AIO image
(sandbox_* tools in /home/dev/aio-audit/contract), so Claude's tool contract is
unchanged. Each tool is backed by open-source libraries or the standard library
only; nothing here reaches the network except sandbox_convert_to_markdown on an
explicit user-supplied URI.
"""
from __future__ import annotations

import io
import json
import os
import shlex
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

WORKSPACE = os.environ.get("WORKSPACE", "/home/gem/workspace")
SKILLS_DIR = os.environ.get("SANDBOX_SKILLS_DIR", "/opt/sandbox/skills")

# --- schema helpers ---------------------------------------------------------
_OPT_STR = {"anyOf": [{"type": "string"}, {"type": "null"}], "default": None}
_OPT_INT = {"anyOf": [{"type": "integer"}, {"type": "null"}], "default": None}
_OPT_STRLIST = {"anyOf": [{"items": {"type": "string"}, "type": "array"}, {"type": "null"}], "default": None}
_OPT_INTLIST = {"anyOf": [{"items": {"type": "integer"}, "type": "array"}, {"type": "null"}], "default": None}


def tool_schemas() -> list[dict]:
    """The sandbox_* tool definitions (name, description, inputSchema)."""
    return [
        {
            "name": "sandbox_execute_bash",
            "description": "Execute a shell command. Sessions are managed automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "cmd": {"type": "string"},
                    "cwd": _OPT_STR,
                    "new_session": {"type": "boolean", "default": False},
                    "timeout": _OPT_INT,
                    "preserve_symlinks": {"type": "boolean", "default": False},
                    "truncate": {"type": "boolean", "default": True},
                },
                "required": ["cmd"],
            },
        },
        {
            "name": "sandbox_execute_code",
            "description": "Execute code in Python or JavaScript runtime.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "code": {"type": "string"},
                    "language": {"type": "string", "enum": ["python", "javascript"], "default": "python"},
                    "timeout": _OPT_INT,
                },
                "required": ["code"],
            },
        },
        {
            "name": "sandbox_str_replace_editor",
            "description": "Professional file editor (view, create, str_replace, insert, undo_edit).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "command": {"type": "string"},
                    "path": {"type": "string"},
                    "file_text": _OPT_STR,
                    "old_str": _OPT_STR,
                    "new_str": _OPT_STR,
                    "insert_line": _OPT_INT,
                    "view_range": _OPT_INTLIST,
                    "replace_mode": _OPT_STR,
                },
                "required": ["command", "path"],
            },
        },
        {
            "name": "sandbox_file_operations",
            "description": "Unified file system operations (read, write, list, search, grep, mkdir, delete, move, copy, exists).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": {"type": "string"},
                    "path": {"type": "string"},
                    "content": _OPT_STR,
                    "target": _OPT_STR,
                    "pattern": _OPT_STR,
                    "encoding": _OPT_STR,
                    "start_line": _OPT_INT,
                    "end_line": _OPT_INT,
                    "append": {"type": "boolean", "default": False},
                    "recursive": {"type": "boolean", "default": False},
                    "show_hidden": {"type": "boolean", "default": False},
                    "file_types": _OPT_STRLIST,
                    "sudo": {"type": "boolean", "default": False},
                    "include": _OPT_STRLIST,
                    "exclude": _OPT_STRLIST,
                    "case_insensitive": {"type": "boolean", "default": False},
                    "fixed_strings": {"type": "boolean", "default": False},
                    "context_before": {"type": "integer", "default": 0},
                    "context_after": {"type": "integer", "default": 0},
                    "max_results": _OPT_INT,
                    "include_metadata": {"type": "boolean", "default": False},
                    "files_only": {"type": "boolean", "default": False},
                },
                "required": ["action", "path"],
            },
        },
        {
            "name": "sandbox_convert_to_markdown",
            "description": "Convert a resource described by an http:, https:, file: or data: URI to markdown.",
            "inputSchema": {
                "type": "object",
                "properties": {"uri": {"type": "string"}},
                "required": ["uri"],
            },
        },
        {
            "name": "sandbox_get_context",
            "description": "Get sandbox environment information (version, workspace, runtimes).",
            "inputSchema": {"type": "object", "properties": {}},
        },
        {
            "name": "sandbox_get_packages",
            "description": "Get installed packages by language ('python' or 'nodejs').",
            "inputSchema": {
                "type": "object",
                "properties": {"language": {"type": "string", "enum": ["python", "nodejs"], "default": None}},
            },
        },
        {
            "name": "sandbox_load_skill",
            "description": "Load a skill by name, or list all available skills when name is omitted.",
            "inputSchema": {
                "type": "object",
                "properties": {"name": _OPT_STR},
            },
        },
    ]


SANDBOX_TOOL_NAMES = {t["name"] for t in tool_schemas()}


# --- persistent bash sessions ----------------------------------------------
class _BashSession:
    _MARK = "__SANDBOX_CMD_DONE__"

    def __init__(self) -> None:
        env = dict(os.environ)
        self.p = subprocess.Popen(
            ["/bin/bash", "--noprofile", "--norc"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, bufsize=1, cwd=WORKSPACE, env=env,
        )
        self.lock = threading.Lock()

    def run(self, cmd: str, cwd: str | None, timeout: int) -> str:
        with self.lock:
            assert self.p.stdin and self.p.stdout
            pre = f"cd {shlex.quote(cwd)} && " if cwd else ""
            self.p.stdin.write(f"{pre}{cmd}\nprintf '%s %s\\n' {self._MARK} $?\n")
            self.p.stdin.flush()
            out, rc, deadline = [], None, time.time() + timeout
            while time.time() < deadline:
                line = self.p.stdout.readline()
                if line == "":
                    break
                if line.startswith(self._MARK):
                    rc = line.strip().split()[-1]
                    break
                out.append(line)
            else:
                return "".join(out) + f"\n[timed out after {timeout}s]"
            body = "".join(out)
            if rc not in (None, "0"):
                body += f"\n[exit code: {rc}]"
            return body or f"[exit code: {rc}]"


_sessions: dict[str, _BashSession] = {}
_sessions_lock = threading.Lock()


def _bash(cmd: str, cwd=None, new_session=False, timeout=None, **_) -> str:
    timeout = timeout or 60
    with _sessions_lock:
        if new_session or "default" not in _sessions:
            try:
                if "default" in _sessions:
                    _sessions["default"].p.kill()
            except Exception:
                pass
            _sessions["default"] = _BashSession()
        sess = _sessions["default"]
    return sess.run(cmd, cwd, timeout)


# --- code execution ---------------------------------------------------------
_kernel = None
_kernel_lock = threading.Lock()


def _get_py_kernel():
    global _kernel
    if _kernel is None:
        from jupyter_client.manager import start_new_kernel

        km, kc = start_new_kernel(kernel_name="python3")
        _kernel = (km, kc)
    return _kernel


def _exec_python(code: str, timeout: int) -> str:
    from queue import Empty

    with _kernel_lock:
        km, kc = _get_py_kernel()
        msg_id = kc.execute(code)
        out, deadline = [], time.time() + timeout
        while time.time() < deadline:
            try:
                msg = kc.get_iopub_msg(timeout=max(0.1, deadline - time.time()))
            except Empty:
                break
            if msg["parent_header"].get("msg_id") != msg_id:
                continue
            t, c = msg["msg_type"], msg["content"]
            if t == "stream":
                out.append(c["text"])
            elif t in ("execute_result", "display_data"):
                out.append(c["data"].get("text/plain", ""))
            elif t == "error":
                out.append("\n".join(c["traceback"]))
            elif t == "status" and c["execution_state"] == "idle":
                break
        return "".join(out) or "[no output]"


def _exec_js(code: str, timeout: int) -> str:
    try:
        r = subprocess.run(["node", "-e", code], capture_output=True, text=True,
                           timeout=timeout, cwd=WORKSPACE)
        return (r.stdout + r.stderr) or "[no output]"
    except subprocess.TimeoutExpired:
        return f"[timed out after {timeout}s]"


def _execute_code(code: str, language="python", timeout=None, **_) -> str:
    timeout = timeout or 60
    if language == "javascript":
        return _exec_js(code, timeout)
    return _exec_python(code, timeout)


# --- str_replace_editor -----------------------------------------------------
_undo: dict[str, list[str]] = {}


def _editor(command: str, path: str, file_text=None, old_str=None, new_str=None,
            insert_line=None, view_range=None, **_) -> str:
    p = Path(path)
    if command == "view":
        if p.is_dir():
            items = sorted(os.listdir(p))
            return "\n".join(items)
        text = p.read_text()
        lines = text.splitlines()
        start, end = 1, len(lines)
        if view_range:
            start, end = view_range[0], (len(lines) if view_range[1] == -1 else view_range[1])
        width = len(str(end))
        return "\n".join(f"{i:>{width}}\t{lines[i-1]}" for i in range(start, min(end, len(lines)) + 1))
    if command == "create":
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(file_text or "")
        return f"File created: {path}"
    if command == "str_replace":
        text = p.read_text()
        n = text.count(old_str or "")
        if n == 0:
            return f"Error: old_str not found in {path}"
        if n > 1:
            return f"Error: old_str is not unique in {path} ({n} matches)"
        _undo.setdefault(path, []).append(text)
        p.write_text(text.replace(old_str, new_str or "", 1))
        return f"Edited {path}"
    if command == "insert":
        text = p.read_text()
        lines = text.splitlines(keepends=True)
        _undo.setdefault(path, []).append(text)
        idx = insert_line or 0
        ins = (new_str or "") + ("\n" if not (new_str or "").endswith("\n") else "")
        lines.insert(idx, ins)
        p.write_text("".join(lines))
        return f"Inserted into {path} after line {idx}"
    if command == "undo_edit":
        hist = _undo.get(path)
        if not hist:
            return f"No edits to undo for {path}"
        p.write_text(hist.pop())
        return f"Reverted last edit to {path}"
    return f"Error: unknown command {command!r}"


# --- file_operations --------------------------------------------------------
def _file_ops(action: str, path: str, content=None, target=None, pattern=None,
              encoding=None, recursive=False, show_hidden=False, append=False,
              case_insensitive=False, fixed_strings=False, max_results=None,
              files_only=False, **_) -> str:
    enc = encoding or "utf-8"
    p = Path(path)
    a = action.lower()
    if a in ("read", "cat", "read_file"):
        return p.read_text(encoding=enc)
    if a in ("write", "write_file", "create"):
        p.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with open(p, mode, encoding=enc) as f:
            f.write(content or "")
        return f"Wrote {len(content or '')} bytes to {path}"
    if a in ("append",):
        with open(p, "a", encoding=enc) as f:
            f.write(content or "")
        return f"Appended to {path}"
    if a in ("exists",):
        return json.dumps({"exists": p.exists(), "is_dir": p.is_dir()})
    if a in ("list", "ls", "list_dir"):
        if recursive:
            out = [str(x) for x in p.rglob("*") if show_hidden or not x.name.startswith(".")]
        else:
            out = [x.name for x in sorted(p.iterdir()) if show_hidden or not x.name.startswith(".")]
        return "\n".join(out[: max_results or len(out)])
    if a in ("mkdir", "makedirs"):
        p.mkdir(parents=True, exist_ok=True)
        return f"Created directory {path}"
    if a in ("delete", "remove", "rm"):
        if p.is_dir():
            shutil.rmtree(p)
        elif p.exists():
            p.unlink()
        return f"Removed {path}"
    if a in ("move", "rename", "mv"):
        shutil.move(path, target)
        return f"Moved {path} -> {target}"
    if a in ("copy", "cp"):
        if p.is_dir():
            shutil.copytree(path, target)
        else:
            shutil.copy2(path, target)
        return f"Copied {path} -> {target}"
    if a in ("search", "grep", "find"):
        import re

        flags = re.IGNORECASE if case_insensitive else 0
        rx = re.compile(re.escape(pattern) if fixed_strings else (pattern or ""), flags)
        hits = []
        files = p.rglob("*") if p.is_dir() else [p]
        for f in files:
            if not f.is_file():
                continue
            try:
                for i, line in enumerate(f.read_text(encoding=enc, errors="replace").splitlines(), 1):
                    if rx.search(line):
                        hits.append(f"{f}" if files_only else f"{f}:{i}:{line}")
                        if files_only:
                            break
                    if max_results and len(hits) >= max_results:
                        break
            except Exception:
                continue
            if max_results and len(hits) >= max_results:
                break
        return "\n".join(hits) or "[no matches]"
    return f"Error: unknown action {action!r}"


# --- convert_to_markdown ----------------------------------------------------
def _to_markdown(uri: str, **_) -> str:
    if uri.startswith("data:"):
        header, _, payload = uri.partition(",")
        import base64

        data = base64.b64decode(payload) if ";base64" in header else urllib.parse.unquote_to_bytes(payload)
        from markitdown import MarkItDown

        with io.BytesIO(data) as buf:
            return MarkItDown().convert_stream(buf).text_content
    from markitdown import MarkItDown

    return MarkItDown().convert(uri).text_content


# --- context / packages / skills -------------------------------------------
def _get_context(**_) -> str:
    def ver(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:
            return "n/a"

    from sandbox_mcp import __version__

    return json.dumps({
        "sandbox": "agent-sandboxes self-built", "version": __version__,
        "workspace": WORKSPACE, "user": os.environ.get("USER", "gem"),
        "cwd": os.getcwd(),
        "python": sys.version.split()[0], "node": ver(["node", "--version"]),
        "os": ver(["bash", "-lc", ". /etc/os-release; echo $PRETTY_NAME"]),
    }, indent=2)


def _get_packages(language=None, **_) -> str:
    out = []
    if language in (None, "python"):
        r = subprocess.run([sys.executable, "-m", "pip", "list", "--format=freeze"],
                           capture_output=True, text=True, timeout=60)
        out.append("# python\n" + r.stdout)
    if language in (None, "nodejs"):
        r = subprocess.run(["npm", "ls", "-g", "--depth=0"], capture_output=True, text=True, timeout=60)
        out.append("# nodejs (global)\n" + r.stdout)
    return "\n".join(out) or "[none]"


def _load_skill(name=None, **_) -> str:
    d = Path(SKILLS_DIR)
    if not d.is_dir():
        return "[no skills installed]"
    if not name:
        return "\n".join(sorted(x.name for x in d.iterdir()))
    for cand in (d / name, d / name / "SKILL.md", d / f"{name}.md"):
        if cand.is_file():
            return cand.read_text()
    return f"[skill not found: {name}]"


# --- dispatch ---------------------------------------------------------------
_DISPATCH = {
    "sandbox_execute_bash": _bash,
    "sandbox_execute_code": _execute_code,
    "sandbox_str_replace_editor": _editor,
    "sandbox_file_operations": _file_ops,
    "sandbox_convert_to_markdown": _to_markdown,
    "sandbox_get_context": _get_context,
    "sandbox_get_packages": _get_packages,
    "sandbox_load_skill": _load_skill,
}


def call(name: str, arguments: dict[str, Any]) -> str:
    fn = _DISPATCH.get(name)
    if fn is None:
        raise ValueError(f"unknown tool {name}")
    try:
        return fn(**arguments)
    except Exception as e:  # tools report errors as text, not transport faults
        return f"Error in {name}: {type(e).__name__}: {e}"
