# Process rules: tokens only some programs may use

*Keys & tokens → Edit → Only these programs* limits a token to named programs,
for example `gh` and git's HTTPS helpers for a GitHub token. nono's proxy
refuses the token's host to every other program in the workspace with a 403:
`curl`, a script, or a browser tab. **This needs a nono that isn't released
yet** (a patch to 0.82, below), plus the identity service for the AIO
container.

## How it works

nono stays the only thing that allows or blocks traffic. The new part is that
its proxy finds out which program opened each connection:

| Where the program runs | How nono finds out |
|---|---|
| The agent's sandbox (`nono run`) | The proxy runs in nono's own process, on the same network as the agent. It looks the client socket up in `/proc/net/tcp`, then scans `/proc/*/fd` for the processes holding it. They must descend from nono itself (`scope: descendants`). |
| The AIO container | Its `nono proxy` runs on the host as your user, and can't see into the container's namespaces. It asks the **identity service** (`ui/identityd.py`, unit `agent-sandboxes-identity`) over a Unix socket. The service looks the connection up in the container's own connection table and processes. |
| A microVM | Nobody: the VM has its own kernel, which the agent may control, so nothing outside can vouch for a program in it. A token with programs is refused there (the proxy can't identify the program, so it fails closed). |

For each process holding the socket, nono gets:
- the executable, as that process's system names it (`/usr/bin/gh`, the
  container's path for container programs);
- its SHA-256;
- its parents' executables.

A connection a rule covers goes through only if **every** process holding
the socket is allowed (after a `fork()` several can be). When none can be
identified (the program exited, the identity service is down), it's refused.

The rule is checked once per connection, after the request line arrives.
The client is waiting for the answer then, so it is still there to look up.

Allowed and refused connections are logged as
`proxy request process host=… port=… pid=… exe=… decision=…`, and refusals
also as `proxy request denied … denial_category=process_denied`. Approval
requests carry the program in `child_pid` and in their reason
("program: /usr/bin/curl (pid 1234)").

## The profile setting

The UI writes this for tokens with programs; it can also be written by hand:

```json
"network": {
  "process_policy": {
    "identity": {"source": "local", "scope": "descendants"},
    "rules": [
      {"routes": ["pool_github"], "processes": ["/usr/bin/gh", "/usr/lib/git-core/git-remote-https"]},
      {"hosts": ["*.example.com"], "processes": [{"path": "/usr/bin/git", "descendants": true}]},
      {"hosts": ["api.example.com"], "processes": [{"path": "/opt/tool/bin/tool", "sha256": "…"}]}
    ]
  }
}
```

- **`identity`:**
  - `{"source": "local", "scope": "descendants" | "any"}` (the default);
  - `{"source": "webhook", "url": "unix:///…", "timeout_ms": 2000}` for a
    standalone `nono proxy`. The service gets `POST /identify {"peer", "local"}`
    and answers `{"processes": [{pid, exe, sha256, ancestors}]}`.
- **`rules`:** each names hosts (`name`, or `*.name` for its subdomains),
  credential routes (`custom_credentials` names), or both, and the programs
  allowed to reach them.
  - **Matching programs:** a path may use `*` within one path segment.
    `descendants` also matches programs that one started. `sha256` pins the
    program itself (not its descendants).
  - **Only narrows:** a host or route no rule names is decided as before.
- **Which file the UI changes:** the container's and VM's copy of the profile
  (`profile_text(ws, proxy=True)`) switches `identity` to the webhook.

## Caveats

- **Interpreters.** `python3` or `node` is not a useful entry: allowing one
  allows every script it runs.
- **Symlinks.** List the real file. `/usr/bin/python3` is
  `/usr/bin/python3.12`, and git's HTTPS helper is
  `/usr/lib/git-core/git-remote-http(s)`.
- **"And what it starts"** (`path +` in the UI, `descendants` in the profile)
  is wide. For git it includes hooks, which can be any script. The GitHub
  preset lists git's helpers instead.
- **A token's host as a whole:** nono intercepts the token's host for every
  program, so once a token has programs, other programs can't reach that host
  through the workspace's proxy at all, even without using the token.
- **Tokens the proxy service swaps** (Discord, Slack) and plain values can't
  have programs. The connection reaches nono from the port filter, not from
  the program.
- **The AIO browser** reaches the proxy through the container's GOST, so its
  connections look like GOST's. Don't give tokens with programs to hosts the
  browser needs.
- **Root inside the container** could replace `/usr/bin/gh`. A pinned
  `sha256` catches that; the UI doesn't offer hashes yet.

## Building nono with the patch

The patch is `nono/patches/0001-process-policy.patch`, against nono.lock's tag:

```sh
bin/build-nono --install   # Docker, ~30–60 min the first time on two cores
sudo systemctl restart agent-sandboxes-proxy
```

- **What it does:** builds in the pinned Rust image and installs
  `/usr/local/bin/nono`, ahead of the release's `/usr/bin/nono` on `PATH`.
  Agents use it from their next start.
- **Trying it on one workspace:** `bin/build-nono` without `--install` and
  `AIO_NONO=<path> bin/claude-in <ws>`.
- **Going back:** `bin/build-nono --remove`.
- **When nono.lock moves:** `bin/install-nono` keeps a build of the pinned tag
  and warns about an older one.

### What the patch changes in nono

- **`nono-proxy/src/process_identity.rs`** (new): the config types, the
  `/proc` lookup, the webhook client, matching, and a per-connection slot for
  approvals.
- **`nono-proxy/src/server.rs`:** each connection's task carries that slot.
  Before dispatch, the target (CONNECT authority, absolute URL, or reverse
  route) is matched against the rules, and the program checked; a refusal is
  a 403 and an audit denial.
- **`nono-proxy/src/config.rs`:** `ProxyConfig.process_policy`.
- **Network and endpoint approvals** (`connect.rs`, `endpoint_approval.rs`):
  `child_pid` and the reason name the program.
- **`nono/src/undo/types.rs`, `nono-proxy/src/audit.rs`:** the new denial
  category `process_denied`.
- **The CLI:** `network.process_policy` in profiles, inheritance (child
  wins), the run path and `nono proxy`, and the schema.

It's written to be offered upstream: nono's approval protocol already has a
`child_pid` field that the proxy fills with 0.
