# Agent Sandboxes

Run several Claude Code projects side by side on one host. Each **workspace** is a
project folder, a Claude Code session confined by [nono](https://github.com/nolabs-ai/nono),
and its own [AIO Sandbox](https://github.com/agent-infra/sandbox) container (Chromium,
VNC, VS Code, shell, MCP) that only that session can reach. A web UI manages it all.

![The web UI: a workspace's Claude tab, with Claude Code running sandboxed in the project](docs/screenshots/workspace-claude.png)

## Architecture

```mermaid
flowchart LR
  user([Your browser])

  subgraph host[Host]
    ui["sandbox-ui<br/>systemd · Python · TLS"]
    proxyd["sandbox proxies<br/>systemd · Python<br/>API bridge · port filters"]
    tmux["tmux"]
    subgraph nono["nono sandbox (per workspace)"]
      claude["Claude Code"]
    end
    proj[("project folder<br/>~/projects/&lt;name&gt;")]
    agent["ssh-agent<br/>(per workspace)"]
    pool[("secrets/<br/>SSH keys · API tokens")]
    subgraph docker["Docker container aio-&lt;name&gt;"]
      aio["AIO Sandbox<br/>Chromium · VNC · VS Code · shell · MCP"]
    end
  end
  net((Internet))

  user -- "HTTPS :443 UI<br/>:91xx sandbox views" --> ui
  ui -- "pty" --> tmux --> claude
  ui -- "docker compose" --> docker
  ui -- "reverse proxy, injects API key" --> aio
  claude -- "MCP 127.0.0.1:81xx only" --> aio
  claude -- "r/w" --> proj
  aio -- "bind mount /home/gem/workspace" --> proj
  claude -- "allowlisted, via nono proxy<br/>(HTTPS and SSH; tokens injected)" --> net
  claude -- "socket only" --> agent
  ui -- "loads assigned keys" --> agent
  pool -. "read by UI / nono proxy only" .-> agent
  aio -- "unfiltered, or via its own nono proxy<br/>(Container network: Same as Claude)" --> net
  claude -. "http:// API tokens, host:port entries<br/>(nono proxy hands on)" .-> proxyd
  proxyd -- "relays; runs the containers' nono proxies" --> net
```

- **Claude (nono):** reads/writes its project folder; reaches only its own sandbox port
  (and any listen ports you give it) on localhost; internet limited to the workspace's allowlist; no Unix sockets except its
  own ssh-agent (so no Docker, tmux, D-Bus). Per-workspace settings (the **Access** tab)
  are rendered to `workspaces/<name>.profile.json`, which extends `claude-browser`.
- **Keys & tokens:** a pool in `secrets/`, assigned per workspace. SSH keys are loaded
  into that workspace's ssh-agent (live — unticking a key revokes it from a running
  session); Claude gets the socket, never the file. API tokens use nono's phantom-token
  proxy: Claude sees a placeholder, the proxy injects the real token only towards that
  service.
- **Container:** sees only its project folder; its API key is enforced, held by the
  UI and injected into Claude via a nono hook. Never in the repo. Its network is
  unfiltered unless *Container network* is *Same as Claude* (see Usage).
- **Monitoring (optional):** Alloy → Prometheus + Loki → Grafana, see below.
- **UI:** sign-in with the host user's password (PAM) or passkeys, server-side sessions,
  same-origin API, per-workspace capability URLs for sandbox views.
  Runs as your user with only `CAP_NET_BIND_SERVICE`, which it clears from the
  inheritable set once 443 is bound.
- **MicroVM workspaces:** Claude in a KVM guest with root and Docker, no network
  interface, its only channel vsock to the proxy service; see
  [MicroVM workspaces](#microvm-workspaces).
- **Proxies:** the parts of the sandboxes' network path that run outside nono — the HTTP
  API bridge, the port filters, and the containers' nono proxies and forwarders (see
  Usage) — run in their own service, `agent-sandboxes-proxy` (`ui/proxyd.py`), so
  restarting the UI doesn't cut Claude's or a container's connections. It has no
  privileges and a read-only view of the system, follows the workspace files the UI
  writes (rescanning every 10 s, and at once when the UI asks on its control socket),
  and the UI starts fine without it. Restarting it drops the connections open through it.

## Where things live

| Path | What |
|---|---|
| `ui/server.py`, `ui/static/` | Web UI (stdlib Python; vanilla JS; xterm.js 5.5.0 vendored, MIT) |
| `ui/proxyd.py` | Proxy service: HTTP API bridge, port filters, container proxies / forwarders, microVM proxies and their vsock listener |
| `ui/common.py` | Paths, workspace / policy files and network helpers both services use |
| `ui/netpolicy.py` | Network rules: method/path rules and presets, as nono evaluates them; nono's settings for them; the warnings on edits that widen access; reading nono's logs |
| `nono.lock`, `bin/install-nono` | The nono release this host runs (pinned, checksum-checked); `install-host` installs it, `update-host` upgrades to it |
| `bin/github-app-token` | GitHub App installation tokens for nono's proxy (from the App's key, outside the sandbox) |
| `ui/identityd.py`, `systemd/agent-sandboxes-identity.service` | Which program in a workspace's container opened a connection to its proxy (root, with only `/proc` access): for tokens limited to some programs |
| `bin/build-nono`, `nono/patches/` | nono built from source, nono.lock's tag plus this repo's patches (process rules, not in a release yet): `docs/process-rules.md` |
| `$XDG_RUNTIME_DIR/agent-sandboxes/approvals/<name>.sock` ✱, `ui/approvals.log` ✱ | Live approvals: nono's webhook, served by the proxy service; every request asked about and its answer |
| `bin/sandbox-ui` | UI launcher (systemd `ExecStart`) |
| `bin/sandbox-ui-cert` | Private, name-constrained CA + server cert in `ui/tls/` |
| `bin/claude-in <name>` | The workspace's agent (Claude Code or Hermes) inside nono, or in its VM (prepares agent + profile); `--gateway` starts Hermes' gateway service; nono's log goes to `monitoring/data/nono-logs/<name>.log`, outside the sandbox |
| `bin/install-hermes`, `hermes.lock`, `opt/hermes/` ✱ | Hermes for sandbox-kind Hermes workspaces: the pinned release, installed read-only for the sandboxes |
| `ui/gbroker.py`, `bin/google-token` | Google grants: presets, OAuth, the bridge's per-message checks; the access-token helper nono's proxy runs |
| `secrets/google/` ✱ | Your OAuth client, connected accounts' refresh tokens, cached access tokens (0600; never readable inside nono) |
| `ui/builds.py`, `buildhost/aio-buildd`, `buildhost/aio-build-worker` | Apple builds: the UI's side (submit, monitor, the aio-builds MCP server); the git build host's only command; the Mac worker |
| `bin/install-buildhost`, `buildhost/install-worker` | Set up a build host (user `aiogit`, `/usr/local/lib/agent-sandboxes/aio-buildd`); set up a Mac worker (`~/.aio-build`, a LaunchAgent) |
| `secrets/builds/` ✱ | The UI's build host key, address and `known_hosts`; each workspace's MCP key; clean mirrors the jobs are pushed from; `workers.json`, the workers' ssh keys as added here (they vouch for the workers' seal keys) |
| `ui/applesign.py`, `secrets/apple/identities/` ✱ | Apple signing identities (`.p12`, password, provisioning profiles); sealing them for a Mac; signing on this host |
| `bin/asc-token`, `bin/install-rcodesign`, `rcodesign.lock`, `opt/rcodesign/` ✱ | App Store Connect JWTs for nono's proxy; rcodesign for `sign_ipa` |
| `libexec/ssh-proxy-connect` | SSH `ProxyCommand` through nono's proxy (readable in the sandbox) |
| `compose.workspace.yaml` | Container template (compose project `aio-<name>`) |
| `bin/microvm`, `bin/microvm-image`, `microvm/guest/` | MicroVM workspaces: start / stop / ssh a VM (systemd `--user` unit `aio-vm-<name>`); build the base image; the guest's own scripts and units |
| `vm/base/` ✱, `vm/<name>/` ✱ | The base image; each VM's disk, kernel, ssh key, config disk, QEMU's nono profile, console log |
| `nono/claude-browser.jsonc`, `nono/hermes-sandbox.jsonc` → `~/.config/nono/profiles/` | nono profiles (Claude's, Hermes') |
| `nono/aio-env.sh` → `~/.config/nono/hooks/` | nono hook: gives Claude its sandbox port/key |
| `systemd/agent-sandboxes-ui.service`, `agent-sandboxes-proxy.service` → `/etc/systemd/system/` | Service units (the UI `Wants=` the proxies) |
| `$XDG_RUNTIME_DIR/agent-sandboxes/proxyd.sock` ✱ | The proxy service's control socket (UI and exporter only) |
| `mcp.json.template` → `<project>/.mcp.json` | Claude's MCP link to its sandbox |
| `ui/tmux.conf` | tmux server for Claude sessions (`tmux -L agent-sandboxes`) |
| `workspaces/<name>.env` ✱ | Per-workspace folder, port, API key |
| `workspaces/<name>.policy.json` ✱, `.profile.json` ✱ | Access settings; nono profile last used to start Claude |
| `secrets/ssh/`, `secrets/tokens/` ✱ | Key / token pool (0600; never readable inside nono) |
| `state/<name>/` ✱ | Workspace `ssh_config` and `known_hosts` (agent-writable); a Hermes workspace's `HERMES_HOME` (`hermes/`) |
| `$XDG_RUNTIME_DIR/agent-sandboxes/<name>/agent.sock` ✱ | Workspace ssh-agent |
| `ui/token` ✱, `ui/tls/` ✱, `ui/extra-hostnames` ✱ | Break-glass login token, TLS keys, extra DNS names |
| `ui/passkeys.json` ✱, `ui/sessions.json` ✱ | Registered passkeys (public keys); signed-in sessions |
| `ui/auth.py`, `ui/pam_check.py`, `pam.d/agent-sandboxes` | Sign-in: sessions, passkeys; the PAM password check and its service |
| `bin/export-claude-project` | Run on another machine: sends a project + its Claude history to the inbox |
| `bin/ws-ssh` | SSH forced command for upload and per-workspace keys |
| `inbox/<folder>/` ✱ | Uploaded projects waiting for *Import* |
| `secrets/ssh-access.json` ✱ → `~/.ssh/authorized_keys` | Upload / workspace SSH keys (a marked block in that file) |
| `bin/monitoring`, `monitoring/compose.yaml` | Monitoring stack (compose project `agent-sandboxes-mon`) |
| `ui/exporter.py`, `systemd/agent-sandboxes-exporter.service` | Workspace metrics + nono audit events (user unit) |
| `monitoring/alloy/`, `prometheus/`, `loki/` | Collector and storage config |
| `monitoring/grafana/build-dashboards.py` → `dashboards/*.json` | Provisioned dashboards (edit the script, re-run) |
| `monitoring/.env` ✱, `monitoring/data/` ✱, `secrets/grafana-admin-password` ✱ | Monitoring settings, exporter output, Grafana data |
| `secrets/backup.json` ✱, `secrets/backup-status.json` ✱ | Backup settings (NAS password included) and recent runs |
| `ui/shares.py`, `ui/static/guest.*` | Sharing a workspace: share links, guest sessions; the guest's page |
| `ui/relay.py` | The sharing relay: its settings, the VPS's script, the reverse SSH tunnel (run by the UI) |
| `ui/share.env` ✱, `secrets/relay/` ✱ | Relay settings (share hostnames, VPS); the tunnel's key and the VPS's pinned host key |
| `ui/shares.json` ✱, `ui/shares.log` ✱ | Shares (link token hashes, scope, chat guests, expiry); who joined, left, downloaded, uploaded, and chat grants |
| `ui/features.env` | Settings → Hermes agents (`HERMES=0` while it's off; no file: on) |

✱ created at runtime, git-ignored.

## Setup

Requires Linux with Landlock, Docker + compose, nono (the release in `nono.lock`, 0.82 for
network rules and approvals: `bin/install-nono`), tmux, python3 (3.11+), openssl and
Claude Code; `smbclient` and `zstd` for backups. **amd64 only** — the sandbox image's
browser (Chrome for Testing) has no arm64 build, so Graviton/arm64 hosts can't run the
sandbox container. microVM workspaces additionally need hardware virtualisation
(`/dev/kvm`); on cloud providers that usually means a bare-metal instance (a plain EC2
VM, for example, has no `/dev/kvm`). Paths assume a clone at `~/agent-sandboxes` and the unit's user `metahertz`
(uid 1000); edit the unit and `nono/claude-browser.jsonc` hook path otherwise.

On a fresh Ubuntu host (24.04+), `bin/install-host` does all of the below for the user that
runs it (another name than `metahertz` is fine: it renders the units and the nono profile for
that user and clone with `bin/render-host-file`, and `bin/update-host` keeps them that way).
Run it from a clone elsewhere over SSH, e.g. for a test machine on a branch:

```bash
bin/install-host --ssh you@test-host --branch hermes-agents --hermes   # --microvm, --no-claude, --no-image
```

By hand:

```bash
git clone https://github.com/metahertz/agent-sandboxes.git ~/agent-sandboxes && cd ~/agent-sandboxes

nono pull nolabs-ai/claude
mkdir -p ~/.config/nono/{profiles,hooks}
cp nono/claude-browser.jsonc ~/.config/nono/profiles/
install -m 700 nono/aio-env.sh ~/.config/nono/hooks/

# The sandbox image is a local, clean-room build tag (compose.workspace.yaml,
# pull_policy: never), not a registry path. Pull CI's published build from GHCR
# and retag it to that local name (bin/install-host does this for you):
docker pull ghcr.io/metahertz/agent-sandboxes/sandbox:dev
docker tag  ghcr.io/metahertz/agent-sandboxes/sandbox:dev agent-sandboxes/sandbox:dev
# (or build it locally from source: bin/build-sandbox)

cp ui/extra-hostnames.example ui/extra-hostnames   # optional: add the host's DNS name

sudo install -m 644 systemd/agent-sandboxes-{ui,proxy}.service /etc/systemd/system/
sudo install -m 644 pam.d/agent-sandboxes /etc/pam.d/   # password sign-in
sudo loginctl enable-linger $USER                        # also needed for password sign-in
sudo systemctl daemon-reload && sudo systemctl enable --now agent-sandboxes-proxy agent-sandboxes-ui
sudo ufw allow from <your-subnet> to any port 443,9101:9199 proto tcp
```

For microVM workspaces (optional): hardware virtualisation (`/dev/kvm`; in a VM, nested
virtualisation and a CPU type that passes `vmx`/`svm` through), then

```bash
sudo apt install qemu-system-x86 virtiofsd mmdebstrap
sudo usermod -aG kvm $USER
bin/microvm-image            # as you, from Ubuntu's archive: vm/base/, about 1.5 GB
```

For Hermes workspaces of the sandbox kind (optional), install the release pinned in
`hermes.lock` into `opt/hermes/` (Hermes' own installer, at that commit; read-only inside the
sandboxes), and nono's base profile for it:

```bash
cp nono/hermes-sandbox.jsonc ~/.config/nono/profiles/
bin/install-hermes
```

Then, on the machine you browse from, import `ui/tls/ca.crt` as a trusted CA (it's also
at `https://<host>/ca.crt`; check the fingerprint in `journalctl -u agent-sandboxes-ui`)
and open `https://<host>/`: sign in as this user with their system password. Add passkeys
under *Settings* (see [Signing in](#signing-in)).

## Usage

Screenshots are from a demo setup (made-up workspaces, keys and tokens).

### Workspaces

- **New workspace** in the sidebar: name + optional folder (default `~/projects/<name>`).
  Creates the folder, `.mcp.json`, key and port, and starts the container.
- **The sidebar with many workspaces:**
  - **Activity:** a spinner while Claude is working; an accent dot when it has finished
    or needs you; a grey dot for output you haven't seen. The tab title counts the
    workspaces waiting for you.
    - "Finished or needs you" is the terminal bell. `claude-in` gives Claude `Stop` and
      `Notification` hooks that ring it, on top of your own settings. tmux notes when it
      rang (`@aio_bell`, a hook in `ui/tmux.conf`).
    - "Seen" means you had that workspace open. It's remembered per browser.
  - **Filter** (`/`): by name, folder, or `#tag`. Enter opens the first match, Esc clears.
  - **Sort:** A–Z, or most recent activity first. **☰** toggles compact rows.
  - **Tags:** set in the workspace's header (*+ Tag*), saved with its Access settings
    (`tags` in the policy), and used only for display. The sidebar groups workspaces by
    their first tag; groups collapse, and a collapsed one shows how many are waiting.
    **☆** pins a workspace to the top (per browser).
  - **On a phone:** the sidebar folds into a bar at the top naming the open workspace
    or page, with a count of the workspaces waiting for you. Tap it to open the list.
    Picking something folds it again.
  - **Theme:** *Auto* (the system's), *Light* or *Dark*, at the foot of the sidebar,
    per browser. Terminals stay dark in both.
- **Key bar** (touch screens, under the Claude terminal): keys phone keyboards lack.
  - **▲ / ▼ Scroll:** tmux scrollback. Each tap sends mouse-wheel events, which
    `ui/tmux.conf` turns into 10 lines of scrolling; hold to repeat. Esc, or scrolling
    back to the bottom, leaves it.
  - **Other keys:** *Tab* (completion), *⇧Tab* (Claude's mode), *Esc*, *↑*, *↓* and
    *^C*.
  - **Keyboard focus:** the bar keeps it on the terminal, so the phone's keyboard
    stays up.
- **Tabs:** *Claude* (sandboxed session, survives closing the tab) · *Browser* (live VNC,
  shared with Claude) · *VS Code* and *Terminal* (inside the container) · *Access* (SSH
  keys, API tokens, network allowlist, memory/process limits) · *Files* (browse, download
  and upload files in the container) · *Logs*.
- **Uploads** (*Files* tab): *Upload files*, *Upload folder* (keeps its subfolders), or
  drop files and folders on the list. They go into the folder shown, as the container's
  user (`gem`), streamed through `docker exec` (over the VM's ssh for a microVM's browser
  container). Each file goes to a hidden temp file first and is renamed into place only
  when every byte has arrived, so a cancelled or broken upload leaves nothing behind.
  Names already in the folder are asked about first. Up to 20 GB per file
  (`AIO_UPLOAD_MAX_GB`).
- **Archive…** (next to *Remove…*): parks a workspace you aren't using so it costs
  nothing but disk.
  - **What it stops:** Claude and the workspace's ssh-agent, the container (`docker
    compose stop`) or the VM, its sandbox port, and its proxies in the proxy service.
    Its share links are revoked.
  - **What it keeps:** the project folder (still in the backups, which take every
    workspace's folder), the stopped container (browser profile included) or the VM's
    disk, and its Access settings, keys and tokens.
  - **How it's marked:** with a `WS_ARCHIVED=<time>` line in `workspaces/<name>.env`.
    Nothing of it starts again on a reboot or a UI restart.
  - **In the UI:** archived workspaces sit in a folded *Archived* group at the foot of
    the sidebar. Their page has only *Unarchive* and *Remove…*, and the API refuses to
    start them.
  - **Unarchive:** makes it startable again, but leaves it stopped. Start the container
    or VM, then Claude, as usual.

![A workspace's Browser tab: the sandbox's Chromium over VNC](docs/screenshots/workspace-browser.png)

![The VS Code tab: code-server in the container, on the project folder](docs/screenshots/workspace-vscode.png)

### Access tab

Per workspace: which pool keys and tokens it gets, its network allowlist and the
container's network, resource limits, the CLAUDE.md notes, and workspace-only SSH keys.
The resource limits include the AIO browser container's memory and CPUs (default 2G and 2;
`workspaces/<name>.compose-limits.yaml`, layered over `compose.workspace.yaml`). Chromium's
`/dev/shm` gets the same size as the memory, which it counts against. Saving a change
recreates a running container.

![The Access tab: SSH keys, API tokens, network allowlist, container network, limits, notes and remote terminal](docs/screenshots/workspace-access.png)

- **Network allowlist** (*Access* tab): domains, `*.domain` wildcards and IP addresses
  (IPv4, or IPv6 in canonical form; no CIDR ranges: nono's proxy matches hosts only).
  An allowed host is reachable on every port. `host:port` or `host:lo-hi` (`[v6]:port`)
  limits it to those ports: nono can't filter ports, so a workspace with such entries
  gets the proxy service's port filter (`127.0.0.1:<sandbox port − 1000>`) as nono's
  `upstream_proxy`. nono checks the host first and the filter then checks the port, and
  port changes apply without a restart. nono hands it *all* the workspace's traffic,
  Claude's own API calls included, so while the proxy service is down such workspaces
  have no outbound network (a UI restart doesn't affect them). Loopback, `0.0.0.0` and link-local addresses are refused,
  including names that resolve to them. Only programs that use `HTTPS_PROXY` (or, for
  SSH, `ssh-proxy-connect`) get out; raw TCP clients such as `psql` stay blocked.
- **Path rules in the allowlist:** a line `https://github.com/my-org/**` or
  `GET api.example.com/v1/**` allows only those requests to that host (nono's
  endpoint-scoped `allow_domain` entries: it inspects TLS for that host only; the sandbox,
  container and VM trust its CA). `*` is one path segment, `**` any number. A host can't be
  both allowed outright and with paths. It narrows hosts the network mode doesn't already
  allow. Needs nono 0.82.
- **Warnings on saving** (`ui/netpolicy.py`, `lint`): an edit that widens what the agent can
  reach gets a dialog listing why, and needs *Save anyway*:
  - wildcards over shared hosting (`*.amazonaws.com`, `*.github.io`, `*.workers.dev`, …) or
    a whole top-level domain;
  - paste, file-drop and request-capture sites (`webhook.site`, `transfer.sh`, …);
  - LAN and private addresses (nono allows RFC 1918) and `.local` names;
  - port 22, mail ports, *Unfiltered internet*.

  IP addresses, database ports, wide port ranges, an *Unfiltered* container and removed
  blocks are noted after saving. Widening saves are logged in the UI's journal.
- **Recently blocked** (under the allowlist): the last 3 days of what was refused, by
  host and port: nono's denials from the agent's log and its container's or VM's proxy,
  and the port filter's (kept by the proxy service). *Allow* adds the host (or
  `host:port`) and saves, with the warnings above; *Ignore* hides a row in this browser.
  A host allowed since then drops out.
- **Ask me instead of blocking** (nono 0.82): nono asks instead of refusing, for a host off
  the allowlist and for a call a token's *Ask me* rule covers.
  - **How:** the profile points nono's approval webhook at a Unix socket the proxy service
    serves (`$XDG_RUNTIME_DIR/agent-sandboxes/approvals/<name>.sock`, outside anything a
    sandbox can write; nono won't start otherwise). The request waits there, up to 90
    seconds, so a UI restart doesn't lose it; a proxy service restart drops it and nono
    refuses.
  - **Where you answer:** a pill on every page (and a ⏳ count on the workspace) opens the
    list: *Allow once*, *Always* (a host goes on the allowlist, all its ports, with the
    warnings above; a token call is allowed for the rest of that agent session), or
    *Refuse*. A browser notification comes when the tab is in the background.
  - **Already allowed:** a host on the allowlist since the agent started is let through
    without asking.
  - **Logs:** every request and answer goes to `ui/approvals.log`.
  - **Not with the port filter:** nono doesn't ask about connections it hands to an
    upstream proxy. A workspace with `host:port` entries or Discord/Slack tokens gets no
    host approvals; tokens' *Ask me* rules still ask. Not with *Unfiltered internet*.
- **Starting checks:** every start (the UI, ssh, `bin/claude-in`) first checks the
  agent's way out:
  - the proxy service answers and runs the code on disk;
  - the workspace's port filter, approval socket and own nono proxy are up when its profile
    needs them;
  - nono is new enough for the profile.

  Otherwise the start is refused, with what to do, instead of an agent whose requests
  fail in ways that are hard to read.
- **Claude's model** (*Access* tab, Claude workspaces): switch a workspace's Claude Code
  from your Claude subscription to another endpoint that speaks Anthropic's Messages API,
  and back, at any time; it applies when Claude next starts (*Save and restart*), and the
  workspace header shows `model: <endpoint> · <model>` while it's on.
  - **Endpoints:** a pool key: an *Anthropic API key* (a new token kind, only usable here,
    never ticked, since as a token it would replace Claude's own key), an OpenRouter key
    (`https://openrouter.ai/api`), or a custom token sent as `Authorization: Bearer {}` or
    `x-api-key {}` whose URL is the API's base (Claude adds `/v1/messages`: a LiteLLM
    proxy, a company gateway, vLLM or Ollama's Anthropic API). Or *a server that needs no
    key*, by URL (its host is added to the allowlist; not `127.0.0.1`: use the host's LAN
    address). *Model* and *Fast model* set `ANTHROPIC_MODEL` and the default
    Opus/Sonnet/Haiku names; empty keeps Claude Code's names.
  - **How:** the profile gets a nono route named `anthropic`, so nono sets
    `ANTHROPIC_BASE_URL` to it, and the placeholder `AIO_LLM_KEY`. `bin/claude-in` adds
    `apiKeyHelper: printenv AIO_LLM_KEY` to Claude's settings: Claude Code uses it ahead
    of your subscription's login, which never goes to the endpoint, and doesn't ask to
    approve a key each session. The route goes through the proxy service's bridge
    (`127.0.0.2:7100/~llm/<token>`): the helper's value goes out as both `x-api-key` and
    `Authorization`, nono 0.82 replaces only the endpoint's header, and the bridge drops
    the other. A VM's Claude gets the variables on its command line, via its proxy.
  - **Fails closed:** if the chosen key is gone from the pool, Claude doesn't start (no
    quiet fallback to your subscription); a key in use can't be deleted. Hermes workspaces
    have their own *Hermes model* card.
  - **Caveat:** only the model requests move. Claude Code's other calls (its updates and
    the like) still go to Anthropic's hosts if the network mode allows them.
- **Listen ports** (*Access* tab): ports Claude's own servers (a dev server, a test
  instance of this app) may listen on, as nono's `listen_port`, and connect to on
  localhost (`open_port`). Single ports or ranges, 1024–65535, at most 100. nono can't
  limit the address, so a server on `0.0.0.0` is reachable from the network unless the
  host's firewall blocks it. Ports this app listens on are refused (sandbox ports, the
  UI's sandbox views, the port filters and API bridge, the microVMs' proxies, 3128, 4318), since a workspace
  holding one could stand in for it, and so are other workspaces' listen ports.
  Restart Claude to apply.
- **Container network** (*Access* tab): *Same as Claude* gives the AIO container the
  workspace's allowlist and API tokens. `compose()` adds a generated override
  (`workspaces/<name>.compose-filtered.yaml`): an internal Docker network
  `10.231.<port−8100>.0/24` (no route out, no DNS, no published port; `AIO_CONTAINER_NET`
  changes the prefix), the container at `.2`, and an env file pointing AIO's GOST relay
  (so Chromium), `HTTP(S)_PROXY`, and each token variable / `$POOL_<NAME>_BASE_URL` at a
  `nono proxy` the proxy service runs on the gateway `.1:3128` with the workspace's profile
  and its own password (`secrets/container-proxy/<name>`, also the token placeholder
  there). The proxy service forwards `127.0.0.1:<sandbox port>` to `.2:8080`, so MCP, the
  UI and VNC work as before. Allowlist changes restart only that proxy; switching, or
  changing tokens, recreates the container. The UI writes the proxy's profile, CA and
  password; the proxy service only runs it. While the proxy service is down such
  containers are offline and unreachable.
  Token hosts also work at their real HTTPS URL: nono intercepts TLS for them (only
  them) with a persistent per-workspace CA (`secrets/container-proxy/<name>.ca.{crt,key}`;
  the key never enters the container). The container mounts the certificate into
  `/usr/local/share/ca-certificates/`, and AIO's `RUN_HOOK_INIT` runs
  `update-ca-certificates` at every start; Chromium, which ignores the system store,
  gets a managed `CACertificates` policy; `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`
  and `PIP_CERT` cover Node and Python, and `NODE_USE_ENV_PROXY=1` makes Node's `fetch`
  use the proxy. Tested with curl, Python requests, Node fetch and Chromium.
- **Notes for Claude:** Claude is started with `--append-system-prompt` naming each of the
  workspace's API tokens and how to call it (for `http://` APIs: `$POOL_<NAME>_BASE_URL`
  only). Ticking *Notes for Claude* (*Access* tab) also keeps a marked block at the end of
  the project's `CLAUDE.md`, rendered from `ui/claude-md-additions.md` (edited copy under
  *Settings*, saved to `state/claude-md-additions.md`): what nono allows, how the
  aio-sandbox MCP container differs (other paths, its network, no SSH keys), with
  the workspace's allowlist and tokens filled in. Refreshed at every Claude start.
- **Remote terminal** (*Access* tab): SSH keys that reach one workspace only. See
  [SSH into a workspace](#ssh-into-a-workspace).

### MicroVM workspaces

For work that needs more than the nono sandbox allows (Docker, root, systemd, its own
tmux, building and running this app itself): *New workspace* → **Type: MicroVM**. Claude
runs in a VM of its own, as `dev` with passwordless sudo and Docker, in `/project`.

- **Boundary:** a KVM guest (QEMU's `microvm` machine, Ubuntu's kernel) with its own disk
  (`vm/<name>/rootfs.img`, a copy of `vm/base/`). Only the project folder is shared in,
  by virtiofsd in its own namespace sandbox. On the host, QEMU runs under nono with no
  network, only `/dev/kvm`, `/dev/vhost-vsock`, its own files and the virtiofsd socket.
- **Network:** the VM has no network interface. Its only channel is vsock: a relay in
  the guest (`127.0.0.1:3128`, which `HTTP(S)_PROXY`, apt, Docker and ssh's
  `ProxyCommand` use) connects to the host's proxy service on vsock port 3128. The proxy
  service picks the workspace by the guest's CID (`1000 + slot`), which the host
  assigns, and hands the connection to that workspace's `nono proxy` on
  `127.0.0.1:<slot port − 2000>`, with the same profile, CA and password a filtered
  container's proxy gets. So the allowlist, phantom API tokens and the per-connection log
  (`monitoring/data/nono-logs/<name>.container.log`, in Loki) work as for any workspace;
  allowlist changes apply at once. `claude.ai` and `downloads.claude.ai` are always
  allowed: the guest installs Claude Code itself on its first start (`aio-claude`). Listen
  ports don't apply; containers inside the VM reach the relay on Docker's bridge.
- **Claude and SSH keys:** `bin/claude-in` (and the UI's *Claude* tab) ssh into the guest
  over vsock (systemd's `vsock/<cid>`) with the workspace's ssh-agent forwarded, so git
  over ssh uses the assigned keys, through the proxy. Claude's login, settings and history
  live in the VM, not in the host's shared `~/.claude`.
- **Config:** at each start `bin/microvm` writes a read-only config disk (hostname, the
  host's ssh key for the VM, proxy settings and token placeholders, the proxy CA), which
  `aio-config.service` applies at boot. Token and size changes need a VM restart.
- **Size** (*Access* tab → *Resource limits*): *Memory* (default 2G), *vCPUs* (default
  2, at most the host's count) and *Disk* (default 16G, up to 4096G). The disk is a sparse
  file that `bin/microvm start` grows and the guest's filesystem follows at boot; it never
  shrinks, so a smaller size than the disk already has is refused. With the browser container, the
  default memory is the container's plus 3G.
- **Lifecycle:** *Start* / *Stop* in the toolbar (`bin/microvm start|stop <name>`; stop
  shuts the guest down cleanly). VMs don't start by themselves after the host reboots.
  *Remove* deletes the VM's disk, and keeps the project folder.
- **Browser container** (optional, *Access* tab): the AIO container, as a sandbox
  workspace has it, but run by Docker inside the VM (`aio-browser.service`, from a compose
  file on the config disk): on the guest's Docker bridge, everything through the guest's
  relay, so the workspace's allowlist and tokens, the proxy CA in its system store and
  Chromium's policy. Claude's MCP (`.mcp.json`, `AIO_PORT=8080`) reaches it inside the VM.
  The proxy service forwards `127.0.0.1:<slot port>` to the guest's vsock port 8080, which
  the guest's relay hands to the container, so the Browser, VS Code and Terminal tabs work
  through the UI as usual; the Files tab runs `docker exec` over the VM's ssh. The first
  start copies the image from the host's Docker (`docker save | docker load`, about
  3 GB, a minute or two; `bin/microvm load-image`), so no registry needs allowing. With it,
  the VM's memory default is 5G (the container's 2G plus 3G) and its disk 48G (sparse; the
  guest grows its filesystem at boot). Off by default. Its size is set as for a sandbox
  workspace's container (below).

### Keys & tokens

![Keys & tokens: the SSH key and API token pool, ticked per workspace](docs/screenshots/keys-tokens.png)

- **Keys & tokens** (sidebar): generate or import SSH keys (copy the public key into
  GitHub etc.), add API tokens (GitHub, GitLab, OpenAI, Gemini, or any HTTP(S) API), and tick
  which workspaces get each. nono only injects tokens into plain HTTP on loopback, so an
  `http://` API's route goes to the proxy service's bridge on `127.0.0.2:7100`, which relays to
  the real host (one request per connection, so nono's keep-alive can't mix tokens). Claude
  calls it via `$POOL_<NAME>_BASE_URL`; the token crosses the network unencrypted.
  Inside the sandbox, `git` uses the keys via `GIT_SSH_COMMAND`;
  SSH hosts must be on the allowlist (add e.g. `git.example.com` under *Also allow*).
  Network, token and limit changes need a Claude restart; the header says when.
- **Editing** (*Edit* on a row): stored values are never sent to the page.
  - **A token:** change its service, how it's sent (header and format, query parameter,
    URL path, Basic auth), its upstream URL, its env var, or a plain value's note or an
    App Store Connect key's IDs and access.
    - **Its value:** leave it blank to keep the stored one, or type a new one to replace
      it.
    - **Checks:** a change that would clash with another token's env var in a workspace
      that has both is refused, and nothing is saved.
    - **When it applies:** container proxies and VM proxies take the change at once;
      Claude takes it on its next start.
  - **An SSH key:** change its comment, or replace the key under the same name and
    assignments. A replacement is generated (RSA-4096 or ECDSA P-521) or imported. Keys
    below the [key policy](#key-policy) (Ed25519, P-256, RSA under 4096 bits) are refused,
    and ones already in the pool are marked.
    - **Workspace agents** take the new key at once.
    - **The old public key** stops working wherever it was trusted (deploy keys,
      `authorized_keys`).
    - **Adding a key** offers the same key types.
- **Not just bearer tokens.** A custom token (*Custom API, client ID or other value…*) is
  *sent as* a header of any name and format (`X-Client-Id: {}`), a query parameter
  (`?client_id=`), part of the URL path (`/bot{}/`), or HTTP Basic auth (store
  `client_id:client_secret`; the agent sends any username and the placeholder as the
  password). It's tracked and ticked per workspace like any token, and the agent still only
  sees a placeholder. nono swaps it in that one place only. It doesn't swap a request
  body, a file, or an address opened in a browser, so a value that has to appear there
  can't be hidden from the agent this way.
- **OAuth2 client credentials** (*Sent as* on a custom token): a token URL, client ID and
  scope, with the client secret as the stored value. nono's proxy exchanges it for access
  tokens and renews them itself; the agent sees a placeholder and the tokens never last
  long. Needs nono 0.82.
- **GitHub Apps** (*GitHub App (short-lived installation tokens)*): instead of a personal
  token, an App's ID, its installation's ID and its private key (`.pem`), optionally
  narrowed to some repositories and permissions (`contents:read, issues:write`).
  - nono's proxy runs `bin/github-app-token` outside the sandbox: an RS256 JWT signed with
    the key (by openssl), exchanged for an installation token that lasts an hour (cached
    for 50 minutes).
  - The key never enters a sandbox. `$GITHUB_TOKEN` is a `ghs_…`-shaped placeholder
    (nono's `phantom_format`), so `gh` accepts it.
  - GitHub's rule presets apply (below).
- **Only these programs** (*Edit* on a token; needs a nono built with
  `bin/build-nono --install`, [docs/process-rules.md](docs/process-rules.md)): nono
  refuses the token's host to any program not listed, e.g. only `gh` and git's
  HTTPS helpers for a GitHub token, not `curl` or a script.
  - **The agent's sandbox:** nono looks its own processes up in `/proc`.
  - **The AIO container:** its proxy asks the identity service
    (`agent-sandboxes-identity`).
  - **microVMs:** they refuse such a token, since nothing outside the VM can
    vouch for a program in it.
  - **Not for:** plain values or Discord/Slack tokens.
- **Rules: which calls a token may make** (*Edit* on a token, *Rules*; not plain values,
  Google grants, or App Store Connect keys, which have their *Access* preset):
  - **Off**, **Audit** (nothing is blocked; you see what would be), or **Enforce**.
  - **A preset:**
    - GitHub: read-only, issues and pull requests, or everything except administration;
    - GitLab: read-only;
    - OpenAI and OpenRouter: inference only.
  - **Its own lines:** *Allow*, *Ask me* and *Deny*, each `METHOD /path` (`*` for any
    method; in paths `*` is one segment, `**` any number), added to the preset's. nono's
    order: deny, then ask, then allow; anything else is refused with 403.
  - **Ask me** needs the workspace's *Ask me instead of blocking*; without it, those calls
    are refused.
  - **Recent requests:** the form lists the token's requests from the last 7 days (from
    nono's log, every workspace it's ticked in), grouped by method and path. Each shows
    what the rules being typed would do with it, with *+ allow* and *+ deny*. So you can
    audit before you enforce.
  - **Who enforces them:**
    - nono, on its route: allow-only rules as `endpoint_rules`; with Deny or Ask me rules,
      `endpoint_policy`, which needs nono 0.82.
    - For Discord and Slack, the proxy service checks each request, and the request that
      opens a WebSocket, but not the messages sent over it.
  - **What the agent is told:** its notes say a token has rules, and that a 403 from them
    isn't worth working around.
- **Plain values** (*Plain value, visible to the agent*) are for those, when they aren't
  secret: a client ID, an account or project ID. It's set as a real environment variable:
  through nono's `set_vars`, and in the filtered container's and the microVM's env files.
  It's stored in `secrets/tokens/`, listed and ticked per workspace like a token, and the
  agent's notes mark it as a real value. Names the sandbox sets itself (`PATH`,
  `HTTPS_PROXY`, `POOL_*`, `CLAUDE_*`, …) are refused. Values can't contain spaces, quotes,
  `$`, `#` or `\`, so every env file reads them the same way.
- **Tokens in WebSockets (Discord, Slack):** nono swaps placeholders in HTTP requests, but
  never in WebSocket messages, and Discord's gateway sends the bot token in its first
  message (IDENTIFY). Slack's bot and app tokens share `slack.com`. So the proxy service
  swaps these itself, in the workspace's port filter (`ui/proxyd.py`), which nono hands
  the connections to (its `upstream_proxy`).
  - For the token's hosts (`discord.com`, `*.discord.gg`, `slack.com`), the port filter
    terminates TLS with a certificate from the workspace's proxy CA. Under nono, the CA
    reaches the sandbox through `SSL_CERT_FILE`, which nono merges into its own bundle;
    containers and VMs already trust it.
  - It replaces the placeholder in the request head, and in the client's WebSocket frames.
    It refuses `permessage-deflate`, so frames stay readable.
  - The placeholder is as long as the token and keeps its prefix (`xoxb-…`), so no length
    changes: Content-Length, binary frames.
  - The sandbox sees only the placeholder. The real token is never sent to any other host.
  - Slack's Socket Mode WebSocket hosts (`wss-primary.slack.com`) are allowed without
    interception, since they carry a ticket, not the token.

### Hermes workspaces

A workspace runs either Claude Code or [Hermes Agent](https://github.com/NousResearch/hermes-agent)
(Nous Research). You pick the agent when you create it, and it can't be changed later.

**Guided setup:** *Set up a Hermes agent (guided)* in the sidebar walks through a first
Hermes workspace in six steps:
1. Name and kind, with what each kind still needs on this host.
2. Its model: a pool key, or a new OpenRouter, OpenAI or OpenAI-compatible key, or a server
   that needs no key.
3. Chat (optional): Telegram, Discord or Slack, with where to get each token and your user
   ID.
4. Google grants (optional).
5. Extra hosts for the allowlist.
6. Create: makes the workspace, adds the keys to the pool, saves its access, and starts
   Hermes and its gateway. If a step fails, *Try again* carries on from it.

A Hermes workspace that isn't fully set up shows a checklist above its tabs (model, Hermes
running, allowed users, gateway), with a button for each missing step; *Hide* dismisses it
in that browser.

Hermes gets the same isolation as Claude, in either kind:

- **Files:** under nono, the project folder and its own `HERMES_HOME`
  (`state/<name>/hermes`: memory, skills, sessions, its `.env`). The install in `opt/hermes`
  is read-only. In a microVM, Hermes installs itself in the VM on first start (the hosts
  that needs are always allowed for Hermes VMs).
- **Network:** the workspace's allowlist. A new Hermes workspace starts with *minimal*
  (LLM provider APIs only), because an agent that reads mail or chats with people on
  Telegram is exposed to prompt injection, and every allowed host is a way out.
- **Model:** the Access tab's *Hermes model* card. Either a pool token (OpenRouter, OpenAI,
  or a custom OpenAI-compatible API such as your own server over `http://`, through the
  bridge), of which Hermes sees only the placeholder. Or the URL of a server that needs no
  key, which the allowlist must let through.
- **Managed settings:** these are written to a Hermes *managed scope* (`HERMES_MANAGED_DIR`,
  read-only in the sandbox). They win over Hermes' own `config.yaml` key by key: the model
  and its route, the terminal backend (`local`: the agent's commands run in the same
  sandbox), and the AIO container as the `aio-sandbox` MCP server (Hermes' browser). The
  sandbox notes reach Hermes as `HERMES_EPHEMERAL_SYSTEM_PROMPT`, so the project's own
  `AGENTS.md` is left alone.
- **Gateway:** Hermes' messaging gateway (Telegram, Slack, …) runs as a service of its own
  under the same profile and limits, from the toolbar's *Gateway* buttons:
  `aio-hermes-gw-<name>` on the host, or `aio-hermes-gateway` in the VM. A VM's gateway
  doesn't survive a VM restart; start it again. Its output is in the Logs tab. A
  *Telegram Bot API* token in the pool sets up its Telegram channel: the bot token stays a
  placeholder, which nono swaps into the Bot API's URL path (`/bot<token>/`). *Discord bot*
  and *Slack bot / app* tokens work the same way for those channels, swapped by the proxy
  service (see Keys & tokens: tokens in WebSockets).
- **Who may talk to the bot:** the Access tab's allowed user IDs per platform. They are set
  as `TELEGRAM_ALLOWED_USERS`, `DISCORD_ALLOWED_USERS` and `SLACK_ALLOWED_USERS` in Hermes'
  environment by the host (its nono profile, or the VM's `proxy.env`), not in its `.env`,
  so the agent can't widen them. Hermes refuses everyone else; with none listed, it
  answers no one. There is no allow-everyone option. Restart the gateway to apply.
- **Install and updates:** `bin/update-host` reinstalls Hermes when the pin in `hermes.lock`
  changes. Hermes' own `hermes update` can't write the read-only install.

**Switching Hermes off** (*Settings → Hermes agents*): for a host that only runs Claude
Code, or to stop every Hermes agent at once.
- **Every Hermes workspace is stopped and kept,** as archiving does but without marking it
  archived:
  - Hermes, its gateway, its container or VM, its listener and proxies, and its share
    links all stop.
  - The project folder, Hermes home (`state/<name>/hermes`), access settings and backups
    stay.
  - These workspaces sit in a folded *Hermes (switched off)* group in the sidebar.
- **Nothing Hermes can start:**
  - The agent choice and the guided setup are hidden.
  - The API refuses to create or start a Hermes workspace, or its gateway (409), and
    `bin/claude-in` won't run one.
  - `bin/update-host` doesn't update Hermes, but leaves the install in place.
- **Switching it back on** makes the workspaces startable again: start them when you need
  them. A workspace you archived yourself stays archived.
- **Not affected:** Claude Code workspaces, Google grants, and the Discord, Slack and
  Telegram token types, which work for Claude too.
- **Where it's kept:** `ui/features.env` (`HERMES=0`). It's read on every check, so the UI,
  the proxy service and `claude-in` always agree.

### Google access (grants)

A **Google grant** gives a workspace read access to Gmail or Calendar that is narrower than
Google's OAuth scopes allow. It works for Claude workspaces too.

1. **OAuth client, once.** Under *Keys & tokens → Google accounts → Your OAuth client*,
   follow the steps. They link straight to the pages in Google Cloud Console:
   - Enable the Gmail and/or Calendar API.
   - Set up the consent screen (Google Auth Platform), then **publish** it. While it's
     in *Testing*, Google ends the sign-in after 7 days. An unverified app gets a warning
     before consent; go on through *Advanced*.
   - Create a client, of the type the card says, and paste its downloaded JSON (or its
     ID, secret and type).

   It has to be your own client: Gmail read access is a *restricted* scope, so a client
   shared by this project would need Google's verification and security assessment.
2. **Connect an account.** Tick the access you'll want (`gmail.readonly`, `gmail.metadata`,
   `calendar.readonly`) and click **Sign in with Google**. There are two ways back:
   - **Redirect** (a *Web application* client): Google sends you back to this page, at
     `https://<the UI's name>/oauth/google/callback`, which must be one of the client's
     authorized redirect URIs. The card shows the exact address, with a Copy button.
     Google accepts it only for a name under a public top-level domain (it needn't resolve
     on the internet: a public-domain name in your local DNS is fine), or `localhost`, and
     only over HTTPS. The session cookie is `SameSite=Strict`, so it doesn't come along on
     the way back from Google; the callback reloads itself once from this site, and then
     it does.
   - **Paste-back** (a *Desktop app* client), for a UI opened by IP address or a local
     name: the browser lands on an address that doesn't load (`http://127.0.0.1:1/?…`);
     paste it into the card.

   The card says which way applies to the address you opened it at. The refresh token
   stays in `secrets/google/` and never enters a sandbox.
3. **Create a grant.** Under *Keys & tokens*, add a token of service *Google* with an
   account and a preset, then tick it for workspaces like any token. The presets:

   | Preset | What the workspace can do |
   |---|---|
   | Gmail: read messages and threads | GET messages, threads, labels and the profile. No send, drafts, modify, trash, settings, history or attachments. |
   | Gmail: headers only | The same through the `gmail.metadata` scope: no bodies, no search. |
   | Gmail: read one label only | As *read*, limited to one label. Lists and searches are narrowed to it, and a message or thread is fetched only if it carries the label (every message of the thread). |
   | Calendar: read events | GET the calendar list and events. |

Inside the sandbox the agent sees a placeholder (`$GMAIL_<GRANT>_TOKEN`) and
`$POOL_<GRANT>_BASE_URL`. nono's proxy does the rest:

- It gets an access token from `bin/google-token`, which runs outside the sandbox as a
  `cmd://` credential, cached for 45 minutes.
- It injects that token, and refuses with 403 anything the preset's method and path rules
  (`endpoint_rules`, default-deny) don't allow.
- The *one label* preset also goes through the proxy service's bridge (`ui/gbroker.py`).
  The bridge narrows queries, asks Google for a message's labels before fetching it, and
  sends the request on over verified TLS.

Each of the bridge's decisions is logged to `monitoring/data/google-broker.log` (grant,
method, path, allow/deny; no tokens or query values). Google's API hosts are never added to
the allowlist, so a token the agent finds elsewhere is no use to it. *Disconnect* revokes
the account at Google and removes its grants from every workspace.

### Apple builds

Agents in Linux sandboxes can build, test and run Xcode projects (iOS, macOS) on a Mac,
without any way to reach the Mac. There are three parts:

- **The build host:** plain git over ssh, as its own user (`aiogit`), on this machine or
  another Linux host. There is no daemon: sshd runs `aio-buildd` for every connection, as
  the forced command of the key that connected (`restrict,command=…`), and git runs it as
  the repos' hooks. Git is the record. A job is an annotated tag `build/<id>` whose message
  is the job (JSON). A worker claims it with a create-only ref `refs/claims/<id>`, and its
  result is `refs/results/<id>` (`summary.json`, `build.log`, test results, screenshots).
  Logs, heartbeats and cancel flags are small files next to the repos.
- **The keys:**
  - The web UI's key may only create `build/*` and `release/*` tags (the job checked at
    push time against a fixed format: action, scheme, project, destination,
    configuration), read state and logs, and add or remove workers.
  - A worker's key may fetch, claim a job, send its log and heartbeats, upload an
    artifact, and push the result of a job it claimed.
  - Nothing else runs, and refs are write-once: no deletes, no force-pushes.
- **Mac workers** (`buildhost/aio-build-worker`) only connect out. Per job:
  1. Fetch the commit.
  2. `tart clone` the image (e.g. Cirrus Labs' `macos-sequoia-xcode`), then `tart run` it
     with the checkout shared read-only.
  3. Through `tart exec`, run fixed `xcodebuild` steps for the action:
     - *build*;
     - *test* (an `.xcresult` summary);
     - *run*: build, install and launch in the Simulator, and take screenshots: one at launch,
       or a planned set (see *Screenshots* below);
     - *screenshots*: build the UI tests and run them; the screenshots they attach are kept;
     - *archive*: an ad-hoc signed `.xcarchive` (so the binary carries the project's
       entitlements; unsigned if ad-hoc signing fails), zipped, kept as an artifact;
     - *export*: sign an archive with an identity from Keys & tokens (see *Signing and
       TestFlight* below).
  4. Push the result. The output folder is shared read-write into the VM, so the worker
     reads every file from it without following symlinks.
  5. Delete the VM.

  Apple's licence allows two macOS VMs per Mac, so `max_vms` is 1 or 2.

**The agent's side.** Tick *Apple builds* in the workspace's Access tab. The agent gets an
MCP server, `aio-builds`, with these tools:

- `apple_build`
- `build_status`, which can wait for the build to finish
- `build_log`
- `build_result`, which lists a build's screenshots and shows small previews of up to six
- `save_screenshots`, which writes them full size into the project (default
  `docs/screenshots/`; never through a symlink) for the agent to commit
- `get_artifact`, which copies a build's artifact into the project, at `.aio-builds/<id>/`
  (git ignores that folder). The folder is the agent's, so the copy never follows a
  symlink in it.
- `cancel_build`
- `export_build` and `sign_ipa`, for workspaces with a signing identity (below)

It reaches the server like an API token route. nono's proxy adds the workspace's key
(`X-AIO-Build`), and the proxy service's bridge (`/~build`) passes the request to the web UI
with the workspace's name, over a Unix socket only that service can reach. The web UI then:

- copies the commit out of the project's repo into a clean mirror in `secrets/builds/`,
  using git's upload-pack and never the repo's own hooks or config;
- tags it;
- pushes the tag to the build host.

The agent never holds a git credential or a connection to the build host or the Mac. It
builds commits only: uncommitted changes aren't sent. A repo whose `.git` borrows objects
from elsewhere (alternates, symlinks) is refused. The *Builds* tab shows the same jobs, with
live logs, screenshots, artifacts, and a form to queue one yourself.

**Screenshots** (for docs, a README or the App Store), up to 60 a job:

- **A planned `run`.** Each shot relaunches the app with its own launch arguments and
  environment, optionally opens a deep link, waits and takes a screenshot. The app needs
  a way to be steered, usually a debug-only launch argument that seeds sample data and
  opens a named screen.
- **A `screenshots` job.** For screens reached by tapping: the app's UI tests navigate and
  attach screenshots (`XCTAttachment(screenshot:)`, lifetime `.keepAlways`). The worker
  exports them from the test results (`xcresulttool export attachments`, Xcode 16+) and
  names them after the attachments.
- **Options for both.** Several Simulator devices (made with `simctl create` if the image
  lacks them), light and/or dark appearance, locales, a clean status bar (9:41, full
  battery), and granting the app's privacy permissions first. Files are named
  `<device>[-<locale>][-<appearance>]-<shot>.png`, with an `index.json` describing each.

**Setting it up** (*Build workers → Apple builds → Set up a build host and Mac workers* has these steps,
with the commands filled in and downloads of the installers for another build host and for the Mac):

1. On this host: `bin/install-buildhost`. It needs an ssh server, and it:
   - creates `aiogit`;
   - installs `aio-buildd`;
   - gives the UI's key the ui role;
   - points the UI at `aiogit@127.0.0.1`.

   For a build host elsewhere, run `bin/install-buildhost --ui-key '<key>'` there, with
   the key shown under *Build workers → Apple builds*, and set its address in that card.
2. Restart the UI. *Build workers → Apple builds* should say *connected*.
3. On the Mac (Apple silicon, [Tart](https://tart.run) installed):
   `buildhost/install-worker --host aiogit@<this host>`. It sets up `~/.aio-build` and a
   LaunchAgent, and prints the worker's key. Add that key under *Build workers → Apple builds →
   Mac workers*. Then `tart pull` the image once.
4. Tick *Apple builds* in a workspace's Access tab and restart its agent.

**Macs on other networks** (another home, an office): they come in through the
[sharing relay](#sharing-a-workspace)'s VPS, so neither network opens a port and the build
host stays on this machine.

```
Mac --ssh, worker key + certificate--> aio-buildjump@VPS --may only open 127.0.0.1:18422-->
    --second reverse tunnel, run by the UI--> the build host's sshd (aiogit's forced commands)
```

- **What the VPS sees:** it passes ssh along, end to end between the Mac and the build host. It
  never sees the code, logs, results or signing keys.
- **Setup** (*Build workers → Apple builds → Macs on other networks*; the sharing relay must be
  set up first):
  1. Tick *Let Macs on other networks build*. The UI opens a second tunnel to the VPS, carrying
     the build host's ssh port to the VPS's `127.0.0.1:18422`. It has its own ssh, so a VPS
     that isn't ready for it yet can't take sharing down.
  2. Run the VPS script again (*Settings → Sharing relay*), **once**. The tunnel's key may now
     listen on 18422 too. The script adds the user `aio-buildjump`, which trusts one signing key
     held by this host (`builds/jump_ca` in the secrets folder) instead of each Mac's key. A
     certificate from it may only open `127.0.0.1:18422`: no shell, no listening, nothing else
     (`cert-authority,principals="aio-buildjump",restrict,port-forwarding,permitopen=…` and a
     `Match` block with `AllowTcpForwarding local`, `PermitListen none`; the script checks what
     sshd makes of it).
  3. On the Mac, install the worker with the command the card shows. It passes `--jump
     aio-buildjump@<VPS>`, and `--known-hosts`: the VPS's and the build host's keys as this
     host pinned them, so the Mac never trusts a key on first contact. It also sets
     `--net-softnet` in `run_args`, keeping the VMs off that network's LAN.
  4. Add the key it prints under *Mac workers*. The worker's row then shows a command holding
     its certificate: run it once on the Mac. Nothing changes on the VPS.
- **Certificates:** signed for the worker's key, principal `aio-buildjump`, port forwarding
  only, for 90 days. This host renews each one with 30 days left and hands it to the build
  host; the worker picks it up over its connection (`jump-cert`) and keeps it next to its key
  (`~/.aio-build/worker_key-cert.pub`). **Removing a worker** stops it at the build host at
  once; its certificate isn't renewed, so the VPS lets it reach port 18422 (and no further)
  until that runs out. A Mac that is off for longer than its certificate needs the command from
  its row again.
- **On a slower or flakier link** (every worker does this, wherever it is):
  - It keeps one ssh connection for its polls, heartbeats, logs and git (`ControlMaster`).
  - It reopens the live log if the connection drops; lines from the gap are still in the
    result's `build.log`.
  - It retries uploads (4 tries) and the result (12, about 45 minutes), and stops the VM
    first so a long wait doesn't hold it.
  - It keeps a copy of each workspace's repo in `~/.aio-build/cache/`, so only new commits
    cross the network. The checkout is a separate local copy, so the VM sees nothing else.

The Mac's settings are in `~/.aio-build/config.json`:

- `image`
- `max_vms`
- `run_args`, e.g. `--net-softnet` to keep VMs off your LAN
- `vm_env`, e.g. a proxy for package downloads
- `ssh_args` (for the jump host too, if there is one)
- `jump`, `jump_port`: set by `install-worker --jump`
- `pinned`: `known_hosts` came from the UI. Then ssh refuses any other host key, instead of
  trusting one on first contact.

What a build may reach on the network is the Mac's and Tart's to decide. The agent-sandboxes
allowlist doesn't cover the VM.

#### Signing and TestFlight

Signing and deploy keys live in *Keys & tokens*, are ticked per workspace, and never enter a
sandbox. There are two kinds:

- **App Store Connect API key** (an API token, service *App Store Connect API*): a team key's
  `.p8`, key ID and issuer ID.
  - The `.p8` stays in `secrets/tokens/`. For each request, nono's proxy runs `bin/asc-token`
    outside the sandbox (a `cmd://` credential); it signs a JWT with the key (ES256, 19
    minutes, cached for 15) and the proxy injects it. The agent sees `$ASC_TOKEN`, a
    placeholder.
  - Its access preset is a list of nono endpoint rules (default-deny). *TestFlight* allows
    builds, build uploads, beta groups, testers and beta localizations. *Full API* allows
    whatever the key's role does.
  - Apple's upload URLs for build bytes are pre-signed, on `*.blobstore.apple.com`, which is
    allowed for a workspace with a key.
  - Give the key the least role that does the job (App Manager for TestFlight).
- **Apple signing identity** (*Keys & tokens → Apple signing*): a certificate with its private
  key (`.p12`) and its provisioning profiles.
  - Kept in `secrets/apple/identities/<id>/`.
  - A private key is used for signing, which no proxy can do on the agent's behalf. So the
    agent asks the `aio-builds` MCP server, which needs *Apple builds* on too.
  - A profile for another team, or one that doesn't include the certificate, is refused.

The agent signs in one of two ways:

- **`export_build`: on a Mac, with Xcode.** It signs a passed *archive* build with
  `xcodebuild -exportArchive`, in a fresh VM where no project code runs. The method picks the
  identity's profiles of that type: `app-store-connect`, `release-testing` (ad hoc),
  `debugging` or `enterprise`.
  - With `upload`, Xcode uploads the build to App Store Connect (TestFlight), with the
    workspace's App Store Connect key.
  - Otherwise the signed `.ipa` is the job's artifact, which `get_artifact` brings into the
    project.
  - **How the keys get there:** the identity (and for an upload, the `.p8`) is sealed for
    the Mac workers. Each worker has an RSA *seal key* (`~/.aio-build/seal.pem`), whose public
    half it signs with its ssh key (`ssh-keygen -Y sign`). The UI checks that signature against
    the worker's ssh key as you added it (`secrets/builds/workers.json`), so the build host
    can't substitute a key of its own. The keys are then encrypted (AES-256 plus HMAC, the key
    wrapped with RSA-OAEP for each worker) and held on the build host until the job ends.
    Only the worker that claimed the job can fetch them.
  - **On the Mac:** the keys are unsealed into the job's folder (0700) and shared read-only
    into the VM. There they're imported into a keychain of their own, which is deleted along
    with the VM.
- **`sign_ipa`: on this host, with [rcodesign](https://github.com/indygreg/apple-platform-rs).**
  It re-signs an `.ipa`, a zipped `.xcarchive` or a zipped `.app`, from the project or from a
  build's artifact. The result goes to `.aio-builds/signed/` in the project.
  - It embeds the profile, and signs app extensions with the identity's profile for their own
    bundle ID.
  - The entitlements signed in are the app's own, from its ad-hoc signature, as far as the
    profile grants them. It reports what was left out.
  - `bin/install-rcodesign` installs the version pinned in `rcodesign.lock` into
    `opt/rcodesign/`, and `update-host` keeps it current.
  - rcodesign runs on this host with the key, against an app the agent supplied. That app is
    unpacked here with checks first: no paths outside its folder, no links out, and caps on
    size and file count.

  Apple's own tools on the Mac are the surer path for App Store and TestFlight builds.
  `sign_ipa` is for quick ad-hoc and development builds.

### Import

![Import: an uploaded project waiting in the inbox, with its Claude sessions](docs/screenshots/import.png)

- **Import** (sidebar): projects from other machines, with their Claude Code history.
  See [Importing projects](#importing-projects).

### Settings

![Settings: HTTPS CA download, monitoring, local Grafana, telemetry, and the CLAUDE.md notes editor](docs/screenshots/settings.png)

- **Build workers** (sidebar): the build host and Mac workers for Apple builds. See
  [Apple builds](#apple-builds).
- **Settings** (sidebar): monitoring — dashboards link, local or external Prometheus /
  Loki, local Grafana address and retention, Claude Code telemetry — with *Save & apply*
  and *Stop monitoring*. See [Monitoring](#monitoring).
- **HTTPS certificate** (*Settings*): download the UI's CA (`/ca.crt`) with its SHA-256
  fingerprint, to trust it in your browser or system. For 30 days after a new CA is made
  (e.g. moved to P-384 by the key policy) the card says to import it again.
- **Public certificate (ACME), optional:** instead of the self-signed CA, the UI can obtain
  its server certificate from any ACME CA — public (Let's Encrypt) or internal (stepCA) — so
  browsers trust it with nothing to import. One-time: `bin/install-acme` (installs the pinned
  `lego` client and gives it `cap_net_bind_service` for the challenge on :80), then copy
  `ui/acme.env.example` to `ui/acme.env` and set `ACME_DIRECTORY` (and `ACME_DOMAINS`, else
  this host's public DNS names from `hostname -f` + `ui/extra-hostnames`). `bin/sandbox-ui-cert`
  — run by the UI at start and on the daily refresh — issues and renews it; the self-signed
  CA stays as the SNI fallback for `localhost` / `<name>.localhost` / IP, and if issuance ever
  fails the UI keeps serving the self-signed cert and retries, so there's no boot outage.
  - **The challenge is http-01 on :80**, so the ACME CA must reach this host on TCP/80 for
    every requested name — open inbound 80 (and 443 to browse) on any cloud firewall /
    security group. Let's Encrypt validates from many IPs, so 80 must be open to the internet,
    not a single source. For a public cert the name must resolve publicly to this host.
  - **Test against staging first:** `ACME_DIRECTORY=https://acme-staging-v02.api.letsencrypt.org/directory`
    (no rate limits), confirm it issues, then switch to
    `https://acme-v02.api.letsencrypt.org/directory` for the real cert. Switching the CA
    forces a reissue even though the old cert is still valid (`bin/sandbox-ui-cert` records
    which directory issued the current cert and reissues when it changes).
  - **An internal CA** (stepCA): point `ACME_DIRECTORY` at its ACME provisioner and set
    `ACME_CA_ROOT` to a PEM of its root so the client trusts the directory's HTTPS endpoint.
- **Key policy** (*Settings*): every key this host makes, holds or pins, checked against
  the [key policy](#key-policy), with what to do about each one below it.
- **Sandbox notes** (*Settings*): edit the CLAUDE.md block described above; *Reset to
  default* goes back to `ui/claude-md-additions.md`.
- **Backup** (*Settings*): tarballs of the workspace folders, this app's settings and
  secrets, and Claude Code's config, copied to an SMB share on a schedule, with old ones
  pruned. See [Backup](#backup).
- **Hermes agents** (*Settings*): offer Hermes workspaces or not. Off stops and keeps the
  existing ones. See [Hermes workspaces](#hermes-workspaces).

### From the shell

- **Shell access:** `bin/claude-in <name>` runs a workspace's Claude directly;
  `tmux -L agent-sandboxes attach -t cl-<name>` attaches to a UI-started session.
- **Services:** `sudo systemctl restart agent-sandboxes-ui` after editing `ui/server.py`
  (sandbox connections carry on); static files reload on browser refresh. After editing
  `ui/proxyd.py` or `ui/common.py`, `sudo systemctl restart agent-sandboxes-proxy` too:
  that drops the connections open through it (a Claude request in flight retries). The
  UI's journal and the dashboard's *Proxy code* say when it runs older code.
- **Updating:** `bin/update-host` pulls (fast-forward only) and applies what changed:
  it reinstalls changed systemd units and nono files, reloads the tmux configs, restarts
  the exporter, the proxy (only when `ui/proxyd.py` / `ui/common.py` changed) and, last,
  the UI. It only reports what takes longer: a new AIO image pin, and microVM guest
  changes (`bin/microvm-image`). `--all` applies everything after a manual pull.

### Host page

*Host* in the sidebar is a login shell on this host, as the UI's user, in
`~/agent-sandboxes`, in its own tmux server (`tmux -L agent-sandboxes-host attach -t host`
from an SSH login), separate from the locked-down one Claude's sessions use. It outlasts
leaving the page and UI restarts, and ends when you `exit`. Its buttons type a command into
the shell: *Update from git* (`bin/update-host`), *Restart UI*, *Restart proxy* and
*Service status*. The header shows the checked-out commit, and whether the UI or the proxy
runs older code than is on disk.

The UI's service runs with `NoNewPrivileges`, so the shell is started by your
`systemd --user` instance instead (`systemd-run --user --pty`), where sudo works. Without
one (no lingering) it falls back to a child of the service, and the page says sudo won't
work there.

Anyone who can sign in gets this shell: an unsandboxed shell as your user, who is in the
docker group, so effectively root. To turn the page off, add
`Environment=AIO_HOST_SHELL=0` to the UI's unit.

### Signing in

One account: the user the UI runs as. Nobody else can sign in, even with their own
system password.

- **Password:** the user's system password, checked by PAM (service `agent-sandboxes`,
  `pam.d/agent-sandboxes`; PAM's `other` until that's installed). The UI's service runs with
  `NoNewPrivileges`, which stops PAM's password helper (`unix_chkpwd`, setgid shadow), so
  `ui/pam_check.py` runs from your `systemd --user` instance instead (`systemd-run --user
  --pipe`): password sign-in needs lingering, as Claude's sessions do. An expired password
  is refused: change it on the host. Failed attempts are logged (`journalctl -u
  agent-sandboxes-ui`, and the auth log with the client's address).
- **Passkeys:** *Settings → Sign-in → Add a passkey*, after entering the password (unless
  you signed in with it in the last 10 minutes). Add one per device or password manager
  (iCloud Keychain, Google Password Manager, 1Password, a security key...); synced
  passkeys work on your other devices, and a phone can sign in a laptop by QR code. Then
  *Sign in with a passkey* on the sign-in page, or pick it from the username field's
  autofill. Each is bound to the hostname it was added on, and browsers refuse passkeys
  on an IP address, so open the UI by a hostname (a DNS name or `/etc/hosts` entry, listed
  in `ui/extra-hostnames` so the certificate covers it) whose certificate the device
  trusts without a warning (import the CA, on phones too). Only the public keys are
  stored (`ui/passkeys.json`, backed up with the settings); they're checked with the
  `openssl` CLI. Removing one here stops it working at once.
- **Sessions:** a week idle or 30 days at most, then sign in again. *Sign out* and *Sign
  out other sessions* are under *Settings*. Restarting the UI keeps them
  (`ui/sessions.json`, which holds only hashes of the cookies).
- **Rate limit:** 5 failed sign-ins per address in 15 minutes, 20 in all, then a wait.
- **Login token (break-glass):** `https://<host>/login?token=$(cat ~/agent-sandboxes/ui/token)`
  still signs in, for when PAM or passkeys aren't working. Once passkeys work, you can
  turn it off with `Environment=AIO_TOKEN_LOGIN=0` in the UI's unit. The token also keys
  the sandbox views' capability links, so keep the file either way.

### Key policy

No 256-bit curve keys anywhere this host has a choice: no NIST P-256, no Ed25519/X25519.
The rules live in `ui/keypolicy.py`; the shell scripts that make keys carry the same
values.

- **TLS:** ECDSA P-384 certificates with SHA-384 signatures, and P-384 key exchange
  only. This covers:
  - the UI's CA and certificate (`bin/sandbox-ui-cert`; a P-256 CA is made again, so
    import `ca.crt` on your devices once more);
  - each container proxy's CA, and the proxy service's host certificates;
  - nono's TLS interception, with our patch `nono/patches/0002-p384-intercept-ca.patch`
    (`bin/build-nono --install`). Released nono loads a container proxy's CA as P-256
    only, so those CAs stay P-256 until the patched nono is installed.
  - Caddy on the VPS (`key_type p384`, `curves secp384r1`).
- **SSH, and everything else:** RSA-4096 keys with `rsa-sha2-512` signatures. Every ssh
  this system starts only accepts RSA host keys and uses key exchange without curve25519
  (ECDH P-384/P-521, or DH groups 16/18 with SHA-512). Post-quantum hybrid key exchange
  (`mlkem768x25519`) is left out with it, since it uses X25519. This covers:
  - this host's key for the build host;
  - the Mac workers' keys and the VPS certificate signing key;
  - the sharing relay's tunnel key and the microVM keys;
  - the SSH keys the Keys page generates.

  Pinned host keys are the RSA ones. `bin/install-buildhost --rsa-host-key` and the VPS
  script make a host's RSA host key 4096-bit; the host's other host keys stay for other
  clients.
- **Refused:** importing or pasting a key below the policy (SSH pool keys, login and
  upload keys, worker keys).
- **Exceptions:** accepted because their maker only offers P-256 or Ed25519, never made
  here, and listed by the audit:
  - passkeys;
  - FIDO security-key SSH keys (`sk-*`);
  - App Store Connect API keys (`.p8`, always P-256).
- **Provider-fixed, listed for information:** GitHub App keys, Google service-account
  keys and Apple signing certificates (RSA-2048), and Cloudflare's edge certificate.
- **Not covered:** key exchange with outside servers through nono's proxy. Their side
  chooses it.

**Moving existing keys over.** Nothing is cut off on the way:

1. **This host:** `bin/update-host` remakes the UI's certificate. The UI moves its build
   host key to RSA by itself, handing the build host the new key over the old one
   (`aio-buildd ui-key-replace`).
2. **nono:** `bin/build-nono --install`. After that, container proxy CAs are remade as
   P-384 when their containers next start.
3. **VPS:** run its script again (*Settings → Sharing relay*). It:
   - makes the VPS's RSA host key 4096-bit;
   - trusts the new tunnel key and signing key next to the old ones.

   Then press *Re-check host key*, to pin the RSA key. Within 10 minutes this host notices
   the VPS takes the new keys. It stops using the old ones and signs every Mac's
   certificate again with the new signing key, which the Mac fetches within the hour.
4. **Each Mac:** run its install command again. That gives it an RSA-4096 key, keeps its
   settings, and pins the RSA host keys. Then use *Replace key* on the worker, and run the
   certificate command its row shows.
5. **VPS, once more, a week later:** run the script again to drop the old keys.
6. **microVMs:** `bin/microvm-image` for the guest's RSA-only sshd. Each VM gets its RSA
   key at its next start.
7. **Your own SSH keys in the pool:** replace them when you're ready (*Edit → Generate a
   new key*), then update where they're registered.

*Settings → Key policy* shows what's left.

## Importing projects

On the machine the project is on now (Linux or macOS, python3 + rsync), get
`export-claude-project` (link on the *Import* page, or `bin/` here) and run:

```bash
ssh-keygen -t rsa -b 4096 -f ~/.ssh/sandboxes-upload     # add the .pub under Import → Upload keys
python3 export-claude-project ~/code/my-app --to metahertz@<host> -i ~/.ssh/sandboxes-upload
```

It uploads to `inbox/my-app/`: the folder (with `.git`, `.claude/`, `CLAUDE.md`; without
`node_modules`, `.venv`, `__pycache__` unless `--include-all`), plus `.claude-import/` with
the project's Claude Code sessions and auto-memory (`~/.claude/projects/<project>/`), their
file checkpoints and todos, its prompt history, and a manifest (sent last, so a half-done
upload isn't importable). Upload keys can only rsync into the inbox (`rrsync -wo -munge`:
no shell, no reading; symlinks are stored defused and restored on import). With a normal
login use `--to user@host:agent-sandboxes/inbox`; or `--out DIR` and copy the folder in
any way. A plain folder with no `.claude-import/` imports too, without history.
Before uploading it tests which options the local rsync takes, so macOS's rsync 2.6.9
or openrsync (macOS 15.4+) work too: if it lacks `--partial` it says so and an
interrupted upload restarts unfinished files; an rsync too old for the basics stops
with a hint (`brew install rsync`, or `--out`). With openrsync it adds `--no-dirs`:
its `-r` otherwise sends the host `--dirs`, which the upload key's `rrsync` refuses
("invalid rsync-command syntax or options").

*Import* moves the folder to `~/projects/<name>` (or the folder you give; never merging
into an existing one), creates the workspace, and installs the history under the new path
(`cwd` in transcripts rewritten), so `/resume` and `claude -c` pick conversations up.

## SSH into a workspace

Keys added in a workspace's *Access → Remote terminal* get a forced command
(`bin/ws-ssh <name>`, `restrict`) in `~/.ssh/authorized_keys`:

```bash
ssh -t -i ~/.ssh/key me@host            # attach to its Claude session (started if needed)
ssh -t -i ~/.ssh/key me@host shell      # bash inside the workspace's nono sandbox
ssh -i ~/.ssh/key me@host 'git status'  # any command, in the sandbox; rsync / scp / sftp too
```

Everything except the Claude session runs through `claude-in --shell / --exec`, i.e. under
that workspace's own nono profile: the key reaches exactly what Claude there can. No port
forwarding. tmux is configured so attached clients (SSH or the web terminal) can only
detach (`C-b d`) and scroll (`C-b [`, or the mouse wheel / trackpad, which suits
laptops without PageUp), not open windows or switch sessions. With the wheel handed to
tmux, selecting text in the web terminal takes Shift-drag (Option-drag on a Mac). Use a key per
workspace, and not one that already logs in to the account unrestricted (sshd would use
that line first; the UI refuses such keys).

## Sharing a workspace

A workspace's **Share** tab makes a link for one person, somewhere else on the
internet, to watch its agent (Claude Code or Hermes) work there or to drive it
with you:

- **Terminal:** *watch only* (a read-only tmux client that ignores the guest's
  window size, and the page drops their keystrokes too) or *watch and type*.
- **Project files** (optional): download, or download and upload, in
  `/home/gem/workspace` only (symlinks resolved, so nothing outside it).
- **The sandbox's browser desktop** (optional, only for a guest who types):
  noVNC and its websocket, on a second hostname, never VS Code or the
  container's shell.

Links expire after 1 hour to 7 days. *Revoke* or *New link* disconnects the
guest at once. The sidebar and the workspace header show who is in the terminal.
A guest who types acts as the agent in that workspace: with its keys, tokens,
network access and files. `ui/shares.log` records who joined, left,
downloaded and uploaded.

**A Hermes workspace** shares the same way: the terminal is Hermes' TUI, and
guests see the project folder only, never Hermes' memory and skills (its home).
It can also let the guest **chat with the agent** through its gateway:
- **What it adds:** tick *Let them chat with the agent*, pick a platform the gateway is on
  (Telegram, Discord or Slack, from the tokens ticked in the Access tab) and enter the
  guest's user ID there. That ID joins the gateway's allowed users for as long as the
  share lasts.
- **With or without a link:** untick *A link* for chat alone. That needs no sharing relay.
- **When it applies:** a running gateway restarts to let the guest in, and again when the
  share is revoked or expires, within about 15 seconds. When the UI starts, it also
  restarts any gateway that has had chat guests, so a grant that ended while it was down
  doesn't linger.
- **Where it's set:** by the host, like the Access tab's own list: the gateway's nono
  profile, or the VM gateway's command line. The agent can't widen it. The Access tab shows
  the guests' IDs read-only, next to yours.
- **What it means:** a guest who chats gives the agent instructions, as you do. The agent
  acts with the workspace's tokens, Google grants and network access.
- **The log:** chat grants and their ends go to `ui/shares.log`.

**How guests reach it: your own VPS as the relay.** Guests never reach this
host directly, so you need no port forward, static IP or STUN/TURN here, and
CGNAT doesn't matter:

```
guest ─https─▶ Caddy on your VPS ─▶ VPS 127.0.0.1:18443 ═ssh -R tunnel from this host═▶ 127.0.0.1:9443 (share listener)
```

The UI's **share listener** (`127.0.0.1:9443`) is separate from the UI and only
has guest routes: the guest page, that share's terminal, files and desktop. The
UI's API, settings, other workspaces and the host shell aren't routed there at
all, and your sign-in cookie means nothing to it.

Setup, all in *Settings → Sharing relay*, once you have a VPS with a public IP
(Debian or Ubuntu) and two DNS names pointing at it:

1. **Fill in** the share name, the desktop name (optional), and the VPS's
   hostname or IP and SSH port, then save.
2. **Confirm the VPS's SSH host key.** The page shows the fingerprint of its RSA host
   key (the [key policy](#key-policy)); compare it with
   `ssh-keygen -lf /etc/ssh/ssh_host_rsa_key.pub` on the VPS. Once
   confirmed it's pinned, and the tunnel only ever talks to that key. Saving
   also makes the tunnel's key (`secrets/relay/`) and starts the share listener.
3. **Run the VPS setup script** that appears on the card, on the VPS as root.
   Run it again if you change the names.
4. **Check from the internet.**

The UI runs the tunnel itself (`ssh -N -R …`, restarted when it drops), so it's
up whenever the UI is. The card shows its state and the last error, and has
*Stop tunnel*, *Re-check host key* (after reinstalling the VPS) and *Turn off
sharing*.

The VPS script:
- **Creates user `aio-relay`.** It may only open that one reverse forward
  (`restrict,port-forwarding,permitlisten="127.0.0.1:18443"` and a matching
  `Match User aio-relay` block): no shell, no other forwards.
- **Works on a server with its own sshd setup.**
  - The tunnel's key goes in `/etc/ssh/aio-relay.authorized_keys`, owned by
    root, which sshd uses for `aio-relay` only. A custom `AuthorizedKeysFile`,
    home directories or StrictModes don't get in the way.
  - `aio-relay` is added to `AllowUsers` if there is one.
  - The `Match` block goes in `sshd_config.d`, or at the end of `sshd_config`
    if there's no include.
  - sshd's config is copied to `/root/sshd-before-aio-relay.*` first. If the
    result fails `sshd -t`, all of it is put back and nothing is reloaded.
  - It ends by checking what sshd will really do for `aio-relay`, and prints
    the installed key's fingerprint to compare with *Tunnel key* in Settings.
  - It's safe to run again, e.g. after changing the names.
- **With Macs on other networks on** (*Build workers*), it also lets the tunnel's key listen on
  18422, and sets up `aio-buildjump`, trusting the key that signs the Mac workers'
  certificates, in the same way. Adding a Mac later needs no new run. See
  [Apple builds](#apple-builds).
- **Installs Caddy** with a site for both names. Caddy gets Let's Encrypt
  certificates and passes the guest's address on in `X-Forwarded-For` (its default).
  - It's added as `/etc/caddy/aio-share.caddy` plus an `import` line; your
    existing Caddyfile is kept.

*Check from the internet* fetches `/__relay/ping` on both names the way a guest
would: DNS, the certificate, Caddy and the tunnel in one go.

**Behind Cloudflare's proxy** (orange cloud), tick *Behind Cloudflare's proxy*
and re-run the VPS script:
- **Set Cloudflare's SSL/TLS mode to Full (strict)** for both names, zone-wide or
  with a Configuration Rule for just them. *Flexible* makes Cloudflare reach the
  VPS over plain HTTP, and Caddy's redirect to HTTPS then loops (HTTP 308).
- **Keep both names one level below your domain:** `share.example.com` and
  `share-desktop.example.com`, not `desktop.share.example.com`. Cloudflare's
  free certificate covers `*.example.com` only, so a deeper name fails the TLS
  handshake before reaching the VPS (Firefox: `SSL_ERROR_NO_CYPHER_OVERLAP`).
  Advanced Certificate Manager (paid) covers deeper names.
- **Caddy only accepts Cloudflare's edge.** The script fetches Cloudflare's
  address ranges and drops other clients, so the guest's address can be taken
  from `CF-Connecting-IP` for the bad-link limiter. Both names must be proxied.
  Re-run the script if Cloudflare's ranges change.
- **Certificates:** Caddy still gets Let's Encrypt certificates over HTTP
  through Cloudflare. If `journalctl -u caddy` shows that failing, turn off
  *Always Use HTTPS* until it has them.
- **The check explains common failures:** the redirect loop, 52x errors from
  Cloudflare, and a tunnel that's down.

Notes:
- **The VPS sees guest traffic in plain text,** because Caddy ends TLS there.
  It's your own machine, but treat it as part of the setup.
- **Bad links are rate-limited per address.** This limiter is separate from the
  UI's sign-in, so strangers trying links can't lock you out.
- **Guest sessions live in memory.** After a UI restart, guests open their link
  again. Links stay valid until they expire or you revoke them.
- **Until it's set up, sharing is off:** there's no listener and no tunnel.
  *Turn off sharing* removes the settings and the pinned host key but keeps the
  tunnel's key, so the VPS needs no change if you set it up again.

## Backup

**Settings → Backup to a NAS** packs a tarball and copies it to an SMB (CIFS) share. It
uses `smbclient` (`sudo apt install smbclient`), so nothing is mounted and the service
needs no root.

- **NAS:** server (optionally `:port`), share, folder on the share (created if missing),
  username, password and optional domain. They're saved in `secrets/backup.json` (0600,
  never readable inside nono), and the password is never sent back to the browser.
  *Save & test connection* checks the login and folder and shows the free space.
- **What goes in:** any of the workspace folders; this app's settings and secrets
  (`workspaces/`, `state/`, `secrets/`, `ui/token`, `ui/passkeys.json`, `ui/tls/`, `ui/extra-hostnames`,
  `monitoring/.env`); and Claude Code's config (`~/.claude`, `~/.claude.json`: sessions,
  memory, settings, login). `node_modules`, `.venv` and `__pycache__` are left out
  unless you untick that. The NAS password itself isn't included.
- **Schedule:** off, daily or weekly at a time in the host's local time. A run missed
  while the host was down starts once the UI is back. *Back up now* runs one at any time.
- **Retention:** after each backup, this host's backups older than *Keep backups for*
  days are deleted, but never the newest one. Uploads that didn't finish are deleted
  after a day. *Backups on the NAS* lists the folder, with *Delete* per file and
  *Prune now*. Files are named `agent-sandboxes-<host>-<UTC time>.tar.zst`, so several
  hosts can share a folder; each prunes only its own.

The tarball is built under `secrets/backup-staging/`, so the disk needs room for one
compressed copy. It's uploaded as `<name>.part` and renamed once complete. Files that
can't be read, or that change while being read, are reported as warnings on that run;
they don't fail it. The tarball is **not encrypted**: with the second and third options
ticked it holds private SSH keys, API tokens and Claude's login, so keep the share
private to you.

To restore, copy a tarball back, then:

```bash
tar -tf agent-sandboxes-<host>-<time>.tar.zst                    # look first
tar -xOf agent-sandboxes-<host>-<time>.tar.zst BACKUP-MANIFEST.json   # what's inside
tar -xf agent-sandboxes-<host>-<time>.tar.zst -C ~/restore       # into a scratch folder, or
sudo systemctl stop agent-sandboxes-ui agent-sandboxes-proxy; tar -xf agent-sandboxes-<host>-<time>.tar.zst -C /   # in place
```

Paths are stored relative to `/`. Stop Claude in the workspaces before restoring in place.

## Monitoring

Start it from **Settings → Save & apply** in the UI, or from a shell:

```bash
bin/monitoring up          # first run writes monitoring/.env; also starts the exporter
bin/monitoring password    # Grafana admin password (also on the Settings page)
sudo ufw allow from <your-subnet> to any port 3000 proto tcp
```

Grafana is at `https://<host>:3000/` (same certificate as the UI), with two dashboards
in *Agent Sandboxes*: **overview** (every workspace's sandbox / Claude / policy state,
CPU and memory, tokens and cost, network denials, host) and **workspace** (one
workspace in detail, with its logs). The overview's *Backup* row shows the NAS backups' health,
and *Services* whether the UI and proxy services are up (and the proxy's code current). What's collected:

| Source | Into | What |
|---|---|---|
| `ui/exporter.py` (every 15 s) | Prometheus `aio_*` | Container up/healthy, Claude running, policy pending, keys/tokens, limits, project size; Claude scope CPU / memory / processes / OOM kills |
| Backup status (via the exporter) | Prometheus `aio_backup_*` | Health (ok / overdue / last run failed / manual only), last good backup and its size, next run, this host's total on the NAS and the share's free space |
| UI server journal | Loki `{source="journal", unit="agent-sandboxes-ui.service"}` | One logfmt line per backup run (`backup trigger=… result=… bytes=… seconds=… warnings=… pruned=…`) |
| Services (via the exporter) | Prometheus `aio_service_up`, `aio_proxy_*`, `aio_port_filter_denied_total` | Both units active; the proxy service answering, its code current, bridge up, problems; port-filter denials per workspace |
| Proxy service journal | Loki `{source="journal", unit="agent-sandboxes-proxy.service"}` | Start-up, problems, container proxy messages; one logfmt line per port-filter denial (`port-filter workspace=… decision=deny host=… port=…`), which nono's own log records as allowed |
| nono audit trail (via the exporter) | Loki `{source="nono"}`, `aio_nono_*` | Session start/end, every connection allowed or denied, with workspace; one record per token-route request, with its endpoint-policy rule and response status (nono records the two separately) |
| nono's log (`monitoring/data/nono-logs/<workspace>.log`, via the exporter) | Loki `{source="nono"}` (`via="log"`), `aio_nono_audit_overflow_total` | The proxy's connections as they happen (nono ≤ 0.81 keeps only 4096 of them for the audit trail, written at exit); nono's warnings and errors (`type="nono_log"`) |
| Claude Code OpenTelemetry | Loki `{service_name="claude-code"}`, Prometheus `claude_code_*` | API requests (tokens, cost, model), tool use and decisions, errors; prompt and response text stays redacted |
| cAdvisor (in Alloy) | Prometheus `container_*{workspace=…}` | Sandbox container CPU, memory, network |
| node exporter (in Alloy) | Prometheus `node_*` | Host CPU, memory, disk, load |
| Docker, journald | Loki `{source="docker"}`, `{source="journal"}` | `aio-*` / `mon-*` container logs; system journal |

nono records each token-route request twice: the endpoint policy's decision (with
`endpoint_policy_rule`) before forwarding, then the response (with `status`). The exporter
holds an allowed decision until its response arrives and sends one record with both,
from either the audit trail or nono's log. It matches them by target, method and path,
since concurrent requests interleave. An `upstream_connect_failed` denial takes the
waiting decision for its target, keeping the method, path and rule. A decision that
denies the request has no response and is sent as it is, and so is an allowed one whose
response hasn't come within 5 minutes. Decisions still waiting are saved in
`monitoring/data/exporter/offsets.json`, so an exporter restart doesn't lose them.

Once `monitoring/.env` exists (and unless telemetry is switched off in Settings,
`CLAUDE_TELEMETRY=0`), workspace profiles add Claude Code's telemetry settings and open
localhost:4318 (Alloy's OTLP receiver) to the sandbox, so sessions started from then on
report. Prometheus and Loki aren't published outside the compose network.

To use an external Prometheus and Grafana, choose **External** under *Where data goes*
(`MON_STACK=0`) with its remote-write and Loki URLs, set the **Dashboards URL**
(`MONITORING_URL`) to your Grafana, import `monitoring/grafana/dashboards/*.json` there
(datasource UIDs `prometheus` and `loki`), then *Save & apply*: only Alloy and the
exporter keep running here; the local containers are removed, their volumes kept.
Remote-write / Loki authentication isn't wired up yet. Default retention: 30 days / 5 GB of metrics, 14 days of logs.

After updating, a tmux server that was already running keeps its old key bindings:
`tmux -L agent-sandboxes source-file ui/tmux.conf` applies the locked-down ones.

Claude always runs in a `systemd --user` scope (`claude-<name>-<pid>`, for resource
limits and its metrics), which needs lingering (`sudo loginctl enable-linger <user>`).

**Known gaps:** every workspace's Claude shares `~/.claude` (settings, credentials,
transcripts) and `/tmp/claude-$UID`; container egress is unfiltered unless *Container
network* is *Same as Claude*; SSH host keys are
trust-on-first-use per workspace; pool secrets are unencrypted at rest (like `~/.ssh`);
telemetry's `workspace` label is set by the sandbox, so a workspace could mislabel its
own Claude metrics (nono and container data are labelled outside it); Alloy has the
Docker socket (root-equivalent, as any container monitor does); imported history lands in
that shared `~/.claude` too; upload and workspace SSH keys log in as this account (their
forced command is the boundary), and an upload key can fill the disk. Substituted tokens
(Discord, Slack) are swapped only within one WebSocket frame: a client that split a
placeholder across fragments would send it unswapped (and the request would fail), and the
server's frames pass through unread. Mail and chat messages are untrusted input to the
agent, so keep a Hermes workspace's allowlist narrow. Google grants' presets are per request:
the one-label preset checks each message, but the others let the agent read everything the
preset covers.
