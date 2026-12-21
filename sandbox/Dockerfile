# syntax=docker/dockerfile:1.9
#
# Clean-room, fully buildable replacement for ghcr.io/agent-infra/sandbox,
# scoped to what agent-sandboxes consumes. Every external component is pinned
# in /sandbox.lock and verified by SHA-256.
#
# Build via bin/build-sandbox (passes the pinned build args and emits an SBOM +
# provenance attestation). Do not `docker build` by hand without the pinned
# args, or the base digest and component hashes will not be enforced.
#
# Stages:
#   base       - pinned OS, signed-archive apt packages (incl. Chrome runtime
#                deps), the `gem` user, gateway
#   chrome     - source image for the pinned Chrome-for-Testing binary
#   node       - verified Node.js runtime
#   browsermcp - npm ci of the OSS browser MCP server
#   (phase 2)  - sandbox_* MCP server
#   (phase 3)  - desktop (VNC) + code-server
#   final      - assembled runtime

ARG BASE_IMAGE=ubuntu@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb
ARG CHROME_PUPPETEER_IMAGE=ghcr.io/puppeteer/puppeteer@sha256:6a74444753c00dd2420b241d13d653fff9762b31033d6f7f3eb94fc059fb55ca
ARG CODE_SERVER_IMAGE=codercom/code-server@sha256:7d9dc40e24bc3629179e3faf6902b3878b2947897e1c0ffa57e4f9b4fe201ceb

# ---------------------------------------------------------------------------
# base: pinned OS + packages from the GPG-signed Ubuntu archive
# ---------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS base

SHELL ["/bin/bash", "-euo", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8 TZ=Etc/UTC

# Only signed-archive packages here; each resolves in the SBOM to the Ubuntu
# jammy signed index. No third-party apt repos are ever added. The X/font/nss
# libraries are Chrome-for-Testing's runtime dependencies. (The desktop +
# terminal stack is installed in the final stage, the only one needing it, so
# node/browsermcp/server stay independent of it and build-cache cleanly.)
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update \
 && apt-get install -y --no-install-recommends \
        ca-certificates tini nginx supervisor curl xz-utils tzdata gettext-base \
        python3 python3-venv python3-pip \
        libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
        libxkbcommon0 libxcomposite1 libxdamage1 libxfixes3 libxrandr2 libgbm1 \
        libxshmfence1 libasound2 libpangocairo-1.0-0 libpango-1.0-0 libcairo2 \
        libatspi2.0-0 libx11-6 libxcb1 libxext6 libxi6 libxtst6 libglib2.0-0 \
        libnss3-tools fonts-liberation fonts-noto-color-emoji \
 && rm -rf /var/lib/apt/lists/* \
 # Fix AIO's Etc/UTC->Asia/Shanghai zoneinfo defect from the audit.
 && ln -sf /usr/share/zoneinfo/UTC /etc/localtime \
 && echo "Etc/UTC" > /etc/timezone

# Drop-in identity: same user, home and workspace the project's compose and
# WORKSPACE env expect, so this image slots in.
ARG SANDBOX_USER=gem
ARG SANDBOX_UID=1000
RUN useradd --create-home --uid ${SANDBOX_UID} --shell /bin/bash ${SANDBOX_USER} \
 && mkdir -p /home/${SANDBOX_USER}/workspace \
 && chown -R ${SANDBOX_USER}:${SANDBOX_USER} /home/${SANDBOX_USER}

# The runtime config (rootfs/: gateway, supervisor, readiness doc, chrome
# launch wrapper) is copied in the final stage only - the intermediate build
# stages (node/browsermcp/server) do not need it, so editing it does not bust
# their cache.

ENV WORKSPACE=/home/${SANDBOX_USER}/workspace \
    SANDBOX_API_KEY="" \
    DISABLE_JUPYTER=true \
    DISABLE_CODE_SERVER=false \
    SANDBOX_PORT=8080

EXPOSE 8080

# ---------------------------------------------------------------------------
# chrome: source for the pinned Chrome-for-Testing build (see sandbox.lock).
# ---------------------------------------------------------------------------
FROM ${CHROME_PUPPETEER_IMAGE} AS chrome

# ---------------------------------------------------------------------------
# codeserver: source for the pinned code-server build (the UI's VS Code tab).
# The official coder/code-server image, pinned by digest in sandbox.lock. It
# bundles its own Node runtime, so nothing else is needed from it.
# ---------------------------------------------------------------------------
FROM ${CODE_SERVER_IMAGE} AS codeserver

# ---------------------------------------------------------------------------
# node: verified Node.js runtime (official nodejs.org tarball + SHA-256)
# ---------------------------------------------------------------------------
FROM base AS node
ARG NODE_URL_amd64
ARG NODE_SHA256_amd64
RUN curl -fSL --proto '=https' --tlsv1.2 "${NODE_URL_amd64}" -o /tmp/node.tar.xz \
 && echo "${NODE_SHA256_amd64}  /tmp/node.tar.xz" | sha256sum -c - \
 && mkdir -p /opt/node \
 && tar -xJf /tmp/node.tar.xz -C /opt/node --strip-components=1 \
 && rm /tmp/node.tar.xz

# ---------------------------------------------------------------------------
# browsermcp: reproducible install of the OSS browser MCP server (npm ci)
# ---------------------------------------------------------------------------
FROM node AS browsermcp
ENV PATH=/opt/node/bin:${PATH}
WORKDIR /opt/browser-mcp
COPY browser-mcp/package.json browser-mcp/package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund

# ---------------------------------------------------------------------------
# server: our clean-room MCP aggregator (sandbox_* tools + browser forwarding),
# installed into a venv from hash-pinned wheels (pip --require-hashes).
# ---------------------------------------------------------------------------
FROM base AS server
RUN python3 -m venv /opt/sandbox-venv
COPY server/requirements.txt /tmp/requirements.txt
RUN /opt/sandbox-venv/bin/pip install --no-cache-dir --require-hashes --only-binary=:all: \
        -r /tmp/requirements.txt \
 && /opt/sandbox-venv/bin/python -m ipykernel install --sys-prefix --name python3
COPY server/sandbox_mcp /opt/sandbox-server/sandbox_mcp

# ---------------------------------------------------------------------------
# final: assembled runtime
# ---------------------------------------------------------------------------
FROM base AS final
ARG CHROME_SHA256_amd64
ARG CHROME_FOR_TESTING_VERSION
ARG CODE_SERVER_VERSION

# Link the published GHCR package to this repository. GHCR uses this label to
# associate the image with the repo on first publish, so the package inherits
# the repo's Actions access (GITHUB_TOKEN can create/write it) instead of
# landing unlinked - the "exists but not writable by this repo" trap.
LABEL org.opencontainers.image.source=https://github.com/metahertz/agent-sandboxes

# The git revision and release version this image was built from, so the web UI
# can show what changed between a deployed build and a newer one (Settings ->
# Sandbox image updates). Set by bin/build-sandbox and CI; empty for an ad-hoc
# local build (release notes then degrade to the GitHub release body only).
ARG IMAGE_REVISION=
ARG IMAGE_VERSION=
LABEL org.opencontainers.image.revision=$IMAGE_REVISION \
      org.opencontainers.image.version=$IMAGE_VERSION

# Desktop + terminal stack for the UI's browser/VS Code/shell tabs. Signed
# archive only, same trust path as the base packages. novnc's full client is
# vnc.html; the project requests /vnc/index.html, so alias it.
# dmz-cursor-theme ships an X cursor theme (and, as the only one installed,
# becomes the default via update-alternatives -> /usr/share/icons/default). With
# no theme at all, Chrome's Ozone/X11 backend can't load left_ptr and draws a
# corrupt square for the pointer in the noVNC view; this gives it a real cursor.
RUN --mount=type=cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,target=/var/lib/apt/lists,sharing=locked \
    apt-get update \
 && apt-get install -y --no-install-recommends \
        xvfb x11vnc openbox novnc websockify ttyd \
        dmz-cursor-theme \
 && rm -rf /var/lib/apt/lists/* \
 && ln -sf /usr/share/novnc/vnc.html /usr/share/novnc/index.html

COPY --from=node       /opt/node        /opt/node
# Trim the Node runtime to just the interpreter. browser-mcp is launched with
# `/opt/node/bin/node ...` directly (see supervisor) and code-server carries its
# own node under /usr/lib/code-server, so nothing at runtime invokes npm / npx /
# corepack - they exist only for the build-time `npm ci` in the browsermcp stage.
# Dropping npm's bundle removes its vendored CLI toolchain (npm's own tar 6.2.1,
# minimatch 9.0.5, glob 10.4.5 and node-gyp's/cacache's tar 7.4.3), which is the
# sole source of the fixable-High CVEs in our own tree. Real hardening, not an
# ignore: it both passes the grype gate and shrinks the attack surface.
RUN rm -rf /opt/node/lib/node_modules/npm \
           /opt/node/lib/node_modules/corepack \
           /opt/node/bin/npm /opt/node/bin/npx /opt/node/bin/corepack
COPY --from=browsermcp /opt/browser-mcp /opt/browser-mcp
COPY --from=server     /opt/sandbox-venv   /opt/sandbox-venv
COPY --from=server     /opt/sandbox-server /opt/sandbox-server
COPY --from=chrome     /home/pptruser/.cache/puppeteer/chrome/linux-131.0.6778.204/chrome-linux64 /opt/chrome/chrome-linux64
COPY --from=codeserver /usr/lib/code-server /usr/lib/code-server
COPY --from=codeserver /usr/bin/code-server /usr/bin/code-server

# Runtime config. nginx.conf is rendered at start by entrypoint.sh, which bakes
# the key into an exact-match map so auth cannot be bypassed by a URL suffix
# (the audit's ?x=.js finding).
COPY rootfs/ /
RUN mkdir -p /var/log/sandbox /run/sandbox \
 && chown -R gem:gem /var/log/sandbox /run/sandbox \
 && rm -f /etc/nginx/sites-enabled/default \
 && chmod +x /usr/local/bin/entrypoint.sh /usr/local/bin/egress-proxy /opt/chrome/launch \
 # Chrome-for-Testing reads managed policies from /etc/opt/chrome_for_testing/
 # policies/managed, but the project mounts the proxy-CA policy to
 # /etc/chromium/policies/managed (upstream's path). Symlink so CfT picks it up
 # and trusts nono's TLS-intercept CA via the CACertificates policy.
 && mkdir -p /etc/chromium/policies/managed /etc/opt/chrome_for_testing/policies \
 && ln -sfn /etc/chromium/policies/managed /etc/opt/chrome_for_testing/policies/managed

# Prove the browser binary is exactly the pinned Chrome-for-Testing build
# (byte-identical to Google's published linux64 build for this version).
RUN echo "${CHROME_SHA256_amd64}  /opt/chrome/chrome-linux64/chrome" | sha256sum -c - \
 && /opt/chrome/chrome-linux64/chrome --version | grep -q "${CHROME_FOR_TESTING_VERSION}" \
 && install -d -o gem -g gem /home/gem/workspace/.sandbox/browser \
 # Prove code-server is the pinned version, and pre-make its state dirs so it
 # starts cleanly as gem.
 && /usr/bin/code-server --version | grep -q "${CODE_SERVER_VERSION}" \
 && install -d -o gem -g gem \
        /home/gem/.config/code-server \
        /home/gem/.local/share/code-server \
 # Headful Chrome: Chrome-for-Testing (a non-official build) spawns
 # chrome_crashpad_handler with no --database when run as a non-root user,
 # the handler then dies and the resulting socket reset trips a SIGTRAP in the
 # browser process. Wrap the handler so it always gets a writable database dir
 # when Chrome omits one. The real handler's bytes are preserved (renamed);
 # the verified main chrome binary is untouched.
 && mv /opt/chrome/chrome-linux64/chrome_crashpad_handler \
       /opt/chrome/chrome-linux64/chrome_crashpad_handler.real \
 && printf '%s\n' \
        '#!/bin/sh' \
        'for a in "$@"; do case "$a" in --database=*) exec /opt/chrome/chrome-linux64/chrome_crashpad_handler.real "$@";; esac; done' \
        'exec /opt/chrome/chrome-linux64/chrome_crashpad_handler.real --database="${HOME:-/tmp}/.cache/chrome-crashpad" "$@"' \
        > /opt/chrome/chrome-linux64/chrome_crashpad_handler \
 && chmod +x /opt/chrome/chrome-linux64/chrome_crashpad_handler \
 && install -d -o gem -g gem /home/gem/.cache/chrome-crashpad

ENV PATH=/opt/node/bin:${PATH}

HEALTHCHECK --interval=10s --timeout=3s --start-period=10s --retries=6 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/entrypoint.sh"]
CMD ["supervisord", "-c", "/etc/supervisor/supervisord.conf"]
