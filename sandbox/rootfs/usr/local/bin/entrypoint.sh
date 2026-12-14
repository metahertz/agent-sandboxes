#!/bin/bash
# Render the gateway auth map from SANDBOX_API_KEY, then exec the given command
# (supervisord). The key is written as an EXACT nginx map match, never a regex
# and never a URL pattern, so authentication cannot be bypassed by crafting the
# request path (the audit's ?x=.js finding).
set -euo pipefail

KEY="${SANDBOX_API_KEY:-}"
AUTH_CONF=/etc/nginx/conf.d/00-auth.conf

# Keys are opaque tokens; reject anything that could break out of the quoted
# map value rather than silently mis-rendering the auth rule.
if [[ "$KEY" == *'"'* || "$KEY" == *$'\n'* || "$KEY" == *'\'* ]]; then
    echo "entrypoint: SANDBOX_API_KEY contains illegal characters (\" \\ newline)" >&2
    exit 1
fi

if [[ -n "$KEY" ]]; then
    {
        printf 'map $http_x_aio_api_key $aio_authed {\n'
        printf '    default 0;\n'
        printf '    "%s" 1;\n' "$KEY"
        printf '}\n'
    } > "$AUTH_CONF"
else
    # No key => auth disabled. Only acceptable for local dev; warn loudly.
    printf 'map $http_x_aio_api_key $aio_authed { default 1; }\n' > "$AUTH_CONF"
    echo "entrypoint: WARNING SANDBOX_API_KEY is empty - gateway auth is DISABLED" >&2
fi

nginx -t >/dev/null

# Init hook: the project sets RUN_HOOK_INIT=update-ca-certificates so the
# mounted proxy CA (browser.env) lands in the system trust store before any
# service starts. Run it as root, exactly as the upstream image does. Only a
# command named here runs; the project controls this env.
if [[ -n "${RUN_HOOK_INIT:-}" ]]; then
    echo "entrypoint: running RUN_HOOK_INIT: ${RUN_HOOK_INIT}" >&2
    if ! sh -c "${RUN_HOOK_INIT}"; then
        echo "entrypoint: RUN_HOOK_INIT failed" >&2
        [[ "${RUN_HOOKS_STRICT:-false}" == "true" ]] && exit 1
    fi
fi

# Browser egress proxy: only runs when the workspace mounts an upstream proxy.
# Local/non-VM runs browse directly, so remove its supervisor drop-in.
if [[ -z "${HTTPS_PROXY:-}${PROXY_SERVER:-}" ]]; then
    rm -f /etc/supervisor/conf.d/05-egress-proxy.conf
fi

# Optional services, gated by the same env flags the project's compose sets.
# Remove the supervisor drop-in so the program is never started this boot.
if [[ "${DISABLE_CODE_SERVER:-false}" == "true" ]]; then
    rm -f /etc/supervisor/conf.d/21-code-server.conf
    echo "entrypoint: DISABLE_CODE_SERVER=true - code-server will not start" >&2
fi
if [[ "${DISABLE_JUPYTER:-true}" != "true" ]]; then
    echo "entrypoint: DISABLE_JUPYTER=false requested, but this build ships no" \
         "Jupyter service (the project runs it disabled); ignoring" >&2
fi

exec "$@"
