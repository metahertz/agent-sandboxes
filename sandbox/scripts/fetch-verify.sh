#!/bin/bash
# fetch-verify.sh URL SHA256 DEST
# Download a pinned URL and refuse it unless it matches the expected SHA-256.
# Used inside the Docker build stages (phases 1-3) so every externally fetched
# binary has verified provenance recorded in /sandbox.lock.
set -euo pipefail

url="${1:?usage: fetch-verify.sh URL SHA256 DEST}"
want="${2:?missing expected sha256}"
dest="${3:?missing destination path}"

echo "fetch: $url" >&2
curl --fail --location --proto '=https' --tlsv1.2 --silent --show-error \
     --retry 3 --retry-delay 2 --output "$dest" "$url"

got="$(sha256sum "$dest" | awk '{print $1}')"
if [[ "$got" != "$want" ]]; then
    echo "fetch-verify: SHA-256 MISMATCH for $url" >&2
    echo "  expected $want" >&2
    echo "  got      $got" >&2
    rm -f "$dest"
    exit 1
fi
echo "verified: $dest ($got)" >&2
