#!/bin/bash
# gen-sbom.sh IMAGE_REF OUTDIR
# Produce the provenance evidence for a built sandbox image:
#   - SPDX + CycloneDX SBOMs (syft)
#   - a vulnerability scan (grype)
# syft/grype run as the pinned containers from /sandbox.lock, against the local
# docker daemon, so no host install is needed. Exits non-zero if grype finds a
# fixable high/critical, so CI gates on it.
set -euo pipefail

IMAGE="${1:?usage: gen-sbom.sh IMAGE_REF OUTDIR}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
# shellcheck disable=SC1091
source <(grep -E '^(SYFT_IMAGE|GRYPE_IMAGE)=' "$ROOT/sandbox.lock")
mkdir -p "${2:?missing OUTDIR}"
OUT="$(cd "$2" && pwd)"   # docker -v needs an absolute host path

# Disable the tools' own update probes (their version host is not always
# allowlisted); SBOM generation does not need them.
run() { docker run --rm \
        -e SYFT_CHECK_FOR_APP_UPDATE=false \
        -e GRYPE_CHECK_FOR_APP_UPDATE=false \
        -v /var/run/docker.sock:/var/run/docker.sock \
        -v "$OUT:/out" "$@"; }

echo "== syft SBOM (SPDX + CycloneDX) for $IMAGE ==" >&2
run "$SYFT_IMAGE"  "$IMAGE" -o spdx-json=/out/sbom.spdx.json \
                             -o cyclonedx-json=/out/sbom.cdx.json \
                             -o table=/out/sbom.txt

echo "== grype vulnerability scan ==" >&2
# .grype.yaml (next to this script's sandbox/) scopes out the vendored
# code-server blob and documents accepted/false-positive findings; our own
# components stay gated. Mounted read-only and passed with --config.
set +e
run -v "$ROOT/sandbox/.grype.yaml:/grype.yaml:ro" \
        "$GRYPE_IMAGE" "$IMAGE" --config /grype.yaml --only-fixed --fail-on high \
        -o table >"$OUT/grype.txt" 2>"$OUT/grype.err"
rc=$?
set -e
cat "$OUT/grype.txt"

pkgs=$(grep -c '' "$OUT/sbom.txt" 2>/dev/null || echo "?")
echo "SBOM written to $OUT (packages listed: $pkgs)" >&2

# A missing vuln DB means grype could not run (offline/allowlist), not that the
# image is clean. Surface it as a skip locally; CI (DB host reachable) gates for real.
if grep -q "vulnerability database is invalid\|no such host\|not in the allowlist" "$OUT/grype.err"; then
    echo "grype: SKIPPED - vulnerability DB unreachable in this environment" >&2
    echo "       (CI with toolbox-data.anchore.io allowlisted enforces --fail-on high)" >&2
    exit 0
fi
echo "grype exit=$rc (nonzero = fixable high/critical found)" >&2
exit "$rc"
