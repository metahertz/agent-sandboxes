"""The key policy: no 256-bit curve keys (NIST P-256, Ed25519/X25519).

  TLS       ECDSA P-384, SHA-384 signatures, P-384 key exchange
  SSH and   RSA-4096, rsa-sha2-512 signatures (keys, host keys, certificates),
  the rest  key exchange without curve25519
  Accepted  only what we can't choose (EXCEPTIONS): passkeys, FIDO SSH keys,
            App Store Connect keys; listed by the key audit, never generated.

The shell scripts that make keys carry the same constants, each with a
comment pointing here: bin/sandbox-ui-cert, bin/install-buildhost,
buildhost/install-worker, microvm/guest/aio-config. Stdlib only.
"""
from __future__ import annotations

import base64
import re
import struct
import subprocess
from pathlib import Path

SSH_KEYGEN = ["-t", "rsa", "-b", "4096"]          # ssh-keygen: every key we make
SSH_CERT_SIGN = ["-t", "rsa-sha2-512"]            # ssh-keygen -s: certificate signatures
MIN_RSA = 4096
TLS_CURVE = "P-384"                                # openssl -pkeyopt ec_paramgen_curve:
TLS_DIGEST = "-sha384"
TLS_GROUP = "secp384r1"                            # ssl: ECDHE (TLS 1.2 and 1.3)
SSH_OPTS = [                                       # every ssh / git-over-ssh we start
    "-o", "HostKeyAlgorithms=rsa-sha2-512",
    "-o", "PubkeyAcceptedAlgorithms=rsa-sha2-512,rsa-sha2-512-cert-v01@openssh.com",
    "-o", "CASignatureAlgorithms=rsa-sha2-512",
    "-o", "KexAlgorithms=ecdh-sha2-nistp521,ecdh-sha2-nistp384,"
          "diffie-hellman-group18-sha512,diffie-hellman-group16-sha512",
]
SSH_OPTS_LINE = " ".join(SSH_OPTS)

OK_EC = {"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"}
FIDO = {"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}
EXCEPTIONS = {
    "fido": "FIDO hardware SSH keys only exist as P-256 or Ed25519",
    "passkey": "passkey authenticators make P-256 (ES256) or Ed25519 keys",
    "asc": "Apple issues App Store Connect API keys as P-256 (ES256) only",
}
PROVIDER_FIXED = {
    "github-app": "GitHub issues App keys as RSA-2048",
    "google-sa": "Google issues service-account keys as RSA-2048",
    "apple-cert": "Apple's signing certificates are RSA-2048",
    "cloudflare": "Cloudflare's edge certificate is Cloudflare's choice",
}


def ssh_key_kind(line: str) -> tuple[str, int]:
    """("rsa", bits) | ("ecdsa-sha2-nistp384", 384) | (type, 256) for a public
    key line ("type base64 [comment]", options allowed before it)."""
    fields = line.split()
    for i, f in enumerate(fields):
        if re.fullmatch(r"(ssh-|ecdsa-|sk-)[a-z0-9@.-]+", f) and i + 1 < len(fields):
            kind, b64 = f, fields[i + 1]
            break
    else:
        raise ValueError("not an ssh public key")
    if kind == "ssh-rsa":
        blob = base64.b64decode(b64)
        parts, off = [], 0
        while off < len(blob) and len(parts) < 3:
            n = struct.unpack(">I", blob[off:off + 4])[0]
            parts.append(blob[off + 4:off + 4 + n])
            off += 4 + n
        modulus = parts[2].lstrip(b"\0") if len(parts) == 3 else b""
        return "rsa", int.from_bytes(modulus, "big").bit_length()
    if kind.startswith("ecdsa-sha2-nistp"):
        return kind, int(kind.removeprefix("ecdsa-sha2-nistp"))
    return kind, 256                          # ssh-ed25519, sk-*: 256-bit curves


def ssh_key_ok(line: str) -> bool:
    kind, bits = ssh_key_kind(line)
    return (kind == "rsa" and bits >= MIN_RSA) or kind in OK_EC


def ssh_key_verdict(line: str) -> str:
    """ok | exception | weak"""
    try:
        kind, _ = ssh_key_kind(line)
    except (ValueError, struct.error, IndexError):
        return "weak"
    if ssh_key_ok(line):
        return "ok"
    return "exception" if kind in FIDO else "weak"


def ssh_key_label(line: str) -> str:
    try:
        kind, bits = ssh_key_kind(line)
    except (ValueError, struct.error, IndexError):
        return "unknown"
    return {"rsa": f"RSA-{bits}", "ssh-ed25519": "Ed25519"}.get(kind) or (
        f"ECDSA P-{bits}" if kind.startswith("ecdsa") else kind)


def refuse_weak_ssh(line: str, what: str = "That key"):
    """For keys we're handed: refuse one below the policy (FIDO keys excepted)."""
    v = ssh_key_verdict(line)
    if v == "weak":
        raise ValueError(f"{what} is {ssh_key_label(line)}: the key policy needs RSA-4096 or ECDSA P-384/P-521 "
                         "(ssh-keygen -t rsa -b 4096)")


def tls_kind(path: Path | str) -> tuple[str, int]:
    """("ec", 384) | ("rsa", 4096) | ("ed25519", 256)…, for a certificate or a key (PEM)."""
    text = Path(path).read_text(errors="replace")
    cmd = ["openssl", "x509", "-noout", "-text"] if "CERTIFICATE" in text else ["openssl", "pkey", "-noout", "-text"]
    out = subprocess.run(cmd + ["-in", str(path)], capture_output=True, text=True, timeout=15).stdout
    m = re.search(r"Public-Key: \((\d+) bit\)", out) or re.search(r"Private-Key: \((\d+) bit", out)
    bits = int(m[1]) if m else 0
    if "id-ecPublicKey" in out or "ASN1 OID" in out or "NIST CURVE" in out:
        return "ec", bits
    if "rsaEncryption" in out or "RSA Public-Key" in out or "modulus" in out.lower():
        return "rsa", bits
    if "ED25519" in out.upper():
        return "ed25519", 256
    return "unknown", bits


def tls_ok(path: Path | str) -> bool:
    try:
        kind, bits = tls_kind(path)
    except (OSError, subprocess.SubprocessError):
        return False
    return (kind == "ec" and bits >= 384) or (kind == "rsa" and bits >= MIN_RSA)


def tls_label(path: Path | str) -> str:
    try:
        kind, bits = tls_kind(path)
    except (OSError, subprocess.SubprocessError):
        return "missing"
    return {"ec": f"ECDSA P-{bits}", "rsa": f"RSA-{bits}", "ed25519": "Ed25519"}.get(kind, "unknown")
