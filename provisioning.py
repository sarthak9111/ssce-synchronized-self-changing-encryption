"""Initial secret generation and offline provisioning helpers."""
from __future__ import annotations
import base64
import os
from pathlib import Path

from key_derivation import fingerprint


def generate_secret() -> bytes:
    return os.urandom(32)


def encode_secret(secret: bytes) -> str:
    if len(secret) != 32:
        raise ValueError("A provisioning secret must be exactly 32 bytes.")
    return base64.b32encode(secret).decode("ascii")


def decode_secret(code: str) -> bytes:
    secret = base64.b32decode("".join(code.split()), casefold=True)
    if len(secret) != 32:
        raise ValueError("Invalid provisioning secret length.")
    return secret


def save_secret(path: str | Path, secret: bytes) -> None:
    """Create a new local secret file without overwriting an existing file.

    OS-level ACLs / DPAPI or a hardware-backed keystore should be used in deployment.
    """
    if len(secret) != 32:
        raise ValueError("A provisioning secret must be exactly 32 bytes.")
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("xb") as f:
        f.write(secret)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass


def load_secret(path: str | Path) -> bytes:
    secret = Path(path).read_bytes()
    if len(secret) != 32:
        raise ValueError("Local secret file must contain exactly 32 bytes.")
    return secret


def confirm_devices(secret_a: bytes, secret_b: bytes) -> bool:
    return fingerprint(secret_a) == fingerprint(secret_b)
