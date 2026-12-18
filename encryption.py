"""Authenticated envelope encryption using AES-256-GCM.

Envelope layout: magic | canonical JSON header length | JSON header | wrapped DEK | ciphertext+tag.
The plaintext is never returned or written until both GCM tags verify.
"""
from __future__ import annotations

import json
import os
import struct
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from key_derivation import derive_wrap_key

MAGIC = b"SSCE1\x00"
HEADER_LIMIT = 16_384

class EnvelopeError(Exception):
    pass


def _aad(header: bytes) -> bytes:
    return MAGIC + header


def encrypt_bytes(plaintext: bytes, shared_secret: bytes, period: int, *, file_id: bytes | None = None) -> bytes:
    file_id = os.urandom(16) if file_id is None else file_id
    salt = os.urandom(32)
    dek = AESGCM.generate_key(bit_length=256)
    nonce_data, nonce_wrap = os.urandom(12), os.urandom(12)
    header_obj = {"v": 1, "suite": "AES-256-GCM", "kdf": "HKDF-SHA-256", "salt": salt.hex(),
                  "file_id": file_id.hex(), "period": period, "nonce_data": nonce_data.hex(),
                  "nonce_wrap": nonce_wrap.hex(), "plaintext_length": len(plaintext)}
    header = json.dumps(header_obj, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(header) > HEADER_LIMIT:
        raise EnvelopeError("Envelope header too large.")
    aad = _aad(header)
    encrypted_data = AESGCM(dek).encrypt(nonce_data, plaintext, aad)
    kek = derive_wrap_key(shared_secret, salt, file_id, period)
    wrapped_dek = AESGCM(kek).encrypt(nonce_wrap, dek, aad)
    return MAGIC + struct.pack(">I", len(header)) + header + wrapped_dek + encrypted_data


def decrypt_bytes(envelope: bytes, shared_secret: bytes, *, allowed_periods: set[int] | None = None) -> bytes:
    try:
        if len(envelope) < len(MAGIC) + 4 or not envelope.startswith(MAGIC):
            raise EnvelopeError("Not a supported SSCE envelope.")
        n = struct.unpack(">I", envelope[len(MAGIC):len(MAGIC)+4])[0]
        start = len(MAGIC) + 4
        if not 2 <= n <= HEADER_LIMIT or start + n + 48 + 16 > len(envelope):
            raise EnvelopeError("Malformed or truncated envelope.")
        header = envelope[start:start+n]
        obj = json.loads(header.decode("ascii"))
        required = {"v", "suite", "kdf", "salt", "file_id", "period", "nonce_data", "nonce_wrap", "plaintext_length"}
        if set(obj) != required or obj["v"] != 1 or obj["suite"] != "AES-256-GCM" or obj["kdf"] != "HKDF-SHA-256":
            raise EnvelopeError("Unsupported or malformed envelope metadata.")
        if not isinstance(obj["period"], int) or isinstance(obj["period"], bool) or obj["period"] < 0:
            raise EnvelopeError("Invalid period identifier.")
        if allowed_periods is not None and obj["period"] not in allowed_periods:
            raise EnvelopeError("Envelope period is outside the configured acceptance window.")
        salt, file_id = bytes.fromhex(obj["salt"]), bytes.fromhex(obj["file_id"])
        nonce_data, nonce_wrap = bytes.fromhex(obj["nonce_data"]), bytes.fromhex(obj["nonce_wrap"])
        if len(salt) != 32 or len(file_id) != 16 or len(nonce_data) != 12 or len(nonce_wrap) != 12:
            raise EnvelopeError("Invalid cryptographic field length.")
        aad = _aad(header)
        pos = start + n
        dek = AESGCM(derive_wrap_key(shared_secret, salt, file_id, obj["period"])).decrypt(nonce_wrap, envelope[pos:pos+48], aad)
        if len(dek) != 32:
            raise EnvelopeError("Invalid encrypted data key.")
        plaintext = AESGCM(dek).decrypt(nonce_data, envelope[pos+48:], aad)
        if len(plaintext) != obj["plaintext_length"]:
            raise EnvelopeError("Plaintext length does not match authenticated metadata.")
        return plaintext
    except InvalidTag as exc:
        raise EnvelopeError("Authentication failed: wrong secret or modified envelope.") from exc
    except (ValueError, KeyError, TypeError, UnicodeError, json.JSONDecodeError, struct.error) as exc:
        if isinstance(exc, EnvelopeError):
            raise
        raise EnvelopeError("Malformed envelope or invalid cryptographic metadata.") from exc


def encrypt_file(source: str | Path, destination: str | Path, shared_secret: bytes, period: int) -> None:
    source, destination = Path(source), Path(destination)
    payload = encrypt_bytes(source.read_bytes(), shared_secret, period)
    _atomic_write(destination, payload)


def decrypt_file(source: str | Path, destination: str | Path, shared_secret: bytes, *, allowed_periods: set[int] | None = None) -> None:
    source, destination = Path(source), Path(destination)
    # Read, authenticate fully, then atomically publish plaintext.
    payload = decrypt_bytes(source.read_bytes(), shared_secret, allowed_periods=allowed_periods)
    _atomic_write(destination, payload)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    except Exception:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise
