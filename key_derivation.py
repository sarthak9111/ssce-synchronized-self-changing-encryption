"""SSCE key derivation, period handling, and clock validation."""
from __future__ import annotations

import hashlib
import hmac
import struct
import time
from dataclasses import dataclass

APP_ID = b"SSCE research prototype v1"
ALLOWED_INTERVALS = {60, 300, 3600, 86400}

class SSCEError(Exception):
    """Base class for expected SSCE failures."""

class InvalidPeriod(SSCEError):
    pass

class ClockDriftError(SSCEError):
    pass


def period_id(epoch_seconds: int, interval_seconds: int) -> int:
    if not isinstance(epoch_seconds, int) or isinstance(epoch_seconds, bool) or epoch_seconds < 0:
        raise InvalidPeriod("Epoch time must be a non-negative integer.")
    if interval_seconds not in ALLOWED_INTERVALS:
        raise InvalidPeriod("Rotation interval must be 60, 300, 3600, or 86400 seconds.")
    return epoch_seconds // interval_seconds


def _hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA-256 (extract and expand)."""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    previous = b""
    counter = 1
    while len(out) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(previous)
        counter += 1
    return bytes(out[:length])


def derive_wrap_key(shared_secret: bytes, salt: bytes, file_id: bytes, period: int) -> bytes:
    if len(shared_secret) < 32:
        raise ValueError("Shared secret must contain at least 256 bits.")
    if len(salt) != 32:
        raise ValueError("Envelope salt must be 32 bytes.")
    if len(file_id) != 16:
        raise ValueError("File identifier must be 16 bytes.")
    if not isinstance(period, int) or isinstance(period, bool) or not 0 <= period <= 0xFFFFFFFFFFFFFFFF:
        raise InvalidPeriod("Period identifier is outside the supported range.")
    info = b"SSCE/v1/KEK/AES-256-GCM\x00" + APP_ID + b"\x00" + file_id + struct.pack(">Q", period)
    return _hkdf_sha256(shared_secret, salt, info)


def fingerprint(shared_secret: bytes) -> str:
    """Short confirmation code; does not reveal the secret itself."""
    return hashlib.sha256(b"SSCE/v1/device-confirmation\x00" + shared_secret).hexdigest()[:24].upper()


@dataclass
class ClockGuard:
    """Detects implausible wall-clock jumps relative to monotonic time."""
    tolerance_seconds: float = 5.0
    last_wall: float | None = None
    last_monotonic: float | None = None

    def check(self, wall: float | None = None, monotonic: float | None = None) -> None:
        wall = time.time() if wall is None else wall
        monotonic = time.monotonic() if monotonic is None else monotonic
        if self.last_wall is not None and self.last_monotonic is not None:
            wall_delta = wall - self.last_wall
            mono_delta = monotonic - self.last_monotonic
            if abs(wall_delta - mono_delta) > self.tolerance_seconds:
                raise ClockDriftError("System clock changed unexpectedly. Check device time and retry.")
        self.last_wall, self.last_monotonic = wall, monotonic


def within_grace(epoch_seconds: int, interval_seconds: int, grace_seconds: int) -> bool:
    if grace_seconds < 0 or grace_seconds >= interval_seconds // 2:
        raise ValueError("Grace must be non-negative and less than half the rotation interval.")
    offset = epoch_seconds % interval_seconds
    return offset < grace_seconds or offset >= interval_seconds - grace_seconds
