"""Validation helpers: ext size/depth, UUID, inp_hash/out_hash format."""

from __future__ import annotations

import base64
import json
import re
from typing import Any

EXT_MAX_SIZE = 4096
EXT_MAX_DEPTH = 5
DEFAULT_MAX_PRED_LENGTH = 100

_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
def _json_depth(obj: Any, depth: int = 0) -> int:
    if depth > EXT_MAX_DEPTH:
        return depth
    if isinstance(obj, dict):
        return max((_json_depth(v, depth + 1) for v in obj.values()), default=depth + 1)
    if isinstance(obj, list):
        return max((_json_depth(x, depth + 1) for x in obj), default=depth + 1)
    return depth


def validate_ext(ext: dict[str, Any] | None) -> None:
    """Raise ValueError if ext exceeds EXT_MAX_SIZE or nesting depth EXT_MAX_DEPTH."""
    if not ext:
        return
    raw = json.dumps(ext)
    if len(raw.encode("utf-8")) > EXT_MAX_SIZE:
        raise ValueError("ect: ext exceeds max size (4096 bytes)")
    if _json_depth(ext) > EXT_MAX_DEPTH:
        raise ValueError("ect: ext exceeds max nesting depth (5)")


def valid_uuid(s: str) -> bool:
    """Return True if s is a UUID string (RFC 9562)."""
    return bool(_UUID_RE.match(s))


SHA256_B64_LEN = 43  # 32 octets, base64url without padding


def validate_hash_format(s: str) -> None:
    """Raise ValueError if s is non-empty and not an unpadded base64url SHA-256 value.

    The ECT spec (draft-nennemann-wimse-ect-01) and RFC 9449 specify
    ``base64url(SHA-256(data))`` without padding and without an algorithm
    prefix; SHA-256 is mandatory, so the value always decodes to 32 octets.
    """
    if not s:
        return
    # base64url alphabet: A-Z a-z 0-9 - _  (no padding '=')
    if len(s) != SHA256_B64_LEN or not re.fullmatch(r"[A-Za-z0-9_-]+", s):
        raise ValueError("ect: inp_hash/out_hash must be unpadded base64url SHA-256 (43 chars)")
    try:
        raw = base64.urlsafe_b64decode(s + "=")
    except Exception:
        raise ValueError("ect: inp_hash/out_hash must be unpadded base64url SHA-256 (43 chars)") from None
    if len(raw) != 32:
        raise ValueError("ect: inp_hash/out_hash must be unpadded base64url SHA-256 (43 chars)")


def validate_status(exec_status: str, out_hash: str) -> None:
    """Raise ValueError if exec_status is not a defined value, or if out_hash is
    present although the status says the task has no known output."""
    if not exec_status:
        return
    if exec_status not in ("performed", "intended", "not_performed", "unknown"):
        raise ValueError("ect: exec_status must be performed, intended, not_performed or unknown")
    if exec_status in ("intended", "unknown") and out_hash:
        raise ValueError("ect: out_hash must be absent when exec_status is intended or unknown")
