"""WIMSE Execution Context Tokens (draft-nennemann-wimse-ect), backed by the Rust crate `wimse-ect`.

Everything security-relevant (signing, verification, DAG rules, hash chain) runs in Rust;
this package re-exports the native module and adds small pure-Python conveniences.

Claim names follow draft -01 (`pred`, `ect_ext`, `typ: exec+jwt`; the -00 `typ`
`wimse-exec+jwt` is still accepted on verification).
"""

from __future__ import annotations

import base64
import json
import threading
import time
from typing import Any

from ._wimse_ect import (
    CRATE_VERSION,
    EXT_MAX_BYTES,
    EXT_MAX_DEPTH,
    HEADER,
    LEDGER_GENESIS,
    MEDIA_TYPE,
    TYP,
    TYP_LEGACY,
    EctError,
    Jwks,
    Ledger,
    Signer,
    dag_validate,
    derived_id,
    generate_vectors,
    hash_b64,
    issue,
    issue_unchecked,
    new_claims,
    new_id,
    trust_domain,
    validate_claims,
    verify,
)

__all__ = [
    "CRATE_VERSION",
    "EXT_MAX_BYTES",
    "EXT_MAX_DEPTH",
    "HEADER",
    "LEDGER_GENESIS",
    "MEDIA_TYPE",
    "TYP",
    "TYP_LEGACY",
    "EctError",
    "JtiCache",
    "Jwks",
    "Ledger",
    "Signer",
    "dag_validate",
    "decode_unverified",
    "derived_id",
    "generate_key",
    "generate_vectors",
    "hash_b64",
    "issue",
    "issue_unchecked",
    "new_claims",
    "new_id",
    "trust_domain",
    "validate_claims",
    "verify",
]


def generate_key(kid: str) -> Signer:
    """A fresh random ES256 signing key with `kid`."""
    return Signer.generate(kid)


def _b64json(part: str) -> dict[str, Any]:
    raw = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))
    value = json.loads(raw)
    if isinstance(value, dict):
        return value
    raise ValueError("JWS part is not a JSON object")


def decode_unverified(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Header and payload of a compact JWS WITHOUT verifying anything. For display and routing only."""
    parts = token.strip().split(".")
    if len(parts) != 3:
        raise ValueError("expected three dot-separated parts")
    return _b64json(parts[0]), _b64json(parts[1])


class JtiCache:
    """In-memory replay cache usable as the `jti_seen` hook of `verify` / `Ledger.verify_and_append`.

    Calling it returns True if the `jti` was seen within `ttl` seconds and records it otherwise.
    Single-process only; for several verifier instances back the same contract with a shared store
    (Redis, a database) that records each verified `jti` with a TTL.
    """

    def __init__(self, ttl: int = 900) -> None:
        self._ttl = ttl
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def __call__(self, jti: str) -> bool:
        now = time.monotonic()
        with self._lock:
            expired = [k for k, t in self._seen.items() if now - t > self._ttl]
            for k in expired:
                del self._seen[k]
            if jti in self._seen:
                return True
            self._seen[jti] = now
            return False

    def __len__(self) -> int:
        return len(self._seen)
