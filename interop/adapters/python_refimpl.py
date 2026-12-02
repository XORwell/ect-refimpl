#!/usr/bin/env python3
"""Adapter for the Python refimpl (python) used by interop/run.sh.

  python_refimpl.py verify < cases.json   # vector-file shape in, {"name": "code"} out
  python_refimpl.py sign   < items.json   # {"private_jwks", "items"} in, {"name": "token"} out

Error messages of the refimpl are mapped to the error codes of the shared vectors.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "python"))

import ect
import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from ect.dag import DAGConfig
from jwt.algorithms import ECAlgorithm

# (substring of the refimpl's error message, code); first match wins.
CODES = [
    ("invalid typ", "bad_typ"),
    ("prohibited algorithm", "alg_not_allowed"),
    ("algorithm", "alg_not_allowed"),
    ("unknown key identifier", "unknown_kid"),
    ("missing kid", "malformed"),
    ("invalid signature", "bad_signature"),
    ("revoked", "key_revoked"),
    ("workload identity", "issuer_mismatch"),
    ("WIT subject", "issuer_mismatch"),
    ("audience", "wrong_audience"),
    ("expired", "expired"),
    ("iat too far", "iat_too_old"),
    ("iat in the future", "iat_in_future"),
    ("already exists", "duplicate_jti"),
    ("predecessor task not found", "unknown_parent"),
    ("not earlier than current", "parent_in_future"),
    ("another workflow", "workflow_mismatch"),
    ("circular dependency", "cycle"),
    ("missing required claims", "bad_claim"),
    ("must be", "bad_claim"),
    ("exceeds max", "bad_claim"),
    ("SHA-256", "bad_claim"),
    ("verify failed", "malformed"),
    ("parse failed", "malformed"),
]


def code(err: Exception) -> str:
    msg = str(err)
    for needle, c in CODES:
        if needle in msg:
            return c
    return f"error: {type(err).__name__}: {msg}"


def _keys(jwks: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {k["kid"]: k for k in jwks["keys"]}


def _opts(keys: dict[str, dict[str, Any]], audience: str, now: int, ctx: dict[str, Any], store):
    pubs = {
        kid: ECAlgorithm.from_jwk(json.dumps({x: k[x] for x in ("kty", "crv", "x", "y")}))
        for kid, k in keys.items()
    }
    skew = ctx.get("skew", 30)
    return ect.VerifyOptions(
        verifier_id=audience,
        resolve_key=pubs.get,
        resolve_subject=lambda kid: keys.get(kid, {}).get("sub"),
        is_revoked=lambda kid: bool(keys.get(kid, {}).get("revoked")),
        store=store,
        dag=DAGConfig(clock_skew_tolerance=skew),
        now=now,
        iat_max_age_sec=ctx.get("max_iat_age", 900),
        iat_max_future_sec=skew,
        validate_uuids=True,
    )


def _priors(name: str, ctx: dict[str, Any]) -> list[tuple[str, int]]:
    """Prior tokens with the time to verify each at: its own recording time if the
    context has ``prior_recorded_at`` (archival verification of a ledger), else
    ``prior_now`` for all of them."""
    priors = ctx.get("prior_tokens", [])
    times = ctx.get("prior_recorded_at")
    if times is None:
        return [(p, ctx["prior_now"]) for p in priors]
    if len(times) != len(priors):
        raise ValueError(f"case {name}: {len(times)} prior_recorded_at for {len(priors)} prior tokens")
    return list(zip(priors, times))


def verify(req: dict[str, Any]) -> dict[str, str]:
    keys = _keys(req["jwks"])
    out: dict[str, str] = {}
    for case in req["cases"]:
        ctx = case["context"]
        store = ect.MemoryLedger()
        for prior, prior_now in _priors(case["name"], ctx):
            parsed = ect.verify(prior, _opts(keys, ctx["audience"], prior_now, ctx, store))
            store.append(prior, parsed.payload)
        t = ctx["time"]
        # Live time profile only; an archival case is checked live at its recording time.
        now = t["recorded_at"] if t["profile"] == "archival" else t["now"]
        try:
            ect.verify(case["token"], _opts(keys, ctx["audience"], now, ctx, store))
            out[case["name"]] = "valid"
        except (ValueError, jwt.PyJWTError) as e:
            out[case["name"]] = code(e)
    return out


def _private_key(jwk: dict[str, Any]) -> ec.EllipticCurvePrivateKey:
    d = base64.urlsafe_b64decode(jwk["d"] + "=" * (-len(jwk["d"]) % 4))
    return ec.derive_private_key(int.from_bytes(d, "big"), ec.SECP256R1())


def sign(req: dict[str, Any]) -> dict[str, str]:
    keys = {k["kid"]: _private_key(k) for k in req["private_jwks"]["keys"]}
    out: dict[str, str] = {}
    for item in req["items"]:
        c = item["claims"]
        payload = ect.Payload(
            iss=c["iss"],
            aud=c["aud"] if isinstance(c["aud"], list) else [c["aud"]],
            iat=c["iat"],
            exp=c["exp"],
            jti=c["jti"],
            exec_act=c["exec_act"],
            pred=c["pred"],
            wid=c.get("wid", ""),
            inp_hash=c.get("inp_hash", ""),
            out_hash=c.get("out_hash", ""),
            ext=c.get("ect_ext", {}),
        )
        out[item["name"]] = ect.create(
            payload, keys[item["kid"]], ect.CreateOptions(key_id=item["kid"], validate_uuids=True)
        )
    return out


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode not in ("verify", "sign"):
        sys.exit("usage: python_refimpl.py verify|sign < input.json")
    req = json.load(sys.stdin)
    json.dump(verify(req) if mode == "verify" else sign(req), sys.stdout, indent=1, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
