#!/usr/bin/env python3
"""Adapter for the Python binding of the Rust crate (rust-py, package wimse_ect).

  python_binding.py verify < cases.json   # vector-file shape in, {"name": "code"} out
  python_binding.py sign   < items.json   # {"private_jwks", "items"} in, {"name": "token"} out

Needs `wimse_ect` installed in the running interpreter (run.sh builds it).
"""

from __future__ import annotations

import json
import sys
from typing import Any

import wimse_ect as ect


def verify(req: dict[str, Any]) -> dict[str, str]:
    jwks = ect.Jwks.parse(req["jwks"])
    out: dict[str, str] = {}
    for case in req["cases"]:
        ctx = case["context"]
        skew, max_age = ctx.get("skew", 30), ctx.get("max_iat_age", 900)
        ledger = ect.Ledger()
        priors = ctx.get("prior_tokens", [])
        # Optional per-token recording times (archival verification of a ledger).
        times = ctx.get("prior_recorded_at") or [ctx["prior_now"]] * len(priors)
        if len(times) != len(priors):
            raise ValueError(f"case {case['name']}: prior_recorded_at length mismatch")
        for prior, prior_now in zip(priors, times):
            ledger.verify_and_append(
                prior,
                jwks,
                ctx["audience"],
                recorded_at=prior_now,
                now=prior_now,
                skew=skew,
                max_iat_age=max_age,
            )
        t = ctx["time"]
        when = (
            {"recorded_at": t["recorded_at"]} if t["profile"] == "archival" else {"now": t["now"]}
        )
        try:
            ect.verify(
                case["token"],
                jwks,
                ctx["audience"],
                skew=skew,
                max_iat_age=max_age,
                store=ledger,
                **when,
            )
            out[case["name"]] = "valid"
        except ect.EctError as e:
            out[case["name"]] = str(e.code)
    return out


def sign(req: dict[str, Any]) -> dict[str, str]:
    signers = {k["kid"]: ect.Signer.from_jwk(k) for k in req["private_jwks"]["keys"]}
    return {item["name"]: ect.issue(signers[item["kid"]], item["claims"]) for item in req["items"]}


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) == 2 else ""
    if mode not in ("verify", "sign"):
        sys.exit("usage: python_binding.py verify|sign < input.json")
    req = json.load(sys.stdin)
    json.dump(verify(req) if mode == "verify" else sign(req), sys.stdout, indent=1, sort_keys=True)
    print()


if __name__ == "__main__":
    main()
