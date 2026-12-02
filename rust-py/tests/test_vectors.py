"""The committed test vectors of rust, verified through the Python binding."""

import json
from typing import Any

import pytest

import wimse_ect as ect
from conftest import VECTORS

# The generator records prior tokens (DAG parents) live at context.prior_now into a ledger
# with recorded_at = T0 (see rust/src/vectors.rs).
T0 = 1_790_000_000
AUDIENCE = "spiffe://example.org/verifier"
CASES = json.loads(VECTORS.read_text())["cases"]


def _check(case: dict[str, Any], jwks: ect.Jwks) -> str:
    ctx = case["context"]
    ledger = ect.Ledger()
    for prior in ctx["prior_tokens"]:
        ledger.verify_and_append(prior, jwks, AUDIENCE, recorded_at=T0, now=ctx["prior_now"])
    t = ctx["time"]
    when = {"now": t["now"]} if t["profile"] == "live" else {"recorded_at": t["recorded_at"]}
    try:
        ect.verify(
            case["token"],
            jwks,
            ctx["audience"],
            skew=ctx["skew"],
            max_iat_age=ctx["max_iat_age"],
            store=ledger,
            **when,
        )
    except ect.EctError as e:
        return str(e.code)
    return "valid"


def test_case_count(vectors: dict[str, Any]) -> None:
    assert len(vectors["cases"]) == 32


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_vector(case: dict[str, Any], vectors: dict[str, Any]) -> None:
    jwks = ect.Jwks.parse(vectors["jwks"])
    assert _check(case, jwks) == case["expected"]


def test_jwks_roundtrip_from_private_keys(vectors: dict[str, Any]) -> None:
    """Rebuild the public JWKS from the private test keys; vectors still verify."""
    jwks = ect.Jwks()
    for jwk in vectors["private_jwks"]["keys"]:
        signer = ect.Signer.from_jwk(jwk)
        revoked = signer.kid == "test-key-revoked"
        jwks.add_signer(signer, sub="spiffe://example.org/agent/a", revoked=revoked)
    assert jwks.to_dict() == vectors["jwks"]
    for case in CASES:
        assert _check(case, jwks) == case["expected"], case["name"]


def test_generator_matches_committed_file(vectors: dict[str, Any]) -> None:
    assert ect.generate_vectors() == vectors


def test_tokens_are_deterministic(vectors: dict[str, Any]) -> None:
    """RFC 6979: re-signing the valid_root claims with the test key gives the same token."""
    root = next(c for c in vectors["cases"] if c["name"] == "valid_root")
    _, payload = ect.decode_unverified(root["token"])
    k1 = ect.Signer.from_jwk(vectors["private_jwks"]["keys"][0])
    assert ect.issue(k1, payload) == root["token"]
