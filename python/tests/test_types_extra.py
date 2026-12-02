"""Additional tests for types module."""

import pytest

from ect import Payload


def test_payload_contains_audience():
    p = Payload(iss="", aud=["a", "b"], iat=0, exp=0, jti="", exec_act="", pred=[])
    assert p.contains_audience("a") is True
    assert p.contains_audience("c") is False

def test_payload_to_claims_optional():
    p = Payload(iss="i", aud=["a"], iat=1, exp=2, jti="j", exec_act="e", pred=[], wid="wf")
    claims = p.to_claims()
    assert claims["wid"] == "wf"
    assert "ect_ext" not in claims or not claims.get("ect_ext")


def test_payload_from_claims_aud_string():
    claims = {"iss": "i", "aud": "single", "iat": 1, "exp": 2, "jti": "j", "exec_act": "e", "pred": []}
    p = Payload.from_claims(claims)
    assert p.aud == ["single"]


def test_payload_to_claims_all_optional():
    p = Payload(
        iss="i", aud=["a"], iat=1, exp=2, jti="j", exec_act="e", pred=[],
        wid="w", inp_hash="h", out_hash="o",
        ext={"com.example.trace_id": "abc123"},
    )
    claims = p.to_claims()
    assert claims["wid"] == "w"
    assert claims["inp_hash"] == "h"
    assert claims["out_hash"] == "o"
    assert claims["ect_ext"]["com.example.trace_id"] == "abc123"


BASE = {"iss": "i", "aud": "a", "iat": 1, "exp": 2, "jti": "j", "exec_act": "e", "pred": []}


@pytest.mark.parametrize("claim", ["iss", "aud", "iat", "exp", "jti", "exec_act", "pred"])
def test_payload_from_claims_missing_required(claim):
    claims = {k: v for k, v in BASE.items() if k != claim}
    with pytest.raises(ValueError, match="missing required claims"):
        Payload.from_claims(claims)


def test_payload_from_claims_draft00_par_is_not_pred():
    claims = {k: v for k, v in BASE.items() if k != "pred"}
    claims["par"] = []
    with pytest.raises(ValueError, match="pred"):
        Payload.from_claims(claims)


@pytest.mark.parametrize(
    "claim,value",
    [("pred", "x"), ("pred", [1]), ("iat", "1"), ("iat", True), ("jti", 5), ("ect_ext", [])],
)
def test_payload_from_claims_wrong_types(claim, value):
    with pytest.raises(ValueError):
        Payload.from_claims(dict(BASE, **{claim: value}))


def test_payload_from_claims_reads_ect_ext():
    p = Payload.from_claims(dict(BASE, ect_ext={"com.example.x": 1}))
    assert p.ext == {"com.example.x": 1}
