from typing import Any

import pytest

import wimse_ect as ect

ISS = "spiffe://example.org/agent/a"
AUD = "spiffe://example.org/verifier"
NOW = 1_800_000_000


@pytest.fixture
def setup() -> tuple[ect.Signer, ect.Jwks]:
    signer = ect.generate_key("k1")
    jwks = ect.Jwks()
    jwks.add_signer(signer, sub=ISS)
    return signer, jwks


def _claims(name: str, iat: int = NOW, pred: list[str] | None = None) -> dict[str, Any]:
    c = ect.new_claims(ISS, AUD, f"task_{name}", now=iat, ttl=600)
    c["jti"] = ect.derived_id("6ba7b811-9dad-11d1-80b4-00c04fd430c8", name)
    c["wid"] = ect.derived_id("6ba7b811-9dad-11d1-80b4-00c04fd430c8", "wf")
    c["pred"] = pred or []
    return c


def test_constants() -> None:
    assert ect.TYP == "exec+jwt"
    assert ect.TYP_LEGACY == "wimse-exec+jwt"
    assert ect.MEDIA_TYPE == "application/exec+jwt"
    assert ect.HEADER == "Execution-Context"
    assert len(ect.LEDGER_GENESIS) == 64


def test_keys(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    pub = signer.public_jwk()
    assert pub["kty"] == "EC" and pub["crv"] == "P-256" and "d" not in pub
    again = ect.Signer.from_jwk(signer.private_jwk())
    assert again.public_jwk() == pub
    assert "k1" in jwks and len(jwks) == 1
    other = ect.Jwks.parse({"keys": [dict(pub, sub=ISS)]})
    assert other.to_dict() == jwks.to_dict()
    assert signer.private_jwk()["d"] not in repr(signer)
    with pytest.raises(ect.EctError) as e:
        ect.Jwks.parse({"keys": [{"kty": "RSA", "kid": "x"}]})
    assert e.value.code == "key"


def test_issue_verify_roundtrip(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    c = _claims("root")
    c["inp_hash"] = ect.hash_b64(b"input")
    c["ect_ext"] = {"com.example.note": "x"}
    token = ect.issue(signer, c)
    header, payload = ect.decode_unverified(token)
    assert header == {"alg": "ES256", "kid": "k1", "typ": "exec+jwt"}
    assert payload == c
    v = ect.verify(token, jwks, AUD, now=NOW + 5)
    assert v["kid"] == "k1" and v["claims"] == c


def test_issue_fills_jti_and_pred(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    token = ect.issue(
        signer, {"iss": ISS, "aud": [AUD, "other"], "iat": NOW, "exp": NOW + 60, "exec_act": "x"}
    )
    claims = ect.verify(token, jwks, "other", now=NOW)["claims"]
    assert claims["pred"] == [] and len(claims["jti"]) == 36


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"exec_act": ""}, "bad_claim"),
        ({"jti": "not-a-uuid"}, "bad_claim"),
        ({"inp_hash": "nope"}, "bad_claim"),
        ({"exp": NOW - 1}, "bad_claim"),
    ],
)
def test_issue_rejects_bad_claims(
    setup: tuple[ect.Signer, ect.Jwks], change: dict[str, Any], code: str
) -> None:
    signer, _ = setup
    with pytest.raises(ect.EctError) as e:
        ect.issue(signer, _claims("root") | change)
    assert e.value.code == code


@pytest.mark.parametrize(
    ("kwargs", "code"),
    [
        ({"now": NOW + 1000}, "expired"),
        ({"now": NOW - 100}, "iat_in_future"),
        ({"recorded_at": NOW + 700}, "expired"),
    ],
)
def test_time_profiles(
    setup: tuple[ect.Signer, ect.Jwks], kwargs: dict[str, int], code: str
) -> None:
    signer, jwks = setup
    token = ect.issue(signer, _claims("root"))
    with pytest.raises(ect.EctError) as e:
        ect.verify(token, jwks, AUD, **kwargs)
    assert e.value.code == code
    # Archival profile: expired now, but valid at the time it was recorded.
    assert ect.verify(token, jwks, AUD, recorded_at=NOW + 60)["claims"]["exec_act"] == "task_root"
    with pytest.raises(ValueError):
        ect.verify(token, jwks, AUD, now=NOW, recorded_at=NOW)


def test_wrong_key_and_alg(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    token = ect.issue(ect.generate_key("k1"), _claims("root"))
    with pytest.raises(ect.EctError) as e:
        ect.verify(token, jwks, AUD, now=NOW)
    assert e.value.code == "bad_signature"
    bad = ect.issue_unchecked(signer, {"alg": "HS256", "typ": ect.TYP, "kid": "k1"}, _claims("r"))
    with pytest.raises(ect.EctError) as e:
        ect.verify(bad, jwks, AUD, now=NOW)
    assert e.value.code == "alg_not_allowed"


def test_replay_hook(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    token = ect.issue(signer, _claims("root"))
    cache = ect.JtiCache()
    ect.verify(token, jwks, AUD, now=NOW, jti_seen=cache)
    with pytest.raises(ect.EctError) as e:
        ect.verify(token, jwks, AUD, now=NOW, jti_seen=cache)
    assert e.value.code == "replay"
    # The hook only sees tokens that passed every other check.
    seen: list[str] = []
    with pytest.raises(ect.EctError):
        ect.verify(token, jwks, "someone-else", now=NOW, jti_seen=lambda j: seen.append(j) or False)
    assert seen == []


def test_ledger_dag_and_chain(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    root = ect.issue(signer, _claims("root"))
    child_claims = _claims("child", iat=NOW + 10, pred=[_claims("root")["jti"]])
    child = ect.issue(signer, child_claims)

    ledger = ect.Ledger()
    with pytest.raises(ect.EctError) as e:
        ledger.verify_and_append(child, jwks, AUD, recorded_at=NOW + 15)
    assert e.value.code == "unknown_parent"
    with pytest.raises(ect.EctError) as e:
        ect.dag_validate(child_claims, ledger)
    assert e.value.code == "unknown_parent"

    first = ledger.verify_and_append(root, jwks, AUD, recorded_at=NOW + 1)
    assert first["entry"]["seq"] == 1 and first["entry"]["prev_hash"] == ect.LEDGER_GENESIS
    ect.dag_validate(child_claims, ledger)
    ledger.verify_and_append(child, jwks, AUD, recorded_at=NOW + 15)
    assert len(ledger) == 2 and child_claims["jti"] in ledger
    assert ledger.get(child_claims["jti"])["pred"] == child_claims["pred"]
    ledger.verify_chain()

    # DAG step 1: the token the ledger already holds is a repeated presentation.
    # It is accepted and not recorded a second time.
    again = ledger.verify_and_append(root, jwks, AUD, recorded_at=NOW + 20)
    assert again["known"] is True and again["entry"]["seq"] == 1 and len(ledger) == 2

    # A different token with the same jti is rejected.
    other = ect.issue(signer, dict(_claims("root"), exec_act="task_root_other"))
    with pytest.raises(ect.EctError) as e:
        ledger.verify_and_append(other, jwks, AUD, recorded_at=NOW + 20)
    assert e.value.code == "duplicate_jti"
    assert len(ledger) == 2

    text = ledger.to_jsonl()
    archived = ect.Ledger.from_jsonl(text)
    verified = archived.verify_archive(jwks, AUD)
    assert [v["claims"]["exec_act"] for v in verified] == ["task_root", "task_child"]

    tampered = ect.Ledger.from_jsonl(
        text.replace('"recorded_at":' + str(NOW + 15), '"recorded_at":' + str(NOW + 16))
    )
    with pytest.raises(ect.EctError) as e:
        tampered.verify_chain()
    assert e.value.code == "ledger_tampered"


def test_ledger_replay_hook(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    cache = ect.JtiCache()
    token = ect.issue(signer, _claims("root"))
    ect.verify(token, jwks, AUD, now=NOW, jti_seen=cache)
    ledger = ect.Ledger()
    with pytest.raises(ect.EctError) as e:
        ledger.verify_and_append(token, jwks, AUD, recorded_at=NOW, jti_seen=cache)
    assert e.value.code == "replay"
    assert len(ledger) == 0


def test_trust_domain_rule(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    _, jwks = setup
    assert ect.trust_domain("spiffe://example.org/agent/a") == "example.org"
    assert ect.trust_domain("urn:x") == "urn:x"
    other = ect.generate_key("k2")
    jwks.add_signer(other, sub="spiffe://other.org/agent")
    parent = _claims("p") | {"iss": "spiffe://other.org/agent"}
    ledger = ect.Ledger()
    ledger.verify_and_append(ect.issue(other, parent), jwks, AUD, recorded_at=NOW)
    child = _claims("c", iat=NOW + 1, pred=[parent["jti"]])
    ect.dag_validate(child, ledger)
    with pytest.raises(ect.EctError) as e:
        ect.dag_validate(child, ledger, same_trust_domain=True)
    assert e.value.code == "trust_domain"
    ect.dag_validate(child, ledger, same_trust_domain=True, federated=["other.org"])


def test_workflow_consistency_rule(setup: tuple[ect.Signer, ect.Jwks]) -> None:
    signer, jwks = setup
    ledger = ect.Ledger()
    parent = _claims("wf-parent")
    ledger.verify_and_append(ect.issue(signer, parent), jwks, AUD, recorded_at=NOW)
    stray = _claims("wf-stray", iat=NOW + 1, pred=[parent["jti"]])
    stray["wid"] = ect.derived_id("6ba7b811-9dad-11d1-80b4-00c04fd430c8", "wf-2")
    with pytest.raises(ect.EctError) as e:
        ect.dag_validate(stray, ledger)
    assert e.value.code == "workflow_mismatch"
    with pytest.raises(ect.EctError) as e:
        ect.verify(ect.issue(signer, stray), jwks, AUD, now=NOW + 1, store=ledger)
    assert e.value.code == "workflow_mismatch"
    # Deployment policy may permit cross-workflow parents.
    ect.dag_validate(stray, ledger, allow_cross_workflow=True)
    ect.verify(ect.issue(signer, stray), jwks, AUD, now=NOW + 1, store=ledger, allow_cross_workflow=True)
    # A child without wid is not subject to the rule.
    unscoped = _claims("wf-unscoped", iat=NOW + 1, pred=[parent["jti"]])
    del unscoped["wid"]
    ect.dag_validate(unscoped, ledger)


def test_hash_and_ids() -> None:
    assert ect.hash_b64(b"abc") == ect.hash_b64("abc")
    assert len(ect.hash_b64(b"")) == 43
    assert ect.derived_id("6ba7b811-9dad-11d1-80b4-00c04fd430c8", "x") == ect.derived_id(
        "6ba7b811-9dad-11d1-80b4-00c04fd430c8", "x"
    )
    assert ect.new_id() != ect.new_id()
    with pytest.raises(TypeError):
        ect.hash_b64(1)  # type: ignore[arg-type]
