"""exec_status, ath, repeated presentation and the lookup by predecessor."""

import time

import pytest

from ect import (
    STATUS_INTENDED,
    STATUS_NOT_PERFORMED,
    STATUS_PERFORMED,
    STATUS_UNKNOWN,
    CreateOptions,
    ErrTaskIDExists,
    MemoryLedger,
    Payload,
    VerifyOptions,
    create,
    generate_key,
    verify,
)
from ect.dag import DAGConfig

AUD = "spiffe://example.org/ledger"
HASH = "n4bQgYhMfWWaL-qgxVrQFaO_TxsrC4Is0V1sFbDwCgg"
ATTEMPT = "550e8400-e29b-41d4-a716-446655440401"
UNKNOWN = "550e8400-e29b-41d4-a716-446655440402"
OUTCOME = "550e8400-e29b-41d4-a716-446655440403"
CORRECTION = "550e8400-e29b-41d4-a716-446655440404"
WID = "b1c2d3e4-f5a6-4789-8bcd-ef0123456789"
CO = CreateOptions(key_id="kid", validate_uuids=True)


def payload(jti: str, status: str, iat: int, pred: list[str] | None = None, **kw) -> Payload:
    return Payload(
        iss="spiffe://example.org/agent/refund", aud=[AUD], iat=iat, exp=iat + 600, jti=jti,
        wid=kw.pop("wid", WID), exec_act="issue_refund", exec_status=status, pred=pred or [], **kw,
    )


def opts(key, store, now: int) -> VerifyOptions:
    return VerifyOptions(
        verifier_id=AUD, resolve_key=lambda kid: key.public_key(), store=store,
        dag=DAGConfig(clock_skew_tolerance=30), now=now, validate_uuids=True,
    )


def test_exec_status_and_ath_round_trip():
    key = generate_key()
    now = int(time.time())
    p = payload(ATTEMPT, STATUS_INTENDED, now, ath=HASH)
    assert not p.performed()
    parsed = verify(create(p, key, CO), opts(key, MemoryLedger(), now + 1))
    assert parsed.payload.exec_status == STATUS_INTENDED
    assert parsed.payload.ath == HASH
    assert parsed.payload.to_claims()["exec_status"] == STATUS_INTENDED
    assert payload(OUTCOME, "", now).performed()
    assert "exec_status" not in payload(OUTCOME, "", now).to_claims()


@pytest.mark.parametrize("status", [STATUS_INTENDED, STATUS_UNKNOWN])
def test_no_out_hash_without_a_known_output(status):
    with pytest.raises(ValueError, match="out_hash must be absent"):
        create(payload(OUTCOME, status, int(time.time()), out_hash=HASH), generate_key(), CO)


def test_status_values_and_ath_format():
    key = generate_key()
    now = int(time.time())
    with pytest.raises(ValueError, match="exec_status must be"):
        create(payload(OUTCOME, "done", now), key, CO)
    create(payload(OUTCOME, STATUS_NOT_PERFORMED, now, out_hash=HASH), key, CO)
    with pytest.raises(ValueError, match="SHA-256"):
        create(payload(OUTCOME, STATUS_PERFORMED, now, ath="short"), key, CO)
    with pytest.raises(ValueError, match="exec_status must be a string"):
        Payload.from_claims({**payload(OUTCOME, "", now).to_claims(), "exec_status": 1})


def test_repeated_presentation_and_conflict():
    key = generate_key()
    now = int(time.time())
    ledger = MemoryLedger()
    tok = create(payload(ATTEMPT, STATUS_INTENDED, now), key, CO)
    first = verify(tok, opts(key, ledger, now + 1))
    assert not first.known
    seq = ledger.append(tok, first.payload)

    # The same token again: accepted as known, and not recorded a second time.
    again = verify(tok, opts(key, ledger, now + 2))
    assert again.known
    assert ledger.append(tok, again.payload) == seq
    assert len(ledger) == 1

    # A different ECT under the same jti is rejected, also with another wid.
    for wid in (WID, "c1c2d3e4-f5a6-4789-8bcd-ef0123456789"):
        twin = payload(ATTEMPT, STATUS_PERFORMED, now, wid=wid)
        other = create(twin, key, CO)
        with pytest.raises(ValueError, match="already exists"):
            verify(other, opts(key, ledger, now + 2))
        with pytest.raises(ErrTaskIDExists):
            ledger.append(other, twin)
    assert len(ledger) == 1


def test_repeated_jti_is_rejected_when_the_hook_is_the_only_check():
    key = generate_key()
    now = int(time.time())
    tok = create(payload(ATTEMPT, STATUS_INTENDED, now), key, CO)
    seen: set[str] = set()

    def hook(jti: str) -> bool:
        known = jti in seen
        seen.add(jti)
        return known

    o = VerifyOptions(verifier_id=AUD, resolve_key=lambda kid: key.public_key(), now=now + 1,
                      jti_seen=hook)
    verify(tok, o)
    with pytest.raises(ValueError, match="replay"):
        verify(tok, o)


def test_open_attempt_by_predecessor_lookup():
    key = generate_key()
    now = int(time.time())
    ledger = MemoryLedger()

    def record(p: Payload, at: int) -> None:
        tok = create(p, key, CO)
        ledger.append(tok, verify(tok, opts(key, ledger, at)).payload)

    def closed() -> bool:
        return any(
            s.exec_act == "issue_refund" and s.exec_status in (STATUS_PERFORMED, STATUS_NOT_PERFORMED)
            for s in ledger.successors(ATTEMPT)
        )

    record(payload(ATTEMPT, STATUS_INTENDED, now), now + 1)
    assert not closed()
    record(payload(UNKNOWN, STATUS_UNKNOWN, now + 2, [ATTEMPT]), now + 3)
    assert not closed() and len(ledger.successors(ATTEMPT)) == 1
    record(payload(OUTCOME, STATUS_PERFORMED, now + 4, [ATTEMPT, UNKNOWN]), now + 5)
    assert closed() and len(ledger.successors(ATTEMPT)) == 2


def effect(ledger: MemoryLedger, attempt: str, exec_act: str = "issue_refund") -> bool | None:
    """The effect of an attempt as the ledger states it: True performed, False
    not performed, None undetermined (the attempt is open, or its outcome
    records that are not corrected contradict each other)."""
    outcomes = [
        s for s in ledger.successors(attempt)
        if s.exec_act == exec_act and s.exec_status in (STATUS_PERFORMED, STATUS_NOT_PERFORMED)
    ]
    stated = {
        o.exec_status == STATUS_PERFORMED
        for o in outcomes
        if not any(o.jti in other.pred for other in outcomes)
    }
    return stated.pop() if len(stated) == 1 else None


def test_corrected_outcome_record_no_longer_states_the_effect():
    key = generate_key()
    now = int(time.time())

    def record(ledger: MemoryLedger, p: Payload, at: int) -> None:
        tok = create(p, key, CO)
        ledger.append(tok, verify(tok, opts(key, ledger, at)).payload)

    def refused_attempt() -> MemoryLedger:
        ledger = MemoryLedger()
        record(ledger, payload(ATTEMPT, STATUS_INTENDED, now), now + 1)
        assert effect(ledger, ATTEMPT) is None
        record(ledger, payload(OUTCOME, STATUS_NOT_PERFORMED, now + 2, [ATTEMPT]), now + 3)
        assert effect(ledger, ATTEMPT) is False
        return ledger

    # A second outcome record that contradicts the first without naming it:
    # the effect is undetermined.
    split = refused_attempt()
    record(split, payload(CORRECTION, STATUS_PERFORMED, now + 4, [ATTEMPT]), now + 5)
    assert effect(split, ATTEMPT) is None

    # A correcting outcome record names the one it corrects.
    ledger = refused_attempt()
    record(ledger, payload(CORRECTION, STATUS_PERFORMED, now + 4, [ATTEMPT, OUTCOME]), now + 5)
    assert effect(ledger, ATTEMPT) is True
    # The party that relied on the first record finds the correction by the
    # lookup by predecessor.
    assert [s.jti for s in ledger.successors(OUTCOME)] == [CORRECTION]
