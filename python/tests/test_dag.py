"""Tests for DAG validation."""

import time

import pytest

from ect import Payload, MemoryLedger, validate_dag, default_dag_config
from ect.dag import DAGConfig


def test_validate_dag_root():
    store = MemoryLedger()
    payload = Payload(
        iss="",
        aud=[],
        iat=0,
        exp=0,
        jti="jti-001",
        exec_act="",
        pred=[],
        wid="wf-1",
    )
    validate_dag(payload, store, default_dag_config())


def test_validate_dag_duplicate_jti():
    store = MemoryLedger()
    p = Payload(
        iss="x",
        aud=["y"],
        iat=0,
        exp=0,
        jti="jti-001",
        exec_act="a",
        pred=[],
        wid="wf-1",
    )
    store.append("dummy-jws", p)
    payload = Payload(
        iss="",
        aud=[],
        iat=0,
        exp=0,
        jti="jti-001",
        exec_act="",
        pred=[],
        wid="wf-1",
    )
    with pytest.raises(ValueError, match="task ID.*already exists"):
        validate_dag(payload, store, default_dag_config())


def test_validate_dag_pred_exists():
    store = MemoryLedger()
    now = int(time.time())
    p = Payload(
        iss="x",
        aud=["y"],
        iat=now - 60,
        exp=now + 600,
        jti="jti-001",
        exec_act="a",
        pred=[],
        wid="wf-1",
    )
    store.append("jws1", p)
    payload = Payload(
        iss="",
        aud=[],
        iat=now,
        exp=now + 600,
        jti="jti-002",
        exec_act="b",
        pred=["jti-001"],
        wid="wf-1",
    )
    validate_dag(payload, store, default_dag_config())


def test_validate_dag_pred_not_found():
    store = MemoryLedger()
    now = int(time.time())
    payload = Payload(
        iss="",
        aud=[],
        iat=now,
        exp=now + 600,
        jti="jti-002",
        exec_act="",
        pred=["jti-missing"],
    )
    with pytest.raises(ValueError, match="predecessor task not found"):
        validate_dag(payload, store, default_dag_config())

def test_validate_dag_workflow_mismatch():
    store = MemoryLedger()
    now = int(time.time())

    def p(jti: str, wid: str, pred: list[str], iat: int) -> Payload:
        return Payload(iss="x", aud=["y"], iat=iat, exp=iat + 600, jti=jti, exec_act="a", pred=pred, wid=wid)

    store.append("jws1", p("jti-wf1", "wf-1", [], now - 10))
    store.append("jws2", p("jti-nowid", "", [], now - 10))
    # Parent in another workflow.
    with pytest.raises(ValueError, match="another workflow"):
        validate_dag(p("jti-wf2", "wf-2", ["jti-wf1"], now), store, default_dag_config())
    # Parent without wid under a child with wid.
    with pytest.raises(ValueError, match="another workflow"):
        validate_dag(p("jti-wf2b", "wf-2", ["jti-nowid"], now), store, default_dag_config())
    # Deployment policy permits cross-workflow parents.
    validate_dag(p("jti-wf2c", "wf-2", ["jti-wf1"], now), store, DAGConfig(allow_cross_workflow=True))
    # A child without wid is not subject to the rule.
    validate_dag(p("jti-unscoped", "", ["jti-wf1"], now), store, default_dag_config())
