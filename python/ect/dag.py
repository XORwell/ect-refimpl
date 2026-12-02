"""DAG validation per Section 6."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ect.types import Payload

from ect.validate import DEFAULT_MAX_PRED_LENGTH

DEFAULT_CLOCK_SKEW_TOLERANCE = 30
DEFAULT_MAX_ANCESTOR_LIMIT = 10000


class ECTStore(ABC):
    """Lookup of ECTs by task ID for DAG validation."""

    @abstractmethod
    def get_by_tid(self, tid: str) -> "Payload | None":
        pass

    @abstractmethod
    def contains(self, tid: str, wid: str) -> bool:
        pass


class DAGConfig:
    def __init__(
        self,
        clock_skew_tolerance: int = DEFAULT_CLOCK_SKEW_TOLERANCE,
        max_ancestor_limit: int = DEFAULT_MAX_ANCESTOR_LIMIT,
        max_pred_length: int = 0,
        allow_cross_workflow: bool = False,
    ):
        self.clock_skew_tolerance = clock_skew_tolerance or DEFAULT_CLOCK_SKEW_TOLERANCE
        self.max_ancestor_limit = max_ancestor_limit or DEFAULT_MAX_ANCESTOR_LIMIT
        self.max_pred_length = max_pred_length or 0
        # Deployment policy permitting predecessors from another workflow (draft
        # "Workflow Consistency"). Off by default: when the ECT carries wid, a
        # predecessor whose wid differs (or is absent) is rejected.
        self.allow_cross_workflow = allow_cross_workflow


def default_dag_config() -> DAGConfig:
    return DAGConfig()


def _has_cycle(
    target_tid: str,
    pred_ids: list[str],
    store: ECTStore,
    visited: set[str],
    max_depth: int,
) -> bool:
    if len(visited) >= max_depth:
        return True
    for pred_id in pred_ids:
        if pred_id == target_tid:
            return True
        if pred_id in visited:
            continue
        visited.add(pred_id)
        pred = store.get_by_tid(pred_id)
        if pred is not None:
            if _has_cycle(target_tid, pred.pred, store, visited, max_depth):
                return True
    return False


def validate_dag(
    payload: "Payload",
    store: ECTStore,
    cfg: DAGConfig,
    raw: str = "",
) -> bool:
    """The draft's DAG validation: uniqueness (by jti), predecessor existence,
    temporal ordering, workflow consistency, acyclicity.

    ``raw`` is the token being validated. Returns True when the store already
    holds that very token (a repeated presentation: accepted, and not to be
    recorded again), False for a new ECT. A different ECT with a jti that is
    in the store is rejected, whatever its wid; without ``raw``, or with a
    store that does not keep tokens (no ``get_raw``), every ECT with a known
    jti is rejected."""
    if cfg.max_pred_length > 0 and len(payload.pred) > cfg.max_pred_length:
        raise ValueError("ect: pred exceeds max length")
    if store.get_by_tid(payload.jti) is not None:
        get_raw = getattr(store, "get_raw", None)
        if raw and get_raw is not None and get_raw(payload.jti) == raw:
            return True
        raise ValueError(f"ect: task ID (jti) already exists: {payload.jti}")

    for pred_id in payload.pred:
        pred = store.get_by_tid(pred_id)
        if pred is None:
            raise ValueError(f"ect: predecessor task not found: {pred_id}")
        if pred.iat >= payload.iat + cfg.clock_skew_tolerance:
            raise ValueError(f"ect: predecessor task not earlier than current: {pred_id}")
        if payload.wid and (pred.wid or "") != payload.wid and not cfg.allow_cross_workflow:
            raise ValueError(f"ect: predecessor task belongs to another workflow: {pred_id}")

    visited: set[str] = set()
    if _has_cycle(payload.jti, payload.pred, store, visited, cfg.max_ancestor_limit):
        raise ValueError("ect: circular dependency or depth limit exceeded")

    return False
