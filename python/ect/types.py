"""ECT payload and claim types per draft-nennemann-wimse-ect-01 Section 4."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

# Preferred typ per -01; legacy accepted for backward compatibility.
ECT_TYPE = "exec+jwt"
ECT_TYPE_LEGACY = "wimse-exec+jwt"
# Media type for an ECT in an HTTP message body (draft -01, IANA Considerations).
ECT_MEDIA_TYPE = "application/exec+jwt"
# Claims required at L2/L3 (the only levels this refimpl implements).
REQUIRED_CLAIMS = ("iss", "aud", "iat", "exp", "jti", "exec_act", "pred")


def _audience_serialize(aud: list[str]) -> str | list[str]:
    if len(aud) == 1:
        return aud[0]
    return aud


def _audience_deserialize(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return [str(x) for x in raw]
    if isinstance(raw, str):
        return [raw]
    raise ValueError("aud must be string or array of strings")


# Values of the exec_status claim.
STATUS_PERFORMED = "performed"
STATUS_INTENDED = "intended"
STATUS_NOT_PERFORMED = "not_performed"
STATUS_UNKNOWN = "unknown"
STATUS_VALUES = (STATUS_PERFORMED, STATUS_INTENDED, STATUS_NOT_PERFORMED, STATUS_UNKNOWN)


@dataclass
class Payload:
    """ECT JWT claims per Section 4. Task identity is jti only; no separate tid per spec."""

    iss: str
    aud: list[str]
    iat: int
    exp: int
    jti: str
    exec_act: str
    pred: list[str]  # predecessor jti values (renamed from par in -01)
    wid: str = ""
    inp_hash: str = ""
    out_hash: str = ""
    ext: dict[str, Any] = field(default_factory=dict)
    # exec_status: what the issuer knows about whether the task was carried out
    # (performed, intended, not_performed, unknown); "" means performed.
    exec_status: str = ""
    # ath: base64url SHA-256 of the OAuth access token under which the task was
    # carried out (format of RFC 9449 Section 4.2).
    ath: str = ""

    def performed(self) -> bool:
        """True if the ECT says the task was carried out (exec_status absent or performed)."""
        return self.exec_status in ("", STATUS_PERFORMED)

    def to_claims(self) -> dict[str, Any]:
        """Export as JWT claims."""
        out: dict[str, Any] = {
            "iss": self.iss,
            "aud": _audience_serialize(self.aud),
            "iat": self.iat,
            "exp": self.exp,
            "jti": self.jti,
            "exec_act": self.exec_act,
            "pred": self.pred,
        }
        if self.wid:
            out["wid"] = self.wid
        if self.inp_hash:
            out["inp_hash"] = self.inp_hash
        if self.out_hash:
            out["out_hash"] = self.out_hash
        if self.ext:
            out["ect_ext"] = dict(self.ext)
        if self.exec_status:
            out["exec_status"] = self.exec_status
        if self.ath:
            out["ath"] = self.ath
        return out

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> Payload:
        """Build Payload from JWT claims.

        Raises ValueError when a claim required at L2/L3 (iss, aud, iat, exp, jti,
        exec_act, pred) is missing or has the wrong type. "pred" must be present
        (an empty array for a root task); a -00 token that carries "par" instead
        is rejected rather than read as a root task.
        """
        missing = [c for c in REQUIRED_CLAIMS if c not in claims]
        if missing:
            raise ValueError(f"ect: missing required claims: {', '.join(missing)}")
        for c in ("iss", "jti", "exec_act"):
            if not isinstance(claims[c], str):
                raise ValueError(f"ect: claim {c} must be a string")
        for c in ("iat", "exp"):
            if isinstance(claims[c], bool) or not isinstance(claims[c], int):
                raise ValueError(f"ect: claim {c} must be an integer NumericDate")
        pred = claims["pred"]
        if not isinstance(pred, list) or not all(isinstance(x, str) for x in pred):
            raise ValueError("ect: claim pred must be an array of strings")
        ext = claims.get("ect_ext")
        if ext is None:
            ext = {}
        elif not isinstance(ext, dict):
            raise ValueError("ect: claim ect_ext must be an object")
        for c in ("exec_status", "ath"):
            if c in claims and not isinstance(claims[c], str):
                raise ValueError(f"ect: claim {c} must be a string")
        return cls(
            iss=claims["iss"],
            aud=_audience_deserialize(claims["aud"]),
            iat=claims["iat"],
            exp=claims["exp"],
            jti=claims["jti"],
            exec_act=claims["exec_act"],
            pred=list(pred),
            wid=claims.get("wid", ""),
            inp_hash=claims.get("inp_hash", ""),
            out_hash=claims.get("out_hash", ""),
            ext=ext,
            exec_status=claims.get("exec_status", ""),
            ath=claims.get("ath", ""),
        )

    def contains_audience(self, verifier_id: str) -> bool:
        return verifier_id in self.aud

