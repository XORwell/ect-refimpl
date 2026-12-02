#!/usr/bin/env python3
"""Cross-implementation interop matrix for draft-nennemann-wimse-ect-01.

Run through ./run.sh, which builds the implementations and provides the
environment. Two checks:

1. Vector conformance: every verifier checks the shared test vectors
   (rust/vectors/ect-vectors.json) and must return the expected
   result code for every case.
2. Sign x verify matrix: every implementation signs the same claim sets with
   the same test key; every implementation verifies every signer's tokens in
   ten contexts (valid root/child/join, ect_ext and array aud, DAG errors,
   audience, expiry, replayed jti, payload swap) and must return the expected
   code.
3. Long ledger (archival verification): every implementation signs a chain
   of five receipts recorded ten minutes apart (40 minutes, longer than the
   15-minute maximum "iat" age). Every implementation verifies each receipt
   at its own recording time, with the earlier receipts as the DAG store,
   each of those also verified at its own recording time
   ("prior_recorded_at"), as in the draft's L3 ledger verification. One
   negative case drops the parent from the store.

Writes out/results.json and ../INTEROP-RESULTS.md. Exit status 1 if any
check disagrees.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import uuid
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REFIMPL = HERE.parent
VECTORS = REFIMPL / "rust" / "vectors" / "ect-vectors.json"
OUT = HERE / "out"
RESULTS_MD = REFIMPL / "INTEROP-RESULTS.md"

PY = sys.executable
IMPLS: dict[str, list[str]] = {
    "rust": [str(HERE / "out" / "bin" / "rust-interop")],
    "go": [str(HERE / "out" / "bin" / "go-interop")],
    "python": [PY, str(HERE / "adapters" / "python_refimpl.py")],
    "binding": [PY, str(HERE / "adapters" / "python_binding.py")],
}
LABEL = {
    "rust": "Rust (`rust`)",
    "go": "Go (`go-lang`)",
    "python": "Python (`python`)",
    "binding": "Python binding (`rust-py`)",
}

NS = uuid.UUID("6ba7b811-9dad-11d1-80b4-00c04fd430c8")
T = 1_790_000_000
ISS = "spiffe://example.org/agent/a"
AUD = "spiffe://example.org/verifier"
LEDGER = "spiffe://example.org/ledger"
OTHER = "spiffe://example.org/other"
PRIOR_NOW = T + 30
LEDGER_LEN = 5
LEDGER_STEP = 600  # seconds between receipts; the ledger spans 40 minutes


def run(impl: str, mode: str, payload: dict[str, Any]) -> dict[str, str]:
    p = subprocess.run(
        [*IMPLS[impl], mode],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
    )
    if p.returncode != 0:
        raise RuntimeError(f"{impl} {mode} failed:\n{p.stderr}")
    return json.loads(p.stdout)


def uid(name: str) -> str:
    return str(uuid.uuid5(NS, f"interop-{name}"))


def h(s: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(s.encode()).digest()).rstrip(b"=").decode()


def b64json(part: str) -> dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def claim_sets() -> dict[str, dict[str, Any]]:
    wid = uid("workflow")

    def c(name: str, iat: int, pred: list[str], **extra: Any) -> dict[str, Any]:
        out = {
            "iss": ISS,
            "aud": AUD,
            "iat": iat,
            "exp": iat + 600,
            "jti": uid(name),
            "wid": wid,
            "exec_act": f"task_{name}",
            "pred": [uid(p) for p in pred],
            "inp_hash": h(f"input of {name}"),
            "out_hash": h(f"output of {name}"),
        }
        out.update(extra)
        return out

    minimal = {
        "iss": ISS,
        "aud": AUD,
        "iat": T,
        "exp": T + 600,
        "jti": uid("minimal"),
        "exec_act": "task_minimal",
        "pred": [],
    }
    return {
        "root": c("root", T, []),
        "child": c(
            "child", T + 10, ["root"], aud=[AUD, LEDGER], ect_ext={"com.example.trace_id": "abc123"}
        ),
        "sibling": c("sibling", T + 12, ["root"]),
        "join": c("join", T + 20, ["child", "sibling"]),
        "minimal": minimal,
        "audited": c("audited", T, [], aud=[LEDGER, AUD]),
        # A different ECT that reuses the jti of "root" (DAG step 1: rejected).
        "root_other": dict(c("root", T, []), exec_act="task_root_other"),
    }


def ledger_claims() -> dict[str, dict[str, Any]]:
    """A chain of LEDGER_LEN receipts in one workflow, LEDGER_STEP seconds apart."""
    wid = uid("ledger-workflow")
    out: dict[str, dict[str, Any]] = {}
    for i in range(1, LEDGER_LEN + 1):
        iat = T + (i - 1) * LEDGER_STEP
        out[f"l{i}"] = {
            "iss": ISS,
            "aud": LEDGER,
            "iat": iat,
            "exp": iat + 600,
            "jti": uid(f"ledger-{i}"),
            "wid": wid,
            "exec_act": f"step_{i}",
            "pred": [uid(f"ledger-{i - 1}")] if i > 1 else [],
            "out_hash": h(f"output of step {i}"),
        }
    return out


def ledger_contexts(
    tok: dict[str, str], claims: dict[str, dict[str, Any]]
) -> list[tuple[str, str, dict[str, Any], str]]:
    """Receipt n verified at its recording time, receipts 1..n-1 at theirs."""

    def ctx(n: int, prior: list[int]) -> dict[str, Any]:
        return {
            "audience": LEDGER,
            "time": {"profile": "archival", "recorded_at": claims[f"l{n}"]["iat"]},
            "skew": 30,
            "max_iat_age": 900,
            "prior_tokens": [tok[f"l{i}"] for i in prior],
            "prior_now": claims[f"l{n}"]["iat"],
            "prior_recorded_at": [claims[f"l{i}"]["iat"] for i in prior],
        }

    cases = [
        (f"receipt_{n}", tok[f"l{n}"], ctx(n, list(range(1, n))), "valid")
        for n in range(1, LEDGER_LEN + 1)
    ]
    cases.append(
        (
            "last_parent_missing",
            tok[f"l{LEDGER_LEN}"],
            ctx(LEDGER_LEN, list(range(1, LEDGER_LEN - 1))),
            "unknown_parent",
        )
    )
    return cases


def contexts(tok: dict[str, str]) -> list[tuple[str, str, dict[str, Any], str]]:
    """(case, token, context, expected) for one signer's tokens."""

    def ctx(now: int, prior: list[str] = (), aud: str = AUD) -> dict[str, Any]:
        return {
            "audience": aud,
            "time": {"profile": "live", "now": now},
            "skew": 30,
            "max_iat_age": 900,
            "prior_tokens": [tok[p] for p in prior],
            "prior_now": PRIOR_NOW,
        }

    hdr, _, sig = tok["root"].split(".")
    swapped = ".".join([hdr, tok["minimal"].split(".")[1], sig])
    return [
        ("root_valid", tok["root"], ctx(T + 5), "valid"),
        ("minimal_valid", tok["minimal"], ctx(T + 5), "valid"),
        ("child_valid", tok["child"], ctx(T + 15, ["root"]), "valid"),
        ("audited_as_ledger", tok["audited"], ctx(T + 5, aud=LEDGER), "valid"),
        ("join_valid", tok["join"], ctx(T + 25, ["root", "child", "sibling"]), "valid"),
        ("child_unknown_parent", tok["child"], ctx(T + 15), "unknown_parent"),
        ("root_wrong_audience", tok["root"], ctx(T + 5, aud=OTHER), "wrong_audience"),
        ("root_expired", tok["root"], ctx(T + 1000), "expired"),
        # DAG step 1: the very token the store holds is a repeated presentation
        # (valid, not recorded again); a different token with that jti is rejected.
        ("root_repeated", tok["root"], ctx(T + 5, ["root"]), "valid"),
        ("root_duplicate_jti", tok["root_other"], ctx(T + 5, ["root"]), "duplicate_jti"),
        ("root_payload_swapped", swapped, ctx(T + 5), "bad_signature"),
    ]


def main() -> int:
    OUT.mkdir(exist_ok=True)
    vectors = json.loads(VECTORS.read_text())
    ok = True
    impls = list(IMPLS)

    # 1. Vector conformance.
    conformance: dict[str, dict[str, Any]] = {}
    for v in impls:
        got = run(v, "verify", vectors)
        diffs = {
            c["name"]: {"expected": c["expected"], "got": got.get(c["name"])}
            for c in vectors["cases"]
            if got.get(c["name"]) != c["expected"]
        }
        conformance[v] = {
            "total": len(vectors["cases"]),
            "agree": len(vectors["cases"]) - len(diffs),
            "diffs": diffs,
        }
        ok &= not diffs

    # 2. Sign x verify.
    claims = claim_sets()
    sign_req = {
        "private_jwks": {"keys": [vectors["private_jwks"]["keys"][0]]},
        "items": [{"name": n, "kid": "test-key-1", "claims": c} for n, c in claims.items()],
    }
    tokens = {s: run(s, "sign", sign_req) for s in impls}

    wire: dict[str, Any] = {}
    for s, tok in tokens.items():
        problems = []
        for name, c in claims.items():
            header, payload = b64json(tok[name].split(".")[0]), b64json(tok[name].split(".")[1])
            if header != {"alg": "ES256", "typ": "exec+jwt", "kid": "test-key-1"}:
                problems.append(f"{name}: header {header}")
            if payload != c:
                problems.append(f"{name}: payload differs from input claims")
        wire[s] = problems
        ok &= not problems

    matrix: dict[str, dict[str, Any]] = {}
    for s in impls:
        cases = contexts(tokens[s])
        req = {
            "jwks": vectors["jwks"],
            "cases": [{"name": n, "token": t, "context": cx} for n, t, cx, _ in cases],
        }
        expected = {n: e for n, _, _, e in cases}
        for v in impls:
            got = run(v, "verify", req)
            diffs = {
                n: {"expected": e, "got": got.get(n)}
                for n, e in expected.items()
                if got.get(n) != e
            }
            matrix.setdefault(s, {})[v] = {
                "total": len(cases),
                "agree": len(cases) - len(diffs),
                "diffs": diffs,
            }
            ok &= not diffs

    # 3. Long ledger, archival verification.
    lclaims = ledger_claims()
    lsign_req = {
        "private_jwks": {"keys": [vectors["private_jwks"]["keys"][0]]},
        "items": [{"name": n, "kid": "test-key-1", "claims": c} for n, c in lclaims.items()],
    }
    ltokens = {s: run(s, "sign", lsign_req) for s in impls}
    ledger: dict[str, dict[str, Any]] = {}
    for s in impls:
        cases = ledger_contexts(ltokens[s], lclaims)
        req = {
            "jwks": vectors["jwks"],
            "cases": [{"name": n, "token": t, "context": cx} for n, t, cx, _ in cases],
        }
        expected = {n: e for n, _, _, e in cases}
        for v in impls:
            got = run(v, "verify", req)
            diffs = {
                n: {"expected": e, "got": got.get(n)}
                for n, e in expected.items()
                if got.get(n) != e
            }
            ledger.setdefault(s, {})[v] = {
                "total": len(cases),
                "agree": len(cases) - len(diffs),
                "diffs": diffs,
            }
            ok &= not diffs

    results = {
        "vectors": str(VECTORS.relative_to(REFIMPL)),
        "vector_spec": vectors["spec"],
        "conformance": conformance,
        "wire_format": wire,
        "matrix": matrix,
        "case_names": [n for n, *_ in contexts(tokens["rust"])],
        "ledger": ledger,
        "ledger_case_names": [n for n, *_ in ledger_contexts(ltokens["rust"], lclaims)],
        "ok": ok,
    }
    (OUT / "results.json").write_text(json.dumps(results, indent=1) + "\n")
    RESULTS_MD.write_text(render(results, vectors))
    print(f"{'PASS' if ok else 'FAIL'}: wrote {RESULTS_MD.relative_to(REFIMPL.parent)}")
    return 0 if ok else 1


def cell(r: dict[str, Any]) -> str:
    return f"{r['agree']}/{r['total']}" + ("" if not r["diffs"] else " **(differs)**")


def render(r: dict[str, Any], vectors: dict[str, Any]) -> str:
    impls = list(IMPLS)
    lines = [
        "# ECT interoperability results",
        "",
        (
            "Generated by `interop/run.sh` (do not edit by hand). Draft: "
            "`draft-nennemann-wimse-ect-01` (claims `pred`, `ect_ext`; `typ` `exec+jwt`)."
        ),
        "",
        f"**Overall: {'all checks agree' if r['ok'] else 'DISAGREEMENTS, see below'}.**",
        "",
        (
            "All four implementations are by the same author; this shows consistency between "
            "them, not independent interoperability."
        ),
        "",
        "## 1. Shared test vectors",
        "",
        (
            f"`{r['vectors']}`: {len(vectors['cases'])} cases "
            f"({sum(c['expected'] == 'valid' for c in vectors['cases'])} valid, "
            f"{sum(c['expected'] != 'valid' for c in vectors['cases'])} invalid with an "
            "expected error code), generated and self-checked by the Rust crate. Each verifier "
            "must return the expected code for every case."
        ),
        "",
        "| Verifier | Cases with the expected result |",
        "|---|---|",
    ]
    for v in impls:
        lines.append(f"| {LABEL[v]} | {cell(r['conformance'][v])} |")
    lines += [
        "",
        (
            "Go and Python implement only the live time profile; they check the two "
            "`archival_*` cases live at the recording time, which gives the same result."
        ),
        "",
        "## 2. Sign x verify matrix",
        "",
        "Each implementation signs the same seven claim sets (root, child with `ect_ext` and "
        "array `aud`, sibling, join with two predecessors, minimal without optional claims, "
        "a root addressed to the ledger and the next agent, and a second ECT that reuses "
        "the `jti` of the root) "
        "with the same ES256 test key through its normal issuing API. Every implementation "
        "then verifies every signer's tokens in "
        f"{len(r['case_names'])} contexts: " + ", ".join(f"`{n}`" for n in r["case_names"]) + ".",
        "",
        "Rows: signer. Columns: verifier. Cell: contexts with the expected result.",
        "",
        "| Signer \\ Verifier | " + " | ".join(v for v in impls) + " |",
        "|---|" + "---|" * len(impls),
    ]
    for s in impls:
        lines.append(f"| {s} | " + " | ".join(cell(r["matrix"][s][v]) for v in impls) + " |")
    lines += [
        "",
        "Wire format: every signer emits the JOSE header "
        '`{"alg": "ES256", "typ": "exec+jwt", "kid": ...}` and a payload equal to the '
        "input claims: "
        + ", ".join(f"{s} {'yes' if not r['wire_format'][s] else 'NO'}" for s in impls)
        + ".",
        "",
        "## 3. Long ledger (archival verification)",
        "",
        f"Each implementation signs a chain of {LEDGER_LEN} receipts in one workflow, "
        f"recorded {LEDGER_STEP // 60} minutes apart, so the ledger spans "
        f"{(LEDGER_LEN - 1) * LEDGER_STEP // 60} minutes, longer than the 15-minute maximum "
        "`iat` age. Every implementation verifies each receipt at its own recording time, "
        "with the earlier receipts as the DAG store, each of them also verified at its own "
        "recording time (context member `prior_recorded_at`), as in the draft's L3 ledger "
        "verification (signatures checked with the keys valid at the time of recording). "
        "Verifying all earlier receipts at one `now` instead would reject the first ones "
        "as too old. Cases: " + ", ".join(f"`{n}`" for n in r["ledger_case_names"]) + ".",
        "",
        "| Signer \\ Verifier | " + " | ".join(v for v in impls) + " |",
        "|---|" + "---|" * len(impls),
    ]
    for s in impls:
        lines.append(f"| {s} | " + " | ".join(cell(r["ledger"][s][v]) for v in impls) + " |")
    lines += [
        "",
    ]
    diffs = [(f"vectors / {v}", d) for v in impls for d in [r["conformance"][v]["diffs"]] if d]
    diffs += [
        (f"{s} -> {v}", r["matrix"][s][v]["diffs"])
        for s in impls
        for v in impls
        if r["matrix"][s][v]["diffs"]
    ]
    diffs += [
        (f"ledger {s} -> {v}", r["ledger"][s][v]["diffs"])
        for s in impls
        for v in impls
        if r["ledger"][s][v]["diffs"]
    ]
    diffs += [(f"wire format / {s}", r["wire_format"][s]) for s in impls if r["wire_format"][s]]
    if diffs:
        lines += ["## Disagreements", ""]
        for where, d in diffs:
            lines.append(f"- {where}: `{json.dumps(d)}`")
        lines.append("")
    lines += [
        "## Reproduce",
        "",
        "```bash",
        "interop/run.sh   # needs cargo, go, uv; writes this file and out/results.json",
        "```",
        "",
        (
            "Adapters: `rust/examples/interop.rs`, `go-lang/cmd/interop`, "
            "`interop/adapters/python_refimpl.py`, `interop/adapters/python_binding.py`. Each "
            "one reads JSON on stdin (`sign`: private keys and claim sets; `verify`: the "
            "vector-file shape, optionally with `prior_recorded_at`) and prints `{name: token}` or `{name: code}`."
        ),
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    sys.exit(main())
