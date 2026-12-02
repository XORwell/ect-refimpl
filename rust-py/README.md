# wimse-ect (Python binding)

Python package `wimse_ect`: PyO3 bindings for the Rust reference implementation in
[`../rust`](../rust). Signing, verification (draft "L2 Verification"), DAG rules and the
hash-chained ledger all run in Rust; the Python layer only converts dicts. abi3 wheel, CPython ≥ 3.12.

> Claim names follow the Rust crate, i.e. draft `-01` (`pred`, `ect_ext`, `typ: exec+jwt`;
> the `-00` `typ` value `wimse-exec+jwt` is still accepted). The binding interoperates with
> the Python refimpl (`python`) in both directions; see "Tests" below and
> `../INTEROP-RESULTS.md`.

## Build and test

```bash
cd rust-py
uv venv -p 3.12 .venv && . .venv/bin/activate
uv pip install maturin pytest PyJWT cryptography
maturin develop --release        # builds the extension into the venv
pytest -q                        # vectors, API, interop with python
maturin build --release          # wheel in target/wheels/ (abi3, cp312+)
```

Not published to any index. Consumers depend on the source directory (see below).

## API

```python
import time, wimse_ect as ect

signer = ect.generate_key("agent-key-1")               # ES256 / P-256
jwks = ect.Jwks()
jwks.add_signer(signer, sub="spiffe://example.org/agent")   # sub binds kid -> iss (step 8)

now = int(time.time())
claims = ect.new_claims("spiffe://example.org/agent", "spiffe://example.org/verifier",
                        "review_change", now=now, ttl=600)
claims["inp_hash"] = ect.hash_b64(b"input")
token = ect.issue(signer, claims)                      # JWS compact

cache = ect.JtiCache()                                 # replay hook: jti_seen(jti) -> bool
v = ect.verify(token, jwks, "spiffe://example.org/verifier", now=now, jti_seen=cache)
v["claims"]["jti"], v["kid"]

ledger = ect.Ledger()                                  # ECT store + hash chain
ledger.verify_and_append(token, jwks, "spiffe://example.org/verifier", recorded_at=now)
ledger.verify_chain(); ledger.to_jsonl()
ect.Ledger.from_jsonl(text).verify_archive(jwks, "spiffe://example.org/verifier")
```

| Name | What |
|---|---|
| `Signer.generate / from_jwk / from_scalar`, `.public_jwk() / .private_jwk()` | keys (JWK dicts) |
| `Jwks()`, `Jwks.parse`, `.add_signer`, `.add_jwk`, `.to_dict` | standalone key profile (`sub`, `revoked`) |
| `issue(signer, claims)`, `issue_unchecked(signer, header, payload)` | sign (checked / raw for negative tests) |
| `verify(token, jwks, audience, *, now= \| recorded_at=, store=, jti_seen=, ...)` | L2 verification steps 1-13; live or archival time profile; DAG against a `Ledger` |
| `Ledger` (`verify_and_append`, `verify_chain`, `verify_archive`, `to_jsonl`, `from_jsonl`, `get`) | L3 hash-chained ledger |
| `dag_validate(claims, ledger)`, `trust_domain(iss)` | DAG helpers (`allow_cross_workflow=True` on `verify`, `verify_and_append` and `dag_validate` permits parents from another `wid`) |
| `new_claims`, `validate_claims`, `hash_b64`, `new_id`, `derived_id`, `decode_unverified` | helpers |
| `EctError` (`ValueError`) with `.code` | stable codes from the vectors, plus `replay` |
| `generate_vectors()` | the crate's vector generator (equals `../rust/vectors/ect-vectors.json`) |

## Tests

- `tests/test_vectors.py`: all 23 cases of `../rust/vectors/ect-vectors.json` verified through the
  binding with the expected result code; the generator output equals the committed file.
- `tests/test_api.py`: keys, issue/verify round trip, replay hook, ledger chain and archive, DAG.
- `tests/test_interop.py`: cross-check with the independent Python refimpl
  (`../python`, PyJWT). Binding-signed tokens verify there and refimpl-signed tokens verify
  through the binding; all vector cases give the same result code in both.

## Depending on it without publishing

From another uv project, as a git dependency on the subdirectory:

```toml
[project]
dependencies = ["wimse-ect"]

[tool.uv.sources]
wimse-ect = { git = "https://github.com/XORwell/ect-refimpl.git", subdirectory = "rust-py", rev = "<commit>" }
```
