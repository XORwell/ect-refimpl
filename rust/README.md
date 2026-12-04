# wimse-ect

Execution Context Tokens (`draft-nennemann-wimse-ect`) in Rust: issue, verify (draft "L2 Verification"), DAG
validation and an append-only ledger with a hash chain (L3). Independent of any
orchestrator.

> **Draft version:** this crate implements the claim names and media types of
> `draft-nennemann-wimse-ect-01`: `pred`, `ect_ext`, `typ: exec+jwt` (the -00 value
> `wimse-exec+jwt` is still accepted on verification), media type `application/exec+jwt`.
> Only L2/L3 (JWS); L1 (unsigned JSON) is not implemented.

Test: `cargo test --release`. Regenerate the vectors: `cargo run --example vectors > vectors/ect-vectors.json`.

## Example: a refund with a lost response

`examples/refund.rs` plays the draft's use case "Refunds through an External Payment
Provider" (task-401 to task-408) against the ledger: five workloads with their own keys, a
simulated payment provider and a simulated limit service. The refund agent records an
attempt (`exec_status` `intended`) before it sends the request, gets no response, and
records an unknown outcome. A reconciliation agent finds the open attempt with the lookup by
predecessor, asks the provider and issues the outcome record. The program checks what it
prints and exits with an error if a check fails.

```bash
cargo run --example refund                  # the response is lost: the refund took place
cargo run --example refund -- request-lost  # the request is lost: it did not
```

The refund agent sees the same timeout in both runs. `open_attempts` in the example shows
how a caller decides which attempts are open; the crate itself offers the lookup
(`Ledger::successors`) and leaves that decision to the caller.

## Usage

```rust
use wimse_ect::{issue, verify, Claims, Jwks, KeyInfo, Signer, VerifyOptions};

let signer = Signer::generate("agent-key-1");
let claims = Claims::new("spiffe://example.org/agent", "spiffe://example.org/verifier", "review_change", now, 600);
let token = issue(&signer, &claims)?;            // JWS compact, typ exec+jwt, ES256
let v = verify(&token, &keys, &VerifyOptions::live("spiffe://example.org/verifier", now), None)?;
```

- Time profiles: `Live { now }` (draft as written) and `Archival { recorded_at }` for verifying
  archived ledgers after the tokens expired (the time checks of the draft's "L3 Ledger Verification", step 3).
- Keys: `KeyResolver` trait; `Jwks` gives a standalone profile without WIMSE infrastructure
  (`sub` per key binds it to a workload identity, `revoked` marks revoked keys).
- Only ES256 (the draft's mandatory algorithm); symmetric algorithms and `none` are rejected.
