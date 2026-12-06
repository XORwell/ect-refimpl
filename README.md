# Execution Context Tokens: proof-of-concept implementations

Proof-of-concept implementations of Execution Context Tokens (ECTs), as
specified in the Internet-Draft
[draft-nennemann-wimse-ect](https://datatracker.ietf.org/doc/draft-nennemann-wimse-ect/).

An ECT is a signed record of one task in a distributed agentic workflow. Each
ECT names the tasks it depended on in its `pred` claim, so the ECTs of a
workflow form a directed acyclic graph. An ECT is a record. It does not
authorize anything.

The code follows revision -01 of the draft, which has been on the datatracker
since 3 December 2026:
[draft-nennemann-wimse-ect-01](https://datatracker.ietf.org/doc/draft-nennemann-wimse-ect/01/).
The differences from revision -00 that matter for this code are listed under
"Claim names" below.

One part is ahead of that revision. The refund example's handling of a request
that is lost or arrives late, the tests for corrected outcome records and the
test vector `valid_correcting_outcome` follow the author's working copy of the
next revision, which is not on the datatracker yet and can still change.

## Start here

The Rust crate in `rust/` is the main implementation. It has a runnable
example of the draft's use case "Refunds through an External Payment
Provider":

```bash
cd rust
cargo run --example refund                  # the response is lost: the refund took place
cargo run --example refund -- request-lost  # the request is lost: it did not
cargo run --example refund -- request-late  # the request arrives late: a correction
```

Five workloads with their own keys record the eight tasks of the use case in a
hash-chained ledger. The refund agent records an attempt before it sends the
request to a simulated payment provider, gets no response, and records an
unknown outcome. A reconciliation agent finds the open attempt in the ledger,
asks the provider and issues the outcome record. The program prints each
ledger entry, then checks what it printed and exits with an error if a check
fails. Its output for the default run starts like this:

```text
  #4 task-404  issue_refund           intended      pred [task-402]  agent/refund-a
     refund request sent with idempotency key = jti of task-404: no response
     open attempts: task-404 (effect undetermined)
  #5 task-405  issue_refund           unknown       pred [task-404]  agent/refund-a
     open attempts: task-404 (effect undetermined)
  #6 task-406  escalate_to_human      -             pred [task-403]  agent/refund-b
  #7 task-407  issue_refund           performed     pred [task-404, task-405]  agent/reconcile
     provider record found: order-7001 refunded, 8000 cents
     open attempts: none
```

In `request-lost` the provider at first answers that it has no refund under
the key. That is not yet a result, because the request can still arrive: the
attempt stays open and the reservation held until the provider no longer
accepts a request under the key. In `request-late` the refund is recorded as
not performed too early and the reservation is released; when the request
arrives after all, a correcting outcome record and a record of the late use of
the limit follow (ten ledger entries instead of eight).

The source is `rust/examples/refund.rs`, one file, written to be read from top
to bottom. [`rust/examples/refund.md`](rust/examples/refund.md) shows the
three runs as sequence diagrams and record graphs, together with the states of
an attempt and of a reservation.

## What is in this repository

| Path | Content |
|---|---|
| `rust/` | Rust crate `wimse-ect`: issue, verify, DAG validation, hash-chained ledger, the refund example, and the generator of the shared test vectors |
| `rust/vectors/ect-vectors.json` | 33 shared test vectors (10 valid, 23 invalid with the expected error code), with the test keys needed to regenerate them |
| `rust-py/` | Python binding of the Rust crate (PyO3, maturin) |
| `go-lang/` | Go library and demo: create, verify, DAG validation, in-memory ledger. Shares no code with the Rust crate |
| `python/` | Python library and demo with the same functions as the Go library. Shares no code with the Rust crate |
| `interop/` | Cross-implementation matrix: every implementation verifies the vectors and the tokens every other one signed |
| `INTEROP-RESULTS.md` | Output of the last matrix run |

Go and Python are there as a cross-check: they were written separately from
the Rust crate, and the matrix shows that all four agree. All of them were
written by the author of the draft, so the matrix is not evidence of
independent interoperability.

## Tasks with external effects

Many tasks act on a system that takes no part in the ECT exchange, for example
a payment provider. If the response to such a request is lost, the agent does
not know whether the action took effect. The draft records such tasks with
more than one ECT, told apart by the `exec_status` claim:

| `exec_status` | Meaning | Record |
|---|---|---|
| absent or `performed` | the task was carried out | outcome record (explicit `performed`) |
| `intended` | the agent is about to carry out the task | attempt record, issued before the request is sent |
| `not_performed` | the task was not carried out | outcome record |
| `unknown` | the task may have been carried out, the result was not obtained | unknown-outcome record |

Rules implemented here:

- An outcome record and an unknown-outcome record list the attempt record in
  `pred`.
- An ECT with `exec_status` `intended` or `unknown` must not carry `out_hash`.
  Any other value of `exec_status` is rejected.
- An attempt is open as long as the store holds no outcome record for it. The
  ledgers offer a lookup by predecessor (`successors`), with which a caller
  finds open attempts. The absence of an outcome record is not evidence that
  the action did not take place.
- The optional `ath` claim carries the hash of the OAuth access token under
  which the task was carried out (value format of RFC 9449, Section 4.2).
- An ECT that the store already holds, presented again byte for byte, is a
  repeated presentation: it is accepted and not recorded a second time. A
  different ECT with the same `jti` is rejected.

Where to look:

| What | Rust | Go | Python |
|---|---|---|---|
| The whole flow, open attempts | `rust/examples/refund.rs` | | |
| Status values, `ath` format | `rust/src/lib.rs` (`Claims::validate`) | `go-lang/ect/validate.go` | `python/ect/validate.py` |
| Repeated presentation, DAG rules | `rust/src/dag.rs` | `go-lang/ect/dag.go` | `python/ect/dag.py` |
| Lookup by predecessor | `rust/src/ledger.rs` (`Ledger::successors`) | `go-lang/ect/ledger.go` | `python/ect/ledger.py` |
| Tests | `rust/src/tests.rs` | `go-lang/ect/status_test.go` | `python/tests/test_status.py` |

Vectors for these rules: `valid_attempt`, `valid_unknown_outcome`,
`valid_not_performed`, `attempt_with_out_hash`, `bad_exec_status`,
`valid_ath`, `malformed_ath`, `repeated_presentation`.

## Run it

```bash
# Rust
cd rust && cargo test
cargo run --example refund
cargo run --example vectors > vectors/ect-vectors.json   # regenerate the vectors

# Go
cd go-lang && go test ./... && go run ./cmd/demo

# Python
cd python && uv run --with pytest --with pytest-cov pytest -q && uv run python demo.py

# All four against each other (needs cargo, go, uv)
interop/run.sh
```

## Claim names

| -00 | -01 (this code) |
|---|---|
| `par` | `pred` |
| `ext` | `ect_ext` |
| `typ` `wimse-exec+jwt` | `typ` `exec+jwt` (the -00 value is still accepted) |
| not defined | `exec_status`, `ath` |
| `pol`, `pol_decision` | removed |

## Limits

- Prototypes. Assurance Level 2 (JWS, ES256) only. Level 1 (unsigned JSON) and
  the Level 3 commitment proofs and ledger receipts are not implemented.
- The implementations validate `exec_status` and offer the lookup by
  predecessor. Deciding which attempts are open, and what the ledger states
  about an attempt whose outcome record was corrected, is left to the caller
  (`open_attempts` and `effect` in the refund example show how). Of the DAG
  patterns of attempt and outcome records, the shared vectors contain only
  single records.
- The payment provider and the limit service in the refund example are
  simulated in the example file. The Go and Python demos show a plain
  two-task workflow, not the refund use case.
- The Rust crate has an experimental "archival" time profile for verifying
  ECTs from a ledger after they have expired. Go and Python check the same
  cases at the recording time.
- The ledgers store tokens, not keys: `Ledger::verify_archive` takes the keys
  from the caller. Retaining the verification material with each entry, which
  the draft recommends for ledgers that are read after the credentials have
  expired, is not implemented.
- The replay caches are in memory. Several verifier instances need a shared
  store.

## License

BSD-3-Clause, see [LICENSE](LICENSE).
