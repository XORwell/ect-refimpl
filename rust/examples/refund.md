# The refund example in pictures

Diagrams for `refund.rs`, which plays the use case "Refunds through an External
Payment Provider" of draft-nennemann-wimse-ect. The example has three runs. In all
of them the refund agent sees the same thing, a timeout:

| Run | What happens to the request | What the ledger says at the end |
|---|---|---|
| `cargo run --example refund` | It arrives, the response is lost | Refund performed, limit settled |
| `cargo run --example refund -- request-lost` | It never arrives | Refund not performed, limit released |
| `cargo run --example refund -- request-late` | It arrives after it was taken as lost | Refund performed after a correction, late use recorded |

The handling of a request that is lost or arrives late (runs 2 and 3, corrected
outcome records) follows the author's working copy of the next revision of the
draft. It is not in revision -01 and can still change.

Contents: [who takes part](#who-takes-part), [the rules](#the-rules) (states of an
attempt, what the reconciliation agent does, states of a reservation), then one
[sequence](#run-1-the-response-is-lost) and one record graph per run.

## Who takes part

Five workloads issue ECTs, and a ledger service verifies and records each one. The
payment provider and the limit logic are outside the ECT exchange: the provider
knows nothing about ECTs, and the limit is enforced by the limit service itself.
The ECTs record what was decided and what is known about the result.

```mermaid
flowchart LR
    subgraph shop["Trust domain shop.example"]
        direction TB
        T["Triage agent"]
        A["Refund agent A<br/>first order"]
        B["Refund agent B<br/>second order"]
        R["Reconciliation agent"]
        L["Limit service<br/>one refund limit per case"]
        G[("Ledger<br/>hash-chained ECT store")]
    end
    P["Payment provider<br/>no ECTs"]

    T -- ECT --> G
    A -- ECT --> G
    B -- ECT --> G
    R -- ECT --> G
    L -- ECT --> G
    A -. "refund request,<br/>idempotency key = jti<br/>of the attempt record" .-> P
    R -. "query by<br/>idempotency key" .-> P
    R -- "open attempts<br/>(lookup by predecessor)" --> G
    L -- "corrections<br/>(lookup by predecessor)" --> G
```

## The rules

### States of an attempt

What the ledger states about the effect of an attempt. An outcome record is
corrected if another outcome record of the same attempt lists it in `pred`; the
effect is the one stated by the outcome records that are not corrected.

```mermaid
flowchart LR
    S(( )) -- "attempt record<br/>(intended)" --> O
    O["Open<br/>effect undetermined"]:::undetermined
    P["Performed"]:::performed
    N["Not performed"]:::notperformed
    X["Contradictory<br/>effect undetermined"]:::undetermined

    O -- "unknown-outcome record<br/>(unknown)" --> O
    O -- "outcome record<br/>(performed)" --> P
    O -- "outcome record<br/>(not_performed)" --> N
    N -- "correcting outcome record:<br/>names the attempt and<br/>the record it corrects" --> P
    P -- "correcting<br/>outcome record" --> N
    P -- "second outcome record that<br/>does not name the first" --> X
    N -- "second outcome record that<br/>does not name the first" --> X

    classDef undetermined fill:#e5e7eb,stroke:#4b5563,color:#111827
    classDef performed fill:#bbf7d0,stroke:#166534,color:#111827
    classDef notperformed fill:#fecaca,stroke:#991b1b,color:#111827
```

An unknown-outcome record does not close an attempt. It shows that the missing
result was noticed.

### What the reconciliation agent does with an open attempt

The answer "no refund under this key" shows only that there is none so far.
While the request can still take effect there is no outcome record, and the
reservation stays held. When the refund is recorded as not performed, the record
names the ground for taking the request as unable to arrive (in the example the
extension claim `example.shop.not_performed_ground`), so that an auditor can
examine the decision.

```mermaid
flowchart TD
    S(["Open attempt found in the ledger"]) --> Q["Ask the provider about<br/>the idempotency key"]
    Q --> F{"Refund under<br/>this key?"}
    F -- yes --> OP["Outcome record: performed<br/>out_hash covers the provider's record"]
    OP --> SE(["Limit service settles the reservation"])
    F -- no --> C{"Can the request<br/>still take effect?"}
    C -- "yes, or not known" --> W["No outcome record.<br/>The attempt stays open,<br/>the reservation stays held."]
    W -- "ask again later" --> Q
    C -- "no: the provider no longer<br/>accepts a request under the key" --> ON["Outcome record: not_performed<br/>out_hash covers the provider's answer"]
    ON --> RE(["Limit service releases the reservation"])
    RE --> K["Keep asking the provider<br/>for as long as deployment policy says"]
    K --> F2{"Refund under this key<br/>after all?"}
    F2 -- no --> E(["Nothing to correct"])
    F2 -- yes --> CO["Correcting outcome record: performed<br/>pred lists the attempt and<br/>the not_performed record"]
    CO --> LU(["Limit service records the late use<br/>pred lists the correction and the release"])
```

The lower part of the chart is reached only when the decision "the request can
no longer take effect" was wrong. The run `request-late` shows that case.

### States of a reservation

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Held: reserve_refund_limit<br/>(performed)
    [*] --> Refused: reserve_refund_limit<br/>(not_performed)
    Held --> Held: attempt is open
    Held --> Settled: settle_refund_limit<br/>after outcome performed
    Held --> Released: release_refund_limit<br/>after outcome not_performed
    Released --> LateUse: record_late_refund_use<br/>after a correction
    Refused --> [*]
    Settled --> [*]

    Held: Held<br/>amount counts against the limit
    Settled: Settled<br/>amount spent
    Released: Released<br/>amount free again
    LateUse: Late use recorded<br/>amount spent without being held
    Refused: Refused<br/>agent hands over to a person
```

On a reservation ECT, `exec_status` refers to the reservation: `performed` means
the amount was reserved, `not_performed` that it was not. Whether the refund took
place is stated only by the attempt and outcome records of `issue_refund`.

## Run 1: the response is lost

`cargo run --example refund`. This is the figure in the draft, task-401 to
task-408.

```mermaid
sequenceDiagram
    autonumber
    participant L as Limit service
    participant A as Refund agent A
    participant P as Payment provider
    participant R as Reconciliation agent
    participant G as Ledger

    L->>G: task-402 reserve_refund_limit, performed
    Note over L,A: 80.00 of 100.00 held
    A->>G: task-404 issue_refund, intended
    Note over A,G: the attempt is recorded before the request leaves
    A->>P: refund request, key = jti of task-404
    Note over P: refund executed
    P--xA: response lost
    A->>G: task-405 issue_refund, unknown
    Note over R,G: task-404 is open, effect undetermined
    R->>G: which attempts are open?
    G-->>R: task-404
    R->>P: refund under this key?
    P-->>R: yes, order-7001, 80.00
    R->>G: task-407 issue_refund, performed (pred 404, 405)
    Note over G: task-404 is closed
    L->>G: task-408 settle_refund_limit (pred 402, 407)
    Note over L: 80.00 spent
```

```mermaid
flowchart TD
    t401["task-401<br/>classify_refund_case"]
    t402["task-402<br/>reserve_refund_limit<br/>performed"]:::performed
    t403["task-403<br/>reserve_refund_limit<br/>not_performed"]:::notperformed
    t404(["task-404<br/>issue_refund<br/>intended"]):::intended
    t405["task-405<br/>issue_refund<br/>unknown"]:::unknown
    t406["task-406<br/>escalate_to_human"]
    t407["task-407<br/>issue_refund<br/>performed"]:::performed
    t408["task-408<br/>settle_refund_limit"]

    t401 --> t402 & t403
    t402 --> t404
    t403 --> t406
    t404 --> t405
    t404 & t405 --> t407
    t402 & t407 --> t408

    classDef intended fill:#fde68a,stroke:#92400e,color:#111827
    classDef unknown fill:#e5e7eb,stroke:#4b5563,color:#111827
    classDef performed fill:#bbf7d0,stroke:#166534,color:#111827
    classDef notperformed fill:#fecaca,stroke:#991b1b,color:#111827
```

In the record graphs an arrow points from a task to a task that lists it in
`pred`. Rounded boxes are attempt records. Colors show `exec_status`: yellow
`intended`, grey `unknown`, green `performed`, red `not_performed`; a task without
`exec_status` has no color.

## Run 2: the request is lost

`cargo run --example refund -- request-lost`. Same eight tasks, but task-407 is
recorded only after the provider no longer accepts a request under the key.

```mermaid
sequenceDiagram
    autonumber
    participant L as Limit service
    participant A as Refund agent A
    participant P as Payment provider
    participant R as Reconciliation agent
    participant G as Ledger

    L->>G: task-402 reserve_refund_limit, performed
    A->>G: task-404 issue_refund, intended
    A--xP: refund request, lost on the way
    Note over A,P: timeout, the same as in run 1
    A->>G: task-405 issue_refund, unknown
    R->>G: which attempts are open?
    G-->>R: task-404
    R->>P: refund under this key?
    P-->>R: none so far
    rect rgba(250, 204, 21, 0.18)
        Note over R,G: not a result, the request can still arrive
        Note over L,G: no outcome record, task-404 stays open, 80.00 stay held
    end
    Note over A,R: the provider stops accepting requests under this key
    R->>P: refund under this key?
    P-->>R: none, and the key is closed
    R->>G: task-407 issue_refund, not_performed (pred 404, 405)
    L->>G: task-408 release_refund_limit (pred 402, 407)
    Note over L: 80.00 free again
```

```mermaid
flowchart TD
    t401["task-401<br/>classify_refund_case"]
    t402["task-402<br/>reserve_refund_limit<br/>performed"]:::performed
    t403["task-403<br/>reserve_refund_limit<br/>not_performed"]:::notperformed
    t404(["task-404<br/>issue_refund<br/>intended"]):::intended
    t405["task-405<br/>issue_refund<br/>unknown"]:::unknown
    t406["task-406<br/>escalate_to_human"]
    t407["task-407<br/>issue_refund<br/>not_performed"]:::notperformed
    t408["task-408<br/>release_refund_limit"]

    t401 --> t402 & t403
    t402 --> t404
    t403 --> t406
    t404 --> t405
    t404 & t405 --> t407
    t402 & t407 --> t408

    classDef intended fill:#fde68a,stroke:#92400e,color:#111827
    classDef unknown fill:#e5e7eb,stroke:#4b5563,color:#111827
    classDef performed fill:#bbf7d0,stroke:#166534,color:#111827
    classDef notperformed fill:#fecaca,stroke:#991b1b,color:#111827
```

## Run 3: the request arrives late

`cargo run --example refund -- request-late`. The deployment's rule is that a
request which has not arrived after one hour does not arrive any more. In this
run the rule is wrong. Nothing is withdrawn from the ledger: task-409 corrects
task-407, and task-410 records that the refund used an amount that had already
been released.

```mermaid
sequenceDiagram
    autonumber
    participant L as Limit service
    participant A as Refund agent A
    participant P as Payment provider
    participant R as Reconciliation agent
    participant G as Ledger

    L->>G: task-402 reserve_refund_limit, performed
    A->>G: task-404 issue_refund, intended
    A-)P: refund request, held up on the way
    Note over A,P: timeout, the same as in run 1
    A->>G: task-405 issue_refund, unknown
    R->>P: refund under this key?
    P-->>R: none so far
    Note over P,G: one hour later, still none: the deployment takes the request as lost
    R->>G: task-407 issue_refund, not_performed (pred 404, 405)
    L->>G: task-408 release_refund_limit (pred 402, 407)
    Note over L: 80.00 free again
    rect rgba(248, 113, 113, 0.18)
        Note over A,R: the held-up request arrives, refund executed
        R->>P: refund under this key? (keeps asking)
        P-->>R: yes, order-7001, 80.00
        R->>G: task-409 issue_refund, performed (pred 404, 407)
        Note over R,G: task-407 is corrected, the ledger now states: performed
        L->>G: which records list task-407?
        G-->>L: task-408, task-409
        L->>G: task-410 record_late_refund_use (pred 409, 408)
        Note over L,A: 80.00 spent, limit checked again
    end
```

```mermaid
flowchart TD
    t401["task-401<br/>classify_refund_case"]
    t402["task-402<br/>reserve_refund_limit<br/>performed"]:::performed
    t403["task-403<br/>reserve_refund_limit<br/>not_performed"]:::notperformed
    t404(["task-404<br/>issue_refund<br/>intended"]):::intended
    t405["task-405<br/>issue_refund<br/>unknown"]:::unknown
    t406["task-406<br/>escalate_to_human"]
    t407["task-407<br/>issue_refund<br/>not_performed<br/>corrected by task-409"]:::corrected
    t408["task-408<br/>release_refund_limit"]
    t409["task-409<br/>issue_refund<br/>performed<br/>corrects task-407"]:::performed
    t410["task-410<br/>record_late_refund_use"]

    t401 --> t402 & t403
    t402 --> t404
    t403 --> t406
    t404 --> t405
    t404 & t405 --> t407
    t402 & t407 --> t408
    t404 & t407 --> t409
    t409 & t408 --> t410

    classDef intended fill:#fde68a,stroke:#92400e,color:#111827
    classDef unknown fill:#e5e7eb,stroke:#4b5563,color:#111827
    classDef performed fill:#bbf7d0,stroke:#166534,color:#111827
    classDef notperformed fill:#fecaca,stroke:#991b1b,color:#111827
    classDef corrected fill:#fecaca,stroke:#991b1b,color:#111827,stroke-dasharray:6 4
```

The dashed box is an outcome record that another outcome record corrects. It
stays in the ledger and still verifies; it no longer states the effect of
task-404.
