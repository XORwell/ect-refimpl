//! Refunds through an external payment provider, with a lost response.
//!
//! Plays the use case "Refunds through an External Payment Provider" of
//! draft-nennemann-wimse-ect (figure "Refund Workflow with a Lost Response",
//! task-401 to task-408) against a hash-chained ledger and checks every claim
//! it prints. The program exits with an error if one of the checks fails.
//!
//! ```text
//! cargo run --example refund                  # the figure: the response is lost
//! cargo run --example refund -- request-lost  # variant: the request never arrives
//! ```
//!
//! In both runs the refund agent sees the same thing, a timeout. It cannot
//! tell the two cases apart, so it records an attempt before it sends the
//! request and an unknown outcome afterwards. A reconciliation agent later
//! asks the provider and closes the attempt.
//!
//! The payment provider and the limit service are simulated in this file.
//! Neither is part of the ECT exchange: the provider knows nothing about
//! ECTs, and the limit service enforces the limit itself. The ECTs record
//! what was decided and what is known about the result.
//!
//! The variant `request-lost` is not in the draft's figure. Its last task
//! uses the action name `release_refund_limit`, which this example chose.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use wimse_ect::ledger::Ledger;
use wimse_ect::{hash_b64, issue, new_id, Claims, Error, Jwks, KeyInfo, Signer, VerifyOptions};

/// The ledger service that verifies and records every ECT.
const LEDGER: &str = "spiffe://shop.example/service/ledger";

const TRIAGE: &str = "spiffe://shop.example/agent/triage";
const LIMIT: &str = "spiffe://shop.example/service/refund-limit";
const REFUND_A: &str = "spiffe://shop.example/agent/refund-a";
const REFUND_B: &str = "spiffe://shop.example/agent/refund-b";
const RECONCILE: &str = "spiffe://shop.example/agent/reconcile";

/// Lifetime of an ECT in seconds.
const TTL: i64 = 600;

// ---------------------------------------------------------------------------
// Outside the ECT exchange: the payment provider
// ---------------------------------------------------------------------------

/// What happens to the next refund request.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    /// The provider executes the refund; the response does not arrive.
    ResponseLost,
    /// The request does not reach the provider.
    RequestLost,
}

/// The provider's own record of a refund.
#[derive(Clone)]
struct ProviderRecord {
    idempotency_key: String,
    order: String,
    amount_cents: u32,
}

impl ProviderRecord {
    /// The octets that an auditor can reproduce from the provider's record,
    /// and that `out_hash` of the outcome record covers.
    fn octets(&self) -> Vec<u8> {
        format!(
            "{{\"idempotency_key\":\"{}\",\"order\":\"{}\",\"amount_cents\":{},\"status\":\"refunded\"}}",
            self.idempotency_key, self.order, self.amount_cents
        )
        .into_bytes()
    }
}

/// The caller did not get a response. It does not learn why.
struct Timeout;

#[derive(Default)]
struct Provider {
    records: BTreeMap<String, ProviderRecord>,
    fault: Option<Fault>,
}

impl Provider {
    /// Refund `amount_cents` for `order`. A request with an idempotency key
    /// the provider has seen before is not executed a second time.
    fn refund(&mut self, idempotency_key: &str, order: &str, amount_cents: u32) -> Result<ProviderRecord, Timeout> {
        let fault = self.fault.take();
        if fault == Some(Fault::RequestLost) {
            return Err(Timeout);
        }
        let record = self
            .records
            .entry(idempotency_key.to_string())
            .or_insert_with(|| ProviderRecord {
                idempotency_key: idempotency_key.to_string(),
                order: order.to_string(),
                amount_cents,
            })
            .clone();
        if fault == Some(Fault::ResponseLost) {
            return Err(Timeout);
        }
        Ok(record)
    }

    /// The provider's record for an idempotency key, if it has one.
    fn lookup(&self, idempotency_key: &str) -> Option<&ProviderRecord> {
        self.records.get(idempotency_key)
    }

    /// The octets of the provider's answer to a query that found nothing.
    fn no_record_octets(idempotency_key: &str) -> Vec<u8> {
        format!("{{\"idempotency_key\":\"{idempotency_key}\",\"status\":\"no_such_refund\"}}").into_bytes()
    }
}

// ---------------------------------------------------------------------------
// Outside the ECT exchange: the limit service
// ---------------------------------------------------------------------------

/// Decides on every use of the refund limit of one support case, in sequence.
struct LimitService {
    limit_cents: u32,
    held_cents: u32,
    spent_cents: u32,
}

impl LimitService {
    fn reserve(&mut self, amount_cents: u32) -> bool {
        if self.spent_cents + self.held_cents + amount_cents > self.limit_cents {
            return false;
        }
        self.held_cents += amount_cents;
        true
    }

    /// The refund took place: the held amount is spent.
    fn settle(&mut self, amount_cents: u32) {
        self.held_cents -= amount_cents;
        self.spent_cents += amount_cents;
    }

    /// The refund did not take place: the held amount is free again.
    fn release(&mut self, amount_cents: u32) {
        self.held_cents -= amount_cents;
    }
}

// ---------------------------------------------------------------------------
// The ECT side
// ---------------------------------------------------------------------------

/// The workloads, their keys, the ledger and a clock.
struct World {
    signers: BTreeMap<&'static str, Signer>,
    keys: Jwks,
    ledger: Ledger,
    now: i64,
    wid: String,
    /// The figure's task names by `jti`, for the output.
    labels: BTreeMap<String, &'static str>,
}

impl World {
    fn new() -> World {
        let mut signers = BTreeMap::new();
        let mut keys = Jwks::default();
        for iss in [TRIAGE, LIMIT, REFUND_A, REFUND_B, RECONCILE] {
            let kid = format!("{}-key", iss.rsplit('/').next().unwrap_or(iss));
            let signer = Signer::generate(kid.clone());
            // `subject` binds the key to one workload identity: a token signed
            // with this key and another `iss` is rejected.
            keys.insert(
                kid,
                KeyInfo {
                    key: signer.verifying_key(),
                    alg: "ES256".into(),
                    revoked: false,
                    subject: Some(iss.into()),
                },
            );
            signers.insert(iss, signer);
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(1_800_000_000);
        World { signers, keys, ledger: Ledger::new(), now, wid: new_id(), labels: BTreeMap::new() }
    }

    /// A claim set for a task of this workflow, issued now by `iss`.
    fn task(&self, iss: &str, exec_act: &str, pred: &[&str]) -> Claims {
        let mut c = Claims::new(iss, LEDGER, exec_act, self.now, TTL);
        c.wid = Some(self.wid.clone());
        c.pred = pred.iter().map(|p| p.to_string()).collect();
        c
    }

    fn sign(&self, c: &Claims) -> Result<String, Error> {
        issue(&self.signers[c.iss.as_str()], c)
    }

    /// Sign `c`, have the ledger verify and record it, and print the entry.
    /// Returns the token and the `jti`.
    fn record(&mut self, label: &'static str, c: Claims) -> Result<(String, String), Error> {
        let token = self.sign(&c)?;
        self.submit(&token)?;
        self.labels.insert(c.jti.clone(), label);
        let seq = self.ledger.len();
        let pred: Vec<&str> = c.pred.iter().map(|p| self.label(p)).collect();
        println!(
            "  #{seq} {label}  {:<22} {:<13} pred [{}]  {}",
            c.exec_act,
            c.exec_status.as_deref().unwrap_or("-"),
            pred.join(", "),
            c.iss.trim_start_matches("spiffe://shop.example/"),
        );
        self.now += 2;
        Ok((token, c.jti))
    }

    /// What the ledger service does with a token it receives: verify it
    /// (signature, issuer, audience, times, DAG rules against the ledger) and
    /// record it. Returns whether the ledger already held this very token.
    fn submit(&mut self, token: &str) -> Result<bool, Error> {
        let opts = VerifyOptions::live(LEDGER, self.now);
        let (verified, _) = self.ledger.verify_and_append(token, &self.keys, &opts, self.now)?;
        Ok(verified.known)
    }

    fn label<'a>(&'a self, jti: &'a str) -> &'a str {
        self.labels.get(jti).copied().unwrap_or(jti)
    }

    /// The open attempts: attempt records for which the ledger holds no
    /// outcome record, that is, no ECT with the same `exec_act`, an explicit
    /// `exec_status` of `performed` or `not_performed`, and the attempt's
    /// `jti` in `pred` (draft, "Attempt and Outcome Records").
    fn open_attempts(&self) -> Vec<Claims> {
        self.ledger
            .entries()
            .iter()
            .filter_map(|e| self.ledger.claims(&e.jti))
            .filter(|c| c.exec_status.as_deref() == Some("intended"))
            .filter(|attempt| {
                !self.ledger.successors(&attempt.jti).into_iter().any(|e| {
                    self.ledger.claims(&e.jti).is_some_and(|c| {
                        c.exec_act == attempt.exec_act
                            && matches!(c.exec_status.as_deref(), Some("performed") | Some("not_performed"))
                    })
                })
            })
            .collect()
    }

    fn print_open(&self) {
        let attempts = self.open_attempts();
        let open: Vec<&str> = attempts.iter().map(|c| self.label(&c.jti)).collect();
        if open.is_empty() {
            println!("     open attempts: none");
        } else {
            println!("     open attempts: {} (effect undetermined)", open.join(", "));
        }
    }
}

/// A check the demo makes about its own run.
fn check(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        println!("  ok   {what}");
        Ok(())
    } else {
        Err(format!("check failed: {what}"))
    }
}

fn run(fault: Fault) -> Result<(), String> {
    let e = |err: Error| err.to_string();
    let mut w = World::new();
    let mut provider = Provider::default();
    let mut limit = LimitService { limit_cents: 10_000, held_cents: 0, spent_cents: 0 };

    // One support case, two orders, one refund limit of 100.00 for the case.
    let (order_a, amount_a) = ("order-7001", 8_000);
    let (order_b, amount_b) = ("order-7002", 6_000);

    println!("Workflow {}", w.wid);
    println!("Ledger entries (#sequence number, task, exec_act, exec_status, pred, issuer):\n");

    // task-401: triage classifies the case.
    let mut c = w.task(TRIAGE, "classify_refund_case", &[]);
    c.inp_hash = Some(hash_b64(b"support case 5512: orders order-7001, order-7002"));
    c.out_hash = Some(hash_b64(b"refund both orders"));
    let (_, t401) = w.record("task-401", c).map_err(e)?;

    // task-402, task-403: the limit service decides on the two reservations
    // in sequence and records each decision. The second one does not fit
    // while the first one is held.
    let granted_a = limit.reserve(amount_a);
    let mut c = w.task(LIMIT, "reserve_refund_limit", &[&t401]);
    c.exec_status = Some(if granted_a { "performed" } else { "not_performed" }.into());
    let (_, t402) = w.record("task-402", c).map_err(e)?;

    let granted_b = limit.reserve(amount_b);
    let mut c = w.task(LIMIT, "reserve_refund_limit", &[&t401]);
    c.exec_status = Some(if granted_b { "performed" } else { "not_performed" }.into());
    let (_, t403) = w.record("task-403", c).map_err(e)?;

    // task-404: refund agent A has prepared the request. It records the
    // attempt before it sends anything, and uses the attempt's `jti` as the
    // idempotency key of the request.
    let mut attempt = w.task(REFUND_A, "issue_refund", &[&t402]);
    attempt.exec_status = Some("intended".into());
    let request = format!("{{\"order\":\"{order_a}\",\"amount_cents\":{amount_a}}}");
    attempt.inp_hash = Some(hash_b64(request.as_bytes()));
    let (attempt_token, t404) = w.record("task-404", attempt.clone()).map_err(e)?;

    // Only now does the request leave the organization.
    provider.fault = Some(fault);
    let response = provider.refund(&t404, order_a, amount_a);
    println!("     refund request sent with idempotency key = jti of task-404: no response");
    w.print_open();

    // task-405: the agent has no result. It does not guess; it records that
    // the outcome is unknown.
    if response.is_ok() {
        return Err("the demo expects the first request to time out".into());
    }
    let mut c = w.task(REFUND_A, "issue_refund", &[&t404]);
    c.exec_status = Some("unknown".into());
    let (_, t405) = w.record("task-405", c).map_err(e)?;
    w.print_open();

    // task-406: refund agent B got no reservation and hands over to a person.
    let mut c = w.task(REFUND_B, "escalate_to_human", &[&t403]);
    c.inp_hash = Some(hash_b64(format!("{{\"order\":\"{order_b}\",\"amount_cents\":{amount_b}}}").as_bytes()));
    w.record("task-406", c).map_err(e)?;

    // task-407: the reconciliation agent finds the open attempt in the ledger
    // and asks the provider for its record under that idempotency key. The
    // outcome record lists the attempt and the unknown-outcome record, and
    // its `out_hash` covers what the provider answered.
    let open = w.open_attempts();
    let [open_attempt] = open.as_slice() else {
        return Err(format!("expected one open attempt, found {}", open.len()));
    };
    let provider_record = provider.lookup(&open_attempt.jti).cloned();
    let mut outcome = w.task(RECONCILE, "issue_refund", &[&open_attempt.jti, &t405]);
    match &provider_record {
        Some(r) => {
            outcome.exec_status = Some("performed".into());
            outcome.out_hash = Some(hash_b64(&r.octets()));
        }
        None => {
            // The provider's answer is a result, so an outcome record may be
            // issued. A deployment has to make sure that the request cannot
            // still arrive after this answer.
            outcome.exec_status = Some("not_performed".into());
            outcome.out_hash = Some(hash_b64(&Provider::no_record_octets(&open_attempt.jti)));
        }
    }
    let (_, t407) = w.record("task-407", outcome).map_err(e)?;
    match &provider_record {
        Some(r) => println!("     provider record found: {} refunded, {} cents", r.order, r.amount_cents),
        None => println!("     provider has no refund under this key"),
    }
    w.print_open();

    // task-408: the limit service settles or releases the reservation, on
    // the basis of the outcome record.
    let c = match &provider_record {
        Some(_) => {
            limit.settle(amount_a);
            w.task(LIMIT, "settle_refund_limit", &[&t402, &t407])
        }
        None => {
            limit.release(amount_a);
            w.task(LIMIT, "release_refund_limit", &[&t402, &t407])
        }
    };
    w.record("task-408", c).map_err(e)?;

    println!("\nChecks:\n");

    check(granted_a && !granted_b, "the first reservation was granted, the second refused while the first was held")?;
    check(w.open_attempts().is_empty(), "no attempt is open at the end")?;
    match fault {
        Fault::ResponseLost => {
            check(provider.records.len() == 1, "the provider executed one refund")?;
            check(limit.spent_cents == amount_a && limit.held_cents == 0, "the limit shows the refund as spent")?;
        }
        Fault::RequestLost => {
            check(provider.records.is_empty(), "the provider executed no refund")?;
            check(limit.spent_cents == 0 && limit.held_cents == 0, "the reservation was released")?;
        }
    }

    // The same token again is a repeated presentation: accepted, not
    // recorded a second time.
    let len = w.ledger.len();
    let known = w.submit(&attempt_token).map_err(e)?;
    check(known && w.ledger.len() == len, "task-404 presented again is recognized and not recorded twice")?;

    // A different ECT with a `jti` the ledger already holds is rejected.
    let mut forged = attempt.clone();
    forged.exec_status = Some("performed".into());
    let forged_token = w.sign(&forged).map_err(e)?;
    check(
        w.submit(&forged_token) == Err(Error::DuplicateJti(t404.clone())),
        "a different ECT with the jti of task-404 is rejected",
    )?;

    // An outcome record whose attempt record the ledger does not hold.
    let missing = new_id();
    let mut orphan = w.task(RECONCILE, "issue_refund", &[&missing]);
    orphan.exec_status = Some("performed".into());
    let orphan_token = w.sign(&orphan).map_err(e)?;
    check(
        w.submit(&orphan_token) == Err(Error::UnknownParent(missing)),
        "an outcome record without its attempt record is rejected",
    )?;

    // An attempt record states no result, so it carries no `out_hash`.
    let mut early = w.task(REFUND_A, "issue_refund", &[&t402]);
    early.exec_status = Some("intended".into());
    early.out_hash = Some(hash_b64(b"a result nobody has seen"));
    check(
        matches!(w.sign(&early), Err(Error::BadClaim("exec_status", _))),
        "an attempt record with out_hash cannot be issued",
    )?;

    // A key is bound to one workload: refund agent B cannot issue the
    // outcome record in the name of the reconciliation agent.
    let mut wrong = w.task(RECONCILE, "issue_refund", &[&t404]);
    wrong.exec_status = Some("performed".into());
    let wrong_token = issue(&w.signers[REFUND_B], &wrong).map_err(e)?;
    check(
        matches!(w.submit(&wrong_token), Err(Error::IssuerMismatch { .. })),
        "an ECT signed with another workload's key is rejected",
    )?;

    // Long after the tokens have expired, an auditor verifies the whole
    // ledger: the hash chain, then every ECT at its own recording time.
    let archived = w.ledger.to_jsonl();
    let restored = Ledger::from_jsonl(&archived).map_err(e)?;
    let verified = restored.verify_archive(&w.keys, LEDGER, |_| {}).map_err(e)?;
    check(verified.len() == 8, "the archived ledger verifies: 8 ECTs, hash chain intact")?;

    // The auditor recomputes `out_hash` of the outcome record from what the
    // provider says about the idempotency key.
    let expected = match provider.lookup(&t404) {
        Some(r) => hash_b64(&r.octets()),
        None => hash_b64(&Provider::no_record_octets(&t404)),
    };
    let recorded = restored.claims(&t407).and_then(|c| c.out_hash);
    check(recorded == Some(expected), "out_hash of task-407 matches the provider's record")?;

    // Changing a recorded token breaks the chain.
    let tampered = archived.replacen(&attempt_token, &forged_token, 1);
    let tampered = Ledger::from_jsonl(&tampered).map_err(e)?;
    check(
        matches!(tampered.verify_chain(), Err(Error::LedgerTampered(_))),
        "a ledger in which task-404 was replaced does not verify",
    )?;

    Ok(())
}

fn main() -> ExitCode {
    let fault = match std::env::args().nth(1).as_deref() {
        None | Some("response-lost") => Fault::ResponseLost,
        Some("request-lost") => Fault::RequestLost,
        Some(other) => {
            eprintln!("unknown argument `{other}`; use `response-lost` (default) or `request-lost`");
            return ExitCode::from(2);
        }
    };
    match run(fault) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
