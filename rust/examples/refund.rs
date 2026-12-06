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
//! cargo run --example refund -- request-late  # variant: the request arrives late
//! ```
//!
//! In all runs the refund agent sees the same thing, a timeout. It cannot
//! tell the cases apart, so it records an attempt before it sends the
//! request and an unknown outcome afterwards. A reconciliation agent later
//! asks the provider and closes the attempt.
//!
//! When the provider has no refund under the key, that shows only that
//! there is none so far: the request can still arrive, unless it can no
//! longer take effect. The outcome record that states "not performed" names
//! the ground for that conclusion in an extension claim. In `request-lost` the
//! attempt stays open and the reservation held until the provider stops
//! accepting requests under the key. In `request-late` the deployment decides
//! too early that the request cannot arrive any more: the refund is recorded
//! as not performed, the reservation is released, and the request arrives
//! after all. A correcting outcome record then states what happened, and the
//! limit service records the late use of the limit (draft, "Corrected
//! Outcome Records").
//!
//! The payment provider and the limit service are simulated in this file.
//! Neither is part of the ECT exchange: the provider knows nothing about
//! ECTs, and the limit service enforces the limit itself. The ECTs record
//! what was decided and what is known about the result.
//!
//! The variants are not in the draft's figure. The action names
//! `release_refund_limit` and `record_late_refund_use` are this example's
//! choice.

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use wimse_ect::ledger::Ledger;
use wimse_ect::{hash_b64, issue, new_id, Claims, Error, Jwks, KeyInfo, Signer, VerifyOptions};

/// The ledger service that verifies and records every ECT.
const LEDGER: &str = "spiffe://shop.example/service/ledger";

const TRIAGE: &str = "spiffe://shop.example/agent/triage";
const LIMIT: &str = "spiffe://shop.example/service/refund-limit";
const REFUND_A: &str = "spiffe://shop.example/agent/refund-a";
const REFUND_B: &str = "spiffe://shop.example/agent/refund-b";
const RECONCILE: &str = "spiffe://shop.example/agent/reconcile";

/// Extension claim of this example: why a request recorded as not performed
/// is taken as unable to take effect any more.
const NOT_PERFORMED_GROUND: &str = "example.shop.not_performed_ground";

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
    /// The request is held up on the way and reaches the provider later.
    RequestLate,
}

/// What the provider says when it is asked about an idempotency key.
enum Answer {
    /// It executed a refund under this key.
    Refunded(ProviderRecord),
    /// It has no refund under this key. A request with this key can still
    /// arrive and would be executed.
    NoneSoFar,
    /// It has no refund under this key and no longer accepts a request with
    /// it.
    NoneAndClosed,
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
    /// A request that is held up on the way.
    in_transit: Option<ProviderRecord>,
    /// Idempotency keys under which the provider no longer accepts a request.
    closed: BTreeSet<String>,
}

impl Provider {
    /// Refund `amount_cents` for `order`. A request with an idempotency key
    /// the provider has seen before is not executed a second time.
    fn refund(&mut self, idempotency_key: &str, order: &str, amount_cents: u32) -> Result<ProviderRecord, Timeout> {
        let fault = self.fault.take();
        if fault == Some(Fault::RequestLost) {
            return Err(Timeout);
        }
        if fault == Some(Fault::RequestLate) {
            self.in_transit = Some(ProviderRecord {
                idempotency_key: idempotency_key.to_string(),
                order: order.to_string(),
                amount_cents,
            });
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

    /// A request that was held up arrives. The provider executes it unless
    /// it no longer accepts requests under its key. Returns whether a refund
    /// was executed.
    fn deliver_delayed(&mut self) -> bool {
        match self.in_transit.take() {
            Some(r) if !self.closed.contains(&r.idempotency_key) => {
                self.records.entry(r.idempotency_key.clone()).or_insert(r);
                true
            }
            _ => false,
        }
    }

    /// The provider stops accepting requests under this key. With a real
    /// provider this is, for example, the end of the period in which it
    /// accepts a request, or a cancellation it confirms.
    fn close(&mut self, idempotency_key: &str) {
        self.closed.insert(idempotency_key.to_string());
    }

    /// The provider's answer to a query for an idempotency key.
    fn query(&self, idempotency_key: &str) -> Answer {
        match self.lookup(idempotency_key) {
            Some(r) => Answer::Refunded(r.clone()),
            None if self.closed.contains(idempotency_key) => Answer::NoneAndClosed,
            None => Answer::NoneSoFar,
        }
    }

    /// The octets of the provider's answer to a query that found nothing.
    fn no_record_octets(idempotency_key: &str, closed: bool) -> Vec<u8> {
        let status = if closed { "no_such_refund_key_closed" } else { "no_such_refund" };
        format!("{{\"idempotency_key\":\"{idempotency_key}\",\"status\":\"{status}\"}}").into_bytes()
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

    /// A refund took place after its reservation had been released: the
    /// amount is spent without being held first. Returns whether the limit
    /// is exceeded as a result.
    fn spend_released(&mut self, amount_cents: u32) -> bool {
        self.spent_cents += amount_cents;
        self.spent_cents + self.held_cents > self.limit_cents
    }
}

/// What the ledger says about the effect of an attempt.
#[derive(Debug, PartialEq)]
enum Effect {
    /// No outcome record: undetermined.
    Open,
    Performed,
    NotPerformed,
    /// Outcome records that contradict each other and that no further
    /// outcome record corrects: undetermined.
    Contradictory,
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

    /// The outcome records of an attempt: the ECTs with the same `exec_act`,
    /// an explicit `exec_status` of `performed` or `not_performed`, and the
    /// attempt's `jti` in `pred` (draft, "Attempt and Outcome Records").
    fn outcome_records(&self, attempt: &Claims) -> Vec<Claims> {
        self.ledger
            .successors(&attempt.jti)
            .into_iter()
            .filter_map(|e| self.ledger.claims(&e.jti))
            .filter(|c| {
                c.exec_act == attempt.exec_act
                    && matches!(c.exec_status.as_deref(), Some("performed") | Some("not_performed"))
            })
            .collect()
    }

    /// The open attempts: attempt records for which the ledger holds no
    /// outcome record.
    fn open_attempts(&self) -> Vec<Claims> {
        self.ledger
            .entries()
            .iter()
            .filter_map(|e| self.ledger.claims(&e.jti))
            .filter(|c| c.exec_status.as_deref() == Some("intended"))
            .filter(|attempt| self.outcome_records(attempt).is_empty())
            .collect()
    }

    /// The effect of an attempt as the ledger states it. An outcome record
    /// is corrected if another outcome record of the same attempt lists it
    /// in `pred`; the effect is the one stated by the outcome records that
    /// are not corrected (draft, "Corrected Outcome Records").
    fn effect(&self, attempt_jti: &str) -> Effect {
        let Some(attempt) = self.ledger.claims(attempt_jti) else {
            return Effect::Open;
        };
        let outcomes = self.outcome_records(&attempt);
        let mut stated = outcomes
            .iter()
            .filter(|o| !outcomes.iter().any(|other| other.pred.contains(&o.jti)))
            .map(|o| o.exec_status.as_deref() == Some("performed"));
        match stated.next() {
            None => Effect::Open,
            Some(first) if stated.any(|s| s != first) => Effect::Contradictory,
            Some(true) => Effect::Performed,
            Some(false) => Effect::NotPerformed,
        }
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

    // Two things the ledger service is shown while task-404 has not expired;
    // the result is reported with the other checks. The same token again is
    // a repeated presentation: accepted, not recorded a second time. A
    // different ECT with a `jti` the ledger already holds is rejected.
    let len = w.ledger.len();
    let presented_again = w.submit(&attempt_token).map_err(e)? && w.ledger.len() == len;
    let mut forged = attempt.clone();
    forged.exec_status = Some("performed".into());
    let forged_token = w.sign(&forged).map_err(e)?;
    let forged_rejected = w.submit(&forged_token) == Err(Error::DuplicateJti(t404.clone()));

    // task-406: refund agent B got no reservation and hands over to a person.
    let mut c = w.task(REFUND_B, "escalate_to_human", &[&t403]);
    c.inp_hash = Some(hash_b64(format!("{{\"order\":\"{order_b}\",\"amount_cents\":{amount_b}}}").as_bytes()));
    w.record("task-406", c).map_err(e)?;

    // task-407: the reconciliation agent finds the open attempt in the ledger
    // and asks the provider about that idempotency key. The outcome record
    // lists the attempt and the unknown-outcome record, and its `out_hash`
    // covers what the provider answered.
    let open = w.open_attempts();
    let [open_attempt] = open.as_slice() else {
        return Err(format!("expected one open attempt, found {}", open.len()));
    };
    let key = open_attempt.jti.clone();
    let mut answer = provider.query(&key);
    let mut held_while_open = true;
    if matches!(answer, Answer::NoneSoFar) {
        // "No refund under this key" shows only that there is none so far.
        // The request can still arrive, so the refund is not recorded as
        // not performed yet.
        println!("     provider has no refund under this key; a request with it can still arrive");
        match fault {
            Fault::RequestLate => {
                // This deployment's rule: a request that has not arrived one
                // hour after it was sent does not arrive any more. In this
                // run the rule is wrong.
                w.now += 3600;
                answer = provider.query(&key);
                println!("     one hour later, still no refund: the deployment takes the request as lost");
            }
            _ => {
                // No outcome record. The attempt stays open and the
                // reservation held until the provider no longer accepts a
                // request under the key.
                w.print_open();
                held_while_open = w.open_attempts().len() == 1 && limit.held_cents == amount_a;
                println!("     reservation of task-402 stays held");
                w.now += 3600;
                provider.close(&key);
                answer = provider.query(&key);
                println!("     provider no longer accepts a request under this key");
            }
        }
    }
    let mut outcome = w.task(RECONCILE, "issue_refund", &[&key, &t405]);
    match &answer {
        Answer::Refunded(r) => {
            outcome.exec_status = Some("performed".into());
            outcome.out_hash = Some(hash_b64(&r.octets()));
        }
        Answer::NoneSoFar | Answer::NoneAndClosed => {
            outcome.exec_status = Some("not_performed".into());
            let closed = matches!(answer, Answer::NoneAndClosed);
            outcome.out_hash = Some(hash_b64(&Provider::no_record_octets(&key, closed)));
            // The ground on which the request is taken as unable to take
            // effect any more, for an auditor. With a closed key it is the
            // provider's statement, which `out_hash` covers. Otherwise it is
            // this deployment's rule, named in an extension claim.
            let ground = if closed { "provider_closed_key" } else { "no_arrival_within_3600s" };
            outcome.ect_ext = Some(Map::from_iter([(NOT_PERFORMED_GROUND.to_string(), Value::from(ground))]));
            println!("     ground for not_performed: {ground}");
        }
    }
    let (_, t407) = w.record("task-407", outcome).map_err(e)?;
    if let Answer::Refunded(r) = &answer {
        println!("     provider record found: {} refunded, {} cents", r.order, r.amount_cents);
    }
    w.print_open();

    // task-408: the limit service settles or releases the reservation, on
    // the basis of the outcome record.
    let c = match &answer {
        Answer::Refunded(_) => {
            limit.settle(amount_a);
            w.task(LIMIT, "settle_refund_limit", &[&t402, &t407])
        }
        Answer::NoneSoFar | Answer::NoneAndClosed => {
            limit.release(amount_a);
            w.task(LIMIT, "release_refund_limit", &[&t402, &t407])
        }
    };
    let (_, t408) = w.record("task-408", c).map_err(e)?;

    // The outcome record that states the effect of task-404 at the end.
    let mut final_outcome = t407.clone();
    let mut late_use = None;
    let mut effect_before_correction = None;
    if fault == Fault::RequestLate {
        effect_before_correction = Some(w.effect(&t404));

        // The request arrives after all, and the provider executes it.
        let executed = provider.deliver_delayed();
        println!("     the held-up request reaches the provider: refund executed = {executed}");

        // task-409: the reconciliation agent keeps asking the provider about
        // attempts that were recorded as not performed. It now finds a
        // refund and issues a correcting outcome record, which lists the
        // attempt and the outcome record it corrects.
        w.now += 86_400;
        if let Answer::Refunded(r) = provider.query(&key) {
            let mut c = w.task(RECONCILE, "issue_refund", &[&key, &t407]);
            c.exec_status = Some("performed".into());
            c.out_hash = Some(hash_b64(&r.octets()));
            let (_, t409) = w.record("task-409", c).map_err(e)?;
            println!("     provider record found: {} refunded, {} cents; task-407 is corrected", r.order, r.amount_cents);

            // task-410: the limit service looks for outcome records that
            // list the one it relied on. It records that the refund used an
            // amount it had already released.
            let relied_on = w.ledger.claims(&t407).ok_or("task-407 is not in the ledger")?;
            let corrected = w.ledger.successors(&t407).into_iter().any(|e| {
                w.ledger.claims(&e.jti).is_some_and(|c| {
                    c.exec_act == relied_on.exec_act
                        && matches!(c.exec_status.as_deref(), Some("performed") | Some("not_performed"))
                })
            });
            if corrected {
                let exceeded = limit.spend_released(amount_a);
                let c = w.task(LIMIT, "record_late_refund_use", &[&t409, &t408]);
                let (_, t410) = w.record("task-410", c).map_err(e)?;
                println!("     limit exceeded by the late refund: {exceeded}");
                late_use = Some(t410);
            }
            final_outcome = t409;
        }
    }

    println!("\nChecks:\n");

    check(granted_a && !granted_b, "the first reservation was granted, the second refused while the first was held")?;
    check(w.open_attempts().is_empty(), "no attempt is open at the end")?;
    match fault {
        Fault::ResponseLost => {
            check(provider.records.len() == 1, "the provider executed one refund")?;
            check(limit.spent_cents == amount_a && limit.held_cents == 0, "the limit shows the refund as spent")?;
        }
        Fault::RequestLost => {
            check(held_while_open, "while the request could still arrive, the attempt was open and the reservation held")?;
            check(w.effect(&t404) == Effect::NotPerformed, "the ledger states that the refund was not performed")?;
            check(provider.records.is_empty(), "the provider executed no refund")?;
            check(limit.spent_cents == 0 && limit.held_cents == 0, "the reservation was released")?;
        }
        Fault::RequestLate => {
            check(
                effect_before_correction == Some(Effect::NotPerformed),
                "before the correction the ledger stated that the refund was not performed",
            )?;
            check(w.effect(&t404) == Effect::Performed, "after the correction it states that the refund was performed")?;
            check(provider.records.len() == 1, "the provider executed one refund")?;
            check(late_use.is_some(), "the limit service recorded the late use, naming the correction and the release")?;
            check(limit.spent_cents == amount_a && limit.held_cents == 0, "the limit shows the refund as spent")?;
        }
    }
    if fault == Fault::ResponseLost {
        check(w.effect(&t404) == Effect::Performed, "the ledger states that the refund was performed")?;
    }

    check(presented_again, "task-404 presented again is recognized and not recorded twice")?;
    check(forged_rejected, "a different ECT with the jti of task-404 is rejected")?;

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
    let expected_len = if fault == Fault::RequestLate { 10 } else { 8 };
    check(
        verified.len() == expected_len,
        &format!("the archived ledger verifies: {expected_len} ECTs, hash chain intact"),
    )?;

    // The auditor recomputes `out_hash` of the outcome record that is not
    // corrected from what the provider says about the idempotency key.
    let expected = match provider.query(&t404) {
        Answer::Refunded(r) => hash_b64(&r.octets()),
        Answer::NoneSoFar => hash_b64(&Provider::no_record_octets(&t404, false)),
        Answer::NoneAndClosed => hash_b64(&Provider::no_record_octets(&t404, true)),
    };
    let recorded = restored.claims(&final_outcome).and_then(|c| c.out_hash);
    check(
        recorded == Some(expected),
        &format!("out_hash of {} matches the provider's record", w.label(&final_outcome)),
    )?;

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
        Some("request-late") => Fault::RequestLate,
        Some(other) => {
            eprintln!("unknown argument `{other}`; use `response-lost` (default), `request-lost` or `request-late`");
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
