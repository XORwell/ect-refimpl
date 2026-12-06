use super::*;
use crate::dag::DagOptions;
use crate::ledger::Ledger;

const NOW: i64 = 1_791_000_000;
const AUD: &str = "spiffe://example.org/verifier";
const ISS: &str = "spiffe://example.org/agent/guardian";

fn setup() -> (Signer, Jwks) {
    let s = Signer::generate("k1");
    let mut j = Jwks::default();
    j.insert(
        "k1",
        KeyInfo {
            key: s.verifying_key(),
            alg: "ES256".into(),
            revoked: false,
            subject: Some(ISS.into()),
        },
    );
    (s, j)
}

fn claims() -> Claims {
    let mut c = Claims::new(ISS, AUD, "review_change", NOW, 600);
    c.wid = Some(new_id());
    c.inp_hash = Some(hash_b64(b"diff"));
    c
}

fn sign_raw(s: &Signer, header: &Value, payload: &Value) -> String {
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(payload.to_string())
    );
    let sig: Signature = s.key.sign(input.as_bytes());
    format!("{input}.{}", B64.encode(sig.to_bytes()))
}

fn live() -> VerifyOptions {
    VerifyOptions::live(AUD, NOW + 5)
}

#[test]
fn roundtrip_root_and_child() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let root = claims();
    let t = issue(&s, &root).unwrap();
    let (v, e) = ledger.verify_and_append(&t, &keys, &live(), NOW + 5).unwrap();
    assert_eq!(v.claims, root);
    assert_eq!(e.seq, 1);

    let mut child = claims();
    child.wid = root.wid.clone();
    child.pred = vec![root.jti.clone()];
    child.iat = NOW + 10;
    child.exp = NOW + 610;
    child.out_hash = Some(hash_b64(b"verdict"));
    let t2 = issue(&s, &child).unwrap();
    let (v2, _) = ledger
        .verify_and_append(&t2, &keys, &VerifyOptions::live(AUD, NOW + 12), NOW + 12)
        .unwrap();
    assert_eq!(v2.claims.pred, vec![root.jti.clone()]);
    ledger.verify_chain().unwrap();

    let back = Ledger::from_jsonl(&ledger.to_jsonl()).unwrap();
    assert_eq!(back.len(), 2);
    back.verify_archive(&keys, AUD, |_| {}).unwrap();
}

#[test]
fn header_rejections() {
    let (s, keys) = setup();
    let p = claims().to_json();
    let cases = [
        (json!({"alg": "ES256", "typ": "JWT", "kid": "k1"}), Error::BadTyp),
        (json!({"alg": "none", "typ": TYP, "kid": "k1"}), Error::AlgNotAllowed("none".into())),
        (json!({"alg": "HS256", "typ": TYP, "kid": "k1"}), Error::AlgNotAllowed("HS256".into())),
        (json!({"alg": "ES256", "typ": TYP, "kid": "nope"}), Error::UnknownKid("nope".into())),
    ];
    for (h, want) in cases {
        assert_eq!(verify(&sign_raw(&s, &h, &p), &keys, &live(), None).unwrap_err(), want);
    }
    assert!(matches!(
        verify("a.b", &keys, &live(), None).unwrap_err(),
        Error::Malformed(_)
    ));
}

#[test]
fn draft_01_names_and_legacy_typ() {
    let (s, keys) = setup();
    let c = claims();
    let t = issue(&s, &c).unwrap();
    let header: Value = serde_json::from_slice(&B64.decode(t.split('.').next().unwrap()).unwrap()).unwrap();
    assert_eq!(header["typ"], "exec+jwt");
    let mut with_ext = c.clone();
    with_ext.ect_ext = Some(json!({"com.example.trace_id": "abc123"}).as_object().unwrap().clone());
    let p = with_ext.to_json();
    assert_eq!(p["pred"], json!([]));
    assert_eq!(p["ect_ext"]["com.example.trace_id"], "abc123");
    assert!(p.get("par").is_none() && p.get("ext").is_none());
    // The -00 typ is still accepted.
    let legacy = sign_raw(&s, &json!({"alg": "ES256", "typ": TYP_LEGACY, "kid": "k1"}), &p);
    assert_eq!(verify(&legacy, &keys, &live(), None).unwrap().claims, with_ext);
    // A -00 payload (par instead of pred) lacks the required pred claim.
    let mut old = c.to_json();
    let preds = old.as_object_mut().unwrap().remove("pred").unwrap();
    old["par"] = preds;
    let t00 = sign_raw(&s, &json!({"alg": "ES256", "typ": TYP_LEGACY, "kid": "k1"}), &old);
    assert!(matches!(verify(&t00, &keys, &live(), None).unwrap_err(), Error::BadClaim("pred", _)));
}

#[test]
fn signature_and_key_rejections() {
    let (s, mut keys) = setup();
    let t = issue(&s, &claims()).unwrap();
    // Payload swapped after signing.
    let mut parts: Vec<String> = t.split('.').map(str::to_string).collect();
    let mut other = claims();
    other.exec_act = "something_else".into();
    parts[1] = B64.encode(other.to_json().to_string());
    assert_eq!(verify(&parts.join("."), &keys, &live(), None).unwrap_err(), Error::BadSignature);
    // Signed by another key under the same kid.
    let evil = Signer::generate("k1");
    assert_eq!(
        verify(&issue(&evil, &claims()).unwrap(), &keys, &live(), None).unwrap_err(),
        Error::BadSignature
    );
    // Issuer does not match the key's workload identity.
    let mut c = claims();
    c.iss = "spiffe://example.org/agent/maker".into();
    assert!(matches!(
        verify(&issue(&s, &c).unwrap(), &keys, &live(), None).unwrap_err(),
        Error::IssuerMismatch { .. }
    ));
    // Key's algorithm differs.
    let mut info = keys.resolve("k1").unwrap();
    info.alg = "ES384".into();
    keys.insert("k1", info.clone());
    assert!(matches!(verify(&t, &keys, &live(), None).unwrap_err(), Error::AlgMismatch { .. }));
    // Revoked.
    info.alg = "ES256".into();
    info.revoked = true;
    keys.insert("k1", info);
    assert_eq!(verify(&t, &keys, &live(), None).unwrap_err(), Error::KeyRevoked("k1".into()));
}

#[test]
fn audience_and_time() {
    let (s, keys) = setup();
    let t = issue(&s, &claims()).unwrap();
    assert_eq!(
        verify(&t, &keys, &VerifyOptions::live("spiffe://other", NOW), None).unwrap_err(),
        Error::WrongAudience("spiffe://other".into())
    );
    assert_eq!(
        verify(&t, &keys, &VerifyOptions::live(AUD, NOW + 700), None).unwrap_err(),
        Error::Expired
    );
    assert_eq!(
        verify(&t, &keys, &VerifyOptions::live(AUD, NOW - 100), None).unwrap_err(),
        Error::IssuedInFuture
    );
    let mut long = claims();
    long.exp = NOW + 5000;
    let t2 = issue(&s, &long).unwrap();
    assert_eq!(
        verify(&t2, &keys, &VerifyOptions::live(AUD, NOW + 1000), None).unwrap_err(),
        Error::IssuedTooLongAgo
    );
}

#[test]
fn archival_profile() {
    let (s, keys) = setup();
    let t = issue(&s, &claims()).unwrap();
    // Months later, live verification fails ...
    assert_eq!(
        verify(&t, &keys, &VerifyOptions::live(AUD, NOW + 10_000_000), None).unwrap_err(),
        Error::Expired
    );
    // ... archival verification against the recording time succeeds,
    verify(&t, &keys, &VerifyOptions::archival(AUD, NOW + 60), None).unwrap();
    // but not if it was recorded after it expired.
    assert_eq!(
        verify(&t, &keys, &VerifyOptions::archival(AUD, NOW + 700), None).unwrap_err(),
        Error::Expired
    );
}

#[test]
fn claim_rejections() {
    let (s, keys) = setup();
    let h = json!({"alg": "ES256", "typ": TYP, "kid": "k1"});
    let base = claims().to_json();
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut p = base.clone();
        f(&mut p);
        verify(&sign_raw(&s, &h, &p), &keys, &live(), None).unwrap_err()
    };
    assert!(matches!(mutate(&|p| { p.as_object_mut().unwrap().remove("exec_act"); }), Error::BadClaim("exec_act", _)));
    assert!(matches!(mutate(&|p| p["jti"] = "not-a-uuid".into()), Error::BadClaim("jti", _)));
    assert!(matches!(mutate(&|p| p["pred"] = "x".into()), Error::BadClaim("pred", _)));
    assert!(matches!(mutate(&|p| p["inp_hash"] = "abc".into()), Error::BadClaim("inp_hash", _)));
    assert!(matches!(mutate(&|p| p["iat"] = "now".into()), Error::BadClaim("iat", _)));
    assert!(matches!(
        mutate(&|p| p["ect_ext"] = json!({"a": {"b": {"c": {"d": {"e": {"f": 1}}}}}})),
        Error::BadClaim("ect_ext", _)
    ));
    assert!(matches!(
        mutate(&|p| p["ect_ext"] = json!({"blob": "x".repeat(5000)})),
        Error::BadClaim("ect_ext", _)
    ));
    let jti = base["jti"].clone();
    assert!(matches!(mutate(&|p| p["pred"] = json!([jti.clone()])), Error::BadClaim("pred", _)));
    // issue() refuses malformed claims too.
    let mut c = claims();
    c.exp = c.iat;
    assert!(issue(&s, &c).is_err());
}

#[test]
fn dag_rejections() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let root = claims();
    let t = issue(&s, &root).unwrap();
    ledger.verify_and_append(&t, &keys, &live(), NOW).unwrap();
    // The same token again: accepted as known, not recorded a second time.
    let (again, entry) = ledger.verify_and_append(&t, &keys, &live(), NOW).unwrap();
    assert!(again.known);
    assert_eq!((entry.seq, ledger.len()), (1, 1));
    // A different ECT under the same jti is rejected, also with another wid.
    let mut twin = root.clone();
    twin.exec_act = "something_else".into();
    assert_eq!(
        ledger.verify_and_append(&issue(&s, &twin).unwrap(), &keys, &live(), NOW).unwrap_err(),
        Error::DuplicateJti(root.jti.clone())
    );
    twin.wid = Some(new_id());
    assert_eq!(
        ledger.verify_and_append(&issue(&s, &twin).unwrap(), &keys, &live(), NOW).unwrap_err(),
        Error::DuplicateJti(root.jti.clone())
    );
    assert_eq!(ledger.len(), 1);
    // Unknown parent.
    let mut orphan = claims();
    let ghost = new_id();
    orphan.pred = vec![ghost.clone()];
    assert_eq!(
        ledger
            .verify_and_append(&issue(&s, &orphan).unwrap(), &keys, &live(), NOW)
            .unwrap_err(),
        Error::UnknownParent(ghost)
    );
    // Parent issued after the child (beyond skew).
    let mut late_parent = claims();
    late_parent.iat = NOW + 200;
    late_parent.exp = NOW + 800;
    let tp = issue(&s, &late_parent).unwrap();
    ledger
        .verify_and_append(&tp, &keys, &VerifyOptions::live(AUD, NOW + 200), NOW + 200)
        .unwrap();
    let mut early_child = claims();
    early_child.wid = late_parent.wid.clone();
    early_child.pred = vec![late_parent.jti.clone()];
    assert_eq!(
        ledger
            .verify_and_append(&issue(&s, &early_child).unwrap(), &keys, &VerifyOptions::live(AUD, NOW + 200), NOW + 200)
            .unwrap_err(),
        Error::ParentInFuture(late_parent.jti.clone())
    );
    // Ancestor limit.
    let mut deep = claims();
    deep.wid = root.wid.clone();
    deep.iat = NOW + 1;
    deep.pred = vec![root.jti.clone()];
    let mut o = VerifyOptions::live(AUD, NOW + 2);
    o.dag = DagOptions { max_ancestors: 0, ..DagOptions::default() };
    assert_eq!(
        ledger.verify_and_append(&issue(&s, &deep).unwrap(), &keys, &o, NOW + 2).unwrap_err(),
        Error::TooManyAncestors(0)
    );
    // Trust domain.
    let s2 = Signer::generate("k2");
    let mut keys2 = keys.clone();
    keys2.insert("k2", KeyInfo { key: s2.verifying_key(), alg: "ES256".into(), revoked: false, subject: None });
    let mut foreign = claims();
    foreign.iss = "spiffe://other.org/agent".into();
    foreign.wid = root.wid.clone();
    foreign.pred = vec![root.jti.clone()];
    foreign.iat = NOW + 3;
    let mut o = VerifyOptions::live(AUD, NOW + 4);
    o.dag.same_trust_domain = true;
    assert_eq!(
        ledger.verify_and_append(&issue(&s2, &foreign).unwrap(), &keys2, &o, NOW + 4).unwrap_err(),
        Error::TrustDomain(root.jti.clone())
    );
    o.dag.federated = vec!["example.org".into()];
    ledger.verify_and_append(&issue(&s2, &foreign).unwrap(), &keys2, &o, NOW + 4).unwrap();
    // Workflow consistency: a parent from another workflow is rejected ...
    let mut stray = claims();
    stray.iat = NOW + 5;
    stray.pred = vec![root.jti.clone()];
    let o = VerifyOptions::live(AUD, NOW + 6);
    assert_eq!(
        ledger.verify_and_append(&issue(&s, &stray).unwrap(), &keys, &o, NOW + 6).unwrap_err(),
        Error::WorkflowMismatch(root.jti.clone())
    );
    // ... as is a parent without wid under a child with wid ...
    let mut no_wid = claims();
    no_wid.wid = None;
    no_wid.iat = NOW + 5;
    ledger.verify_and_append(&issue(&s, &no_wid).unwrap(), &keys, &o, NOW + 6).unwrap();
    let mut under_no_wid = claims();
    under_no_wid.iat = NOW + 5;
    under_no_wid.pred = vec![no_wid.jti.clone()];
    assert_eq!(
        ledger.verify_and_append(&issue(&s, &under_no_wid).unwrap(), &keys, &o, NOW + 6).unwrap_err(),
        Error::WorkflowMismatch(no_wid.jti.clone())
    );
    // ... unless deployment policy permits cross-workflow parents.
    let mut o = o;
    o.dag.allow_cross_workflow = true;
    ledger.verify_and_append(&issue(&s, &stray).unwrap(), &keys, &o, NOW + 6).unwrap();
    // A child without wid is not subject to the rule.
    let mut unscoped = claims();
    unscoped.wid = None;
    unscoped.iat = NOW + 5;
    unscoped.pred = vec![root.jti.clone()];
    let o = VerifyOptions::live(AUD, NOW + 6);
    ledger.verify_and_append(&issue(&s, &unscoped).unwrap(), &keys, &o, NOW + 6).unwrap();
}

#[test]
fn ledger_tampering_is_detected() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let mut prev: Option<String> = None;
    let wid = Some(new_id());
    for i in 0..3 {
        let mut c = claims();
        c.wid = wid.clone();
        c.iat = NOW + i;
        c.pred = prev.iter().cloned().collect();
        prev = Some(c.jti.clone());
        let t = issue(&s, &c).unwrap();
        ledger
            .verify_and_append(&t, &keys, &VerifyOptions::live(AUD, NOW + i), NOW + i)
            .unwrap();
    }
    let text = ledger.to_jsonl();
    let lines: Vec<&str> = text.lines().collect();

    // Edited recording time.
    let edited = text.replacen(&format!("\"recorded_at\":{}", NOW + 1), &format!("\"recorded_at\":{}", NOW + 9), 1);
    assert_eq!(Ledger::from_jsonl(&edited).unwrap().verify_chain().unwrap_err(), Error::LedgerTampered(2));
    // Deleted entry.
    let deleted = format!("{}\n{}\n", lines[0], lines[2]);
    assert!(Ledger::from_jsonl(&deleted).unwrap().verify_chain().is_err());
    // Reordered entries.
    let reordered = format!("{}\n{}\n{}\n", lines[1], lines[0], lines[2]);
    assert!(Ledger::from_jsonl(&reordered).unwrap().verify_chain().is_err());
    // A token replaced by a re-signed one with a recomputed chain still fails
    // archival verification when its signature key is unknown.
    let evil = Signer::generate("k1");
    let mut l2 = Ledger::new();
    let mut c = claims();
    c.iat = NOW;
    let t = issue(&evil, &c).unwrap();
    let mut evil_keys = Jwks::default();
    evil_keys.insert("k1", KeyInfo { key: evil.verifying_key(), alg: "ES256".into(), revoked: false, subject: None });
    l2.verify_and_append(&t, &evil_keys, &live(), NOW).unwrap();
    assert_eq!(l2.verify_archive(&keys, AUD, |_| {}).unwrap_err(), Error::BadSignature);
}

#[test]
fn derived_ids_are_deterministic() {
    let ns = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
    assert_eq!(derived_id(ns, "run-1/3").unwrap(), derived_id(ns, "run-1/3").unwrap());
    assert_ne!(derived_id(ns, "run-1/3").unwrap(), derived_id(ns, "run-1/4").unwrap());
}

#[test]
fn exec_status_and_ath() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let mut attempt = claims();
    attempt.exec_act = "issue_refund".into();
    attempt.exec_status = Some("intended".into());
    attempt.ath = Some(hash_b64(b"access-token"));
    assert!(!attempt.performed());
    let t = issue(&s, &attempt).unwrap();
    let (v, _) = ledger.verify_and_append(&t, &keys, &live(), NOW).unwrap();
    assert_eq!(v.claims, attempt);
    // intended and unknown exclude out_hash; other values are refused.
    for st in ["intended", "unknown"] {
        let mut c = claims();
        c.exec_status = Some(st.into());
        c.out_hash = Some(hash_b64(b"out"));
        assert!(matches!(issue(&s, &c).unwrap_err(), Error::BadClaim("exec_status", _)));
    }
    let mut c = claims();
    c.exec_status = Some("done".into());
    assert!(matches!(issue(&s, &c).unwrap_err(), Error::BadClaim("exec_status", _)));
    c.exec_status = Some("not_performed".into());
    c.out_hash = Some(hash_b64(b"error response"));
    assert!(issue(&s, &c).is_ok());
    assert!(claims().performed());
    c.ath = Some("short".into());
    assert!(matches!(issue(&s, &c).unwrap_err(), Error::BadClaim("ath", _)));
}

#[test]
fn open_attempt_is_found_by_predecessor_lookup() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let wid = new_id();
    let mut attempt = claims();
    attempt.wid = Some(wid.clone());
    attempt.exec_act = "issue_refund".into();
    attempt.exec_status = Some("intended".into());
    ledger.verify_and_append(&issue(&s, &attempt).unwrap(), &keys, &live(), NOW).unwrap();
    let outcome_for = |l: &Ledger| {
        l.successors(&attempt.jti).into_iter().any(|e| {
            let c = l.claims(&e.jti).expect("recorded");
            c.exec_act == attempt.exec_act
                && matches!(c.exec_status.as_deref(), Some("performed") | Some("not_performed"))
        })
    };
    assert!(!outcome_for(&ledger));
    let next = |status: &str| {
        let mut c = claims();
        c.wid = Some(wid.clone());
        c.exec_act = "issue_refund".into();
        c.exec_status = Some(status.into());
        c.pred = vec![attempt.jti.clone()];
        c
    };
    // An unknown-outcome record does not close the attempt; an outcome record does.
    ledger.verify_and_append(&issue(&s, &next("unknown")).unwrap(), &keys, &live(), NOW).unwrap();
    assert!(!outcome_for(&ledger));
    assert_eq!(ledger.successors(&attempt.jti).len(), 1);
    ledger.verify_and_append(&issue(&s, &next("performed")).unwrap(), &keys, &live(), NOW).unwrap();
    assert!(outcome_for(&ledger));
    assert_eq!(ledger.successors(&attempt.jti).len(), 2);
}

/// The effect of an attempt as the ledger states it: `Some(true)` performed,
/// `Some(false)` not performed, `None` undetermined (the attempt is open, or
/// its outcome records that are not corrected contradict each other).
fn effect(l: &Ledger, attempt: &Claims) -> Option<bool> {
    let outcomes: Vec<Claims> = l
        .successors(&attempt.jti)
        .into_iter()
        .map(|e| l.claims(&e.jti).expect("recorded"))
        .filter(|c| {
            c.exec_act == attempt.exec_act
                && matches!(c.exec_status.as_deref(), Some("performed") | Some("not_performed"))
        })
        .collect();
    let mut stated = outcomes
        .iter()
        .filter(|o| !outcomes.iter().any(|other| other.pred.contains(&o.jti)))
        .map(|o| o.exec_status.as_deref() == Some("performed"));
    let first = stated.next()?;
    stated.all(|s| s == first).then_some(first)
}

#[test]
fn corrected_outcome_record_no_longer_states_the_effect() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let wid = new_id();
    let mut attempt = claims();
    attempt.wid = Some(wid.clone());
    attempt.exec_act = "issue_refund".into();
    attempt.exec_status = Some("intended".into());
    ledger.verify_and_append(&issue(&s, &attempt).unwrap(), &keys, &live(), NOW).unwrap();
    let record = |l: &mut Ledger, status: &str, also: &[&str]| {
        let mut c = claims();
        c.wid = Some(wid.clone());
        c.exec_act = "issue_refund".into();
        c.exec_status = Some(status.into());
        c.pred = std::iter::once(attempt.jti.as_str()).chain(also.iter().copied()).map(String::from).collect();
        l.verify_and_append(&issue(&s, &c).unwrap(), &keys, &live(), NOW).unwrap();
        c.jti
    };
    assert_eq!(effect(&ledger, &attempt), None);
    let refused = record(&mut ledger, "not_performed", &[]);
    assert_eq!(effect(&ledger, &attempt), Some(false));

    // A second outcome record that contradicts the first without naming it:
    // the effect is undetermined.
    let mut split = Ledger::from_jsonl(&ledger.to_jsonl()).unwrap();
    record(&mut split, "performed", &[]);
    assert_eq!(effect(&split, &attempt), None);

    // A correcting outcome record names the one it corrects.
    let corrected = record(&mut ledger, "performed", &[&refused]);
    assert_eq!(effect(&ledger, &attempt), Some(true));
    // The party that relied on the first record finds the correction by
    // the lookup by predecessor.
    assert_eq!(ledger.successors(&refused).iter().map(|e| e.jti.as_str()).collect::<Vec<_>>(), [corrected.as_str()]);
}

#[test]
fn archive_with_a_repeated_entry_is_rejected() {
    let (s, keys) = setup();
    let mut ledger = Ledger::new();
    let root = claims();
    let t = issue(&s, &root).unwrap();
    ledger.verify_and_append(&t, &keys, &live(), NOW).unwrap();
    // Build a ledger text in which the same token was recorded twice.
    let mut forged = Ledger::new();
    forged.record_unchecked(&t, NOW).unwrap();
    forged.record_unchecked(&t, NOW + 1).unwrap();
    assert!(forged.verify_chain().is_ok());
    assert_eq!(
        forged.verify_archive(&keys, AUD, |_| {}).unwrap_err(),
        Error::DuplicateJti(root.jti.clone())
    );
    assert!(ledger.verify_archive(&keys, AUD, |_| {}).is_ok());
}
