//! Reproducible test vectors for `draft-nennemann-wimse-ect`.
//!
//! Fixed keys (test-only scalars), fixed claims and RFC 6979 deterministic
//! ECDSA make every token byte-identical on every run. Each case carries the
//! verification context and the expected result; [`generate`] checks every
//! expectation against this implementation before returning.
//!
//! Regenerate: `cargo run --example vectors > vectors/ect-vectors.json`.

use serde_json::{json, Value};

use crate::ledger::Ledger;
use crate::{derived_id, hash_b64, issue, issue_unchecked, verify, Claims, Jwks, KeyInfo, Signer, VerifyOptions, TYP, TYP_LEGACY};

const NS: &str = "6ba7b811-9dad-11d1-80b4-00c04fd430c8";
const T0: i64 = 1_790_000_000;
const ISS: &str = "spiffe://example.org/agent/a";
const AUD: &str = "spiffe://example.org/verifier";
const LEDGER: &str = "spiffe://example.org/ledger";
/// Prior tokens (DAG parents) are verified live at this time and recorded at T0.
const PRIOR_NOW: i64 = T0 + 400;

fn id(name: &str) -> String {
    derived_id(NS, name).expect("valid namespace")
}

fn claims(name: &str, iat: i64, pred: &[&str]) -> Claims {
    Claims {
        iss: ISS.into(),
        aud: vec![AUD.into()],
        iat,
        exp: iat + 600,
        jti: id(name),
        wid: Some(id("workflow-1")),
        exec_act: format!("task_{name}"),
        pred: pred.iter().map(|p| id(p)).collect(),
        inp_hash: Some(hash_b64(format!("input of {name}").as_bytes())),
        out_hash: Some(hash_b64(format!("output of {name}").as_bytes())),
        ect_ext: None,
        exec_status: None,
        ath: None,
    }
}

enum Time {
    Live(i64),
    Archival(i64),
}

struct Case {
    name: &'static str,
    description: &'static str,
    token: String,
    time: Time,
    prior: Vec<String>,
    expected: &'static str,
}

/// Build all vectors; panics if this implementation disagrees with one.
pub fn generate() -> Value {
    let k1 = Signer::from_scalar("test-key-1", [0x11; 32]).expect("valid");
    let k2 = Signer::from_scalar("test-key-revoked", [0x22; 32]).expect("valid");
    let k3 = Signer::from_scalar("test-key-1", [0x33; 32]).expect("valid"); // impostor, same kid
    let mut keys = Jwks::default();
    keys.insert("test-key-1", KeyInfo { key: k1.verifying_key(), alg: "ES256".into(), revoked: false, subject: Some(ISS.into()) });
    keys.insert("test-key-revoked", KeyInfo { key: k2.verifying_key(), alg: "ES256".into(), revoked: true, subject: Some(ISS.into()) });

    let root = claims("root", T0, &[]);
    let root_t = issue(&k1, &root).expect("valid");
    let mut child = claims("child", T0 + 10, &["root"]);
    child.aud = vec![AUD.into(), LEDGER.into()];
    child.ect_ext = Some(json!({"com.example.trace_id": "abc123"}).as_object().expect("object").clone());
    let hdr = |alg: &str, typ: &str, kid: &str| json!({"alg": alg, "typ": typ, "kid": kid});
    let mut missing_act = root.to_json();
    missing_act.as_object_mut().expect("object").remove("exec_act");
    let mut old_names = root.to_json();
    {
        let o = old_names.as_object_mut().expect("object");
        let pred = o.remove("pred").expect("pred");
        o.insert("par".into(), pred);
    }
    let mut bad_hash = root.to_json();
    bad_hash["inp_hash"] = "not-a-hash".into();
    let mut swapped: Vec<String> = root_t.split('.').map(str::to_string).collect();
    {
        use base64::Engine;
        swapped[1] = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(claims("other", T0, &[]).to_json().to_string());
    }
    let mut other_iss = claims("other_iss", T0, &[]);
    other_iss.iss = "spiffe://example.org/agent/b".into();
    let mut late_parent = claims("late_parent", T0 + 300, &[]);
    late_parent.exp = T0 + 900;
    let early_child = claims("early_child", T0 + 10, &["late_parent"]);
    let mut stray_child = claims("stray_child", T0 + 10, &["root"]);
    stray_child.wid = Some(id("workflow-2"));
    // Another ECT under the jti of valid_root, in the same and in another workflow.
    let mut twin = claims("root", T0 + 1, &[]);
    twin.exec_act = "task_twin".into();
    let mut twin_other_wid = twin.clone();
    twin_other_wid.wid = Some(id("workflow-2"));
    // exec_status: an attempt record, its outcomes, and malformed uses.
    let mut attempt = claims("attempt", T0 + 10, &["root"]);
    attempt.exec_act = "issue_refund".into();
    attempt.exec_status = Some("intended".into());
    attempt.out_hash = None;
    let attempt_t = issue(&k1, &attempt).expect("valid");
    let mut unknown = claims("unknown", T0 + 20, &["attempt"]);
    unknown.exec_act = "issue_refund".into();
    unknown.exec_status = Some("unknown".into());
    unknown.out_hash = None;
    let mut refused = claims("refused", T0 + 20, &["attempt"]);
    refused.exec_act = "issue_refund".into();
    refused.exec_status = Some("not_performed".into());
    let refused_t = issue(&k1, &refused).expect("valid");
    // A correcting outcome record lists the attempt and the outcome record it corrects.
    let mut correcting = claims("correcting", T0 + 30, &["attempt", "refused"]);
    correcting.exec_act = "issue_refund".into();
    correcting.exec_status = Some("performed".into());
    let mut attempt_out = attempt.to_json();
    attempt_out["jti"] = id("attempt_out").into();
    attempt_out["out_hash"] = hash_b64(b"output of attempt_out").into();
    let mut bad_status = root.to_json();
    bad_status["exec_status"] = "done".into();
    // ath: hash of the access token under which the task was carried out.
    let mut with_ath = claims("with_ath", T0, &[]);
    with_ath.ath = Some(hash_b64(b"example-access-token"));
    let mut bad_ath = root.to_json();
    bad_ath["ath"] = "not-a-hash".into();

    let cases = vec![
        Case { name: "valid_root", description: "Root task, no parents", token: root_t.clone(), time: Time::Live(T0 + 5), prior: vec![], expected: "valid" },
        Case { name: "valid_child", description: "Child of valid_root; aud is an array, carries ect_ext", token: issue(&k1, &child).expect("valid"), time: Time::Live(T0 + 15), prior: vec![root_t.clone()], expected: "valid" },
        Case { name: "bad_typ", description: "typ is JWT instead of exec+jwt", token: issue_unchecked(&k1, &hdr("ES256", "JWT", "test-key-1"), &root.to_json()), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_typ" },
        Case { name: "valid_legacy_typ", description: "Root task signed with the -00 typ wimse-exec+jwt, which verifiers must accept", token: issue_unchecked(&k1, &hdr("ES256", TYP_LEGACY, "test-key-1"), &root.to_json()), time: Time::Live(T0 + 5), prior: vec![], expected: "valid" },
        Case { name: "alg_none", description: "alg none", token: issue_unchecked(&k1, &hdr("none", TYP, "test-key-1"), &root.to_json()), time: Time::Live(T0 + 5), prior: vec![], expected: "alg_not_allowed" },
        Case { name: "alg_hs256", description: "symmetric algorithm", token: issue_unchecked(&k1, &hdr("HS256", TYP, "test-key-1"), &root.to_json()), time: Time::Live(T0 + 5), prior: vec![], expected: "alg_not_allowed" },
        Case { name: "unknown_kid", description: "kid not in the key set", token: issue_unchecked(&k1, &hdr("ES256", TYP, "nobody"), &root.to_json()), time: Time::Live(T0 + 5), prior: vec![], expected: "unknown_kid" },
        Case { name: "bad_signature_payload", description: "payload replaced after signing", token: swapped.join("."), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_signature" },
        Case { name: "bad_signature_impostor", description: "signed by another key under the same kid", token: issue(&k3, &root).expect("valid"), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_signature" },
        Case { name: "key_revoked", description: "signing key is revoked", token: issue(&k2, &root).expect("valid"), time: Time::Live(T0 + 5), prior: vec![], expected: "key_revoked" },
        Case { name: "issuer_mismatch", description: "iss differs from the key's workload identity", token: issue(&k1, &other_iss).expect("valid"), time: Time::Live(T0 + 5), prior: vec![], expected: "issuer_mismatch" },
        Case { name: "wrong_audience", description: "verifier is not in aud (verifier: spiffe://example.org/other)", token: root_t.clone(), time: Time::Live(T0 + 5), prior: vec![], expected: "wrong_audience" },
        Case { name: "expired_live", description: "verified live after exp + skew", token: root_t.clone(), time: Time::Live(T0 + 1000), prior: vec![], expected: "expired" },
        Case { name: "iat_in_future", description: "verified live before iat - skew", token: root_t.clone(), time: Time::Live(T0 - 100), prior: vec![], expected: "iat_in_future" },
        Case { name: "missing_exec_act", description: "required claim missing", token: issue_unchecked(&k1, &hdr("ES256", TYP, "test-key-1"), &missing_act), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_claim" },
        Case { name: "draft00_par_claim", description: "-00 payload: par instead of pred, so the required pred claim is missing", token: issue_unchecked(&k1, &hdr("ES256", TYP_LEGACY, "test-key-1"), &old_names), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_claim" },
        Case { name: "malformed_inp_hash", description: "inp_hash is not base64url SHA-256", token: issue_unchecked(&k1, &hdr("ES256", TYP, "test-key-1"), &bad_hash), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_claim" },
        Case { name: "repeated_presentation", description: "the store already holds this very token: accepted, not recorded a second time (DAG step 1)", token: root_t.clone(), time: Time::Live(T0 + 5), prior: vec![root_t.clone()], expected: "valid" },
        Case { name: "duplicate_jti", description: "a different ECT with the jti of an ECT in the store", token: issue(&k1, &twin).expect("valid"), time: Time::Live(T0 + 5), prior: vec![root_t.clone()], expected: "duplicate_jti" },
        Case { name: "duplicate_jti_other_workflow", description: "a different ECT with the jti of an ECT in the store, declaring another wid: jti is unique across the store", token: issue(&k1, &twin_other_wid).expect("valid"), time: Time::Live(T0 + 5), prior: vec![root_t.clone()], expected: "duplicate_jti" },
        Case { name: "valid_attempt", description: "attempt record: exec_status intended, no out_hash", token: attempt_t.clone(), time: Time::Live(T0 + 15), prior: vec![root_t.clone()], expected: "valid" },
        Case { name: "valid_unknown_outcome", description: "unknown-outcome record for valid_attempt: exec_status unknown, no out_hash", token: issue(&k1, &unknown).expect("valid"), time: Time::Live(T0 + 25), prior: vec![root_t.clone(), attempt_t.clone()], expected: "valid" },
        Case { name: "valid_not_performed", description: "outcome record for valid_attempt: exec_status not_performed", token: refused_t.clone(), time: Time::Live(T0 + 25), prior: vec![root_t.clone(), attempt_t.clone()], expected: "valid" },
        Case { name: "valid_correcting_outcome", description: "outcome record that corrects valid_not_performed: exec_status performed, pred lists the attempt record and the corrected outcome record", token: issue(&k1, &correcting).expect("valid"), time: Time::Live(T0 + 35), prior: vec![root_t.clone(), attempt_t.clone(), refused_t.clone()], expected: "valid" },
        Case { name: "attempt_with_out_hash", description: "exec_status intended together with out_hash", token: issue_unchecked(&k1, &hdr("ES256", TYP, "test-key-1"), &attempt_out), time: Time::Live(T0 + 15), prior: vec![root_t.clone()], expected: "bad_claim" },
        Case { name: "bad_exec_status", description: "exec_status has a value this document does not define", token: issue_unchecked(&k1, &hdr("ES256", TYP, "test-key-1"), &bad_status), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_claim" },
        Case { name: "valid_ath", description: "carries ath, the hash of an access token", token: issue(&k1, &with_ath).expect("valid"), time: Time::Live(T0 + 5), prior: vec![], expected: "valid" },
        Case { name: "malformed_ath", description: "ath is not base64url SHA-256", token: issue_unchecked(&k1, &hdr("ES256", TYP, "test-key-1"), &bad_ath), time: Time::Live(T0 + 5), prior: vec![], expected: "bad_claim" },
        Case { name: "unknown_parent", description: "parent not in the store", token: issue(&k1, &child).expect("valid"), time: Time::Live(T0 + 15), prior: vec![], expected: "unknown_parent" },
        Case { name: "parent_in_future", description: "parent iat later than child iat + skew", token: issue(&k1, &early_child).expect("valid"), time: Time::Live(T0 + 305), prior: vec![issue(&k1, &late_parent).expect("valid")], expected: "parent_in_future" },
        Case { name: "cross_workflow_parent", description: "parent valid_root is in workflow-1, the child declares workflow-2 (no deployment policy permits cross-workflow parents)", token: issue(&k1, &stray_child).expect("valid"), time: Time::Live(T0 + 15), prior: vec![root_t.clone()], expected: "workflow_mismatch" },
        Case { name: "archival_valid", description: "expired now, but recorded within its lifetime (time checks against the ledger recording time, draft L3 Ledger Verification step 3)", token: root_t.clone(), time: Time::Archival(T0 + 60), prior: vec![], expected: "valid" },
        Case { name: "archival_expired", description: "recorded after exp (time checks against the ledger recording time)", token: root_t.clone(), time: Time::Archival(T0 + 700), prior: vec![], expected: "expired" },
    ];

    let mut out = Vec::new();
    for c in cases {
        let aud = if c.name == "wrong_audience" { "spiffe://example.org/other" } else { AUD };
        let (mut opts, time) = match c.time {
            Time::Live(t) => (VerifyOptions::live(aud, t), json!({"profile": "live", "now": t})),
            Time::Archival(t) => (VerifyOptions::archival(aud, t), json!({"profile": "archival", "recorded_at": t})),
        };
        opts.skew = 30;
        let mut store = Ledger::new();
        for p in &c.prior {
            store
                .verify_and_append(p, &keys, &VerifyOptions::live(AUD, PRIOR_NOW), T0)
                .expect("prior token valid");
        }
        let got = match verify(&c.token, &keys, &opts, Some(&store)) {
            Ok(_) => "valid".to_string(),
            Err(e) => e.code().to_string(),
        };
        assert_eq!(got, c.expected, "vector {}", c.name);
        out.push(json!({
            "name": c.name,
            "description": c.description,
            "token": c.token,
            "context": {"audience": aud, "time": time, "skew": 30, "max_iat_age": 900, "prior_tokens": c.prior, "prior_now": PRIOR_NOW},
            "expected": c.expected,
        }));
    }
    json!({
        "spec": "draft-nennemann-wimse-ect-01 (claim names pred/ect_ext/exec_status/ath, typ exec+jwt; the archival_* cases check time against the ledger recording time, as in L3 Ledger Verification)",
        "generator": concat!("wimse-ect ", env!("CARGO_PKG_VERSION")),
        "note": "Test keys only. Private keys are included so the vectors can be regenerated; never use them elsewhere.",
        "jwks": keys.to_json(),
        "private_jwks": {"keys": [k1.to_private_jwk(), k2.to_private_jwk()]},
        "impostor_private_jwk": k3.to_private_jwk(),
        "cases": out,
    })
}
