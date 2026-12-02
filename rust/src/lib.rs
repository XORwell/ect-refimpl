//! # wimse-ect
//!
//! Execution Context Tokens as specified in `draft-nennemann-wimse-ect`: signed
//! JWT records of single tasks in distributed agent workflows, linked to their
//! predecessor tasks through a DAG (`pred`), transported in the
//! `Execution-Context` HTTP header and optionally recorded in an append-only
//! ledger.
//!
//! This crate is independent of any orchestrator. It provides:
//! - [`issue`]: build and sign an ECT (ES256, `typ: exec+jwt`); [`verify`]
//!   also accepts the -00 `typ` value `wimse-exec+jwt`
//! - [`verify`]: the verification procedure (draft "L2 Verification", steps 1-13), with a
//!   `Live` and an `Archival` time profile
//! - [`dag`]: DAG validation (draft "DAG Validation") against any [`dag::EctStore`]
//! - [`ledger`]: an append-only ledger with a hash chain (draft "Audit Ledger Interface"; L2 verification step 14)
//! - [`keys`]: signing keys, JWKs and a standalone JWKS key profile
//!
//! Time is always passed in; nothing in verification reads the clock.

pub mod dag;
pub mod keys;
pub mod ledger;
pub mod vectors;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use p256::ecdsa::signature::{Signer as _, Verifier as _};
use p256::ecdsa::Signature;
use serde_json::{json, Map, Value};

pub use keys::{Jwks, KeyInfo, KeyResolver, Signer};

/// `typ` header value of an ECT (draft -01).
pub const TYP: &str = "exec+jwt";
/// The -00 `typ` value; verifiers must still accept it (draft "L2 JOSE Header").
pub const TYP_LEGACY: &str = "wimse-exec+jwt";
/// Media type for an ECT carried in an HTTP message body.
pub const MEDIA_TYPE: &str = "application/exec+jwt";
/// HTTP header field that carries ECTs.
pub const HEADER: &str = "Execution-Context";
/// Limits on `ect_ext` from the draft.
pub const EXT_MAX_BYTES: usize = 4096;
pub const EXT_MAX_DEPTH: usize = 5;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed token: {0}")]
    Malformed(String),
    #[error("typ must be {TYP} (or legacy {TYP_LEGACY})")]
    BadTyp,
    #[error("algorithm not allowed: {0}")]
    AlgNotAllowed(String),
    #[error("unknown kid: {0}")]
    UnknownKid(String),
    #[error("invalid signature")]
    BadSignature,
    #[error("key revoked: {0}")]
    KeyRevoked(String),
    #[error("alg {alg} does not match the key's algorithm {key_alg}")]
    AlgMismatch { alg: String, key_alg: String },
    #[error("iss {iss} does not match the key's workload identity {sub}")]
    IssuerMismatch { iss: String, sub: String },
    #[error("audience {0} not in aud")]
    WrongAudience(String),
    #[error("token expired")]
    Expired,
    #[error("iat too far in the past")]
    IssuedTooLongAgo,
    #[error("iat in the future")]
    IssuedInFuture,
    #[error("invalid claim {0}: {1}")]
    BadClaim(&'static str, String),
    #[error("duplicate task id: {0}")]
    DuplicateJti(String),
    #[error("unknown parent task: {0}")]
    UnknownParent(String),
    #[error("parent {0} issued after the child")]
    ParentInFuture(String),
    #[error("cycle through {0}")]
    Cycle(String),
    #[error("more than {0} ancestors")]
    TooManyAncestors(usize),
    #[error("parent {0} is in another trust domain")]
    TrustDomain(String),
    #[error("parent {0} belongs to another workflow")]
    WorkflowMismatch(String),
    #[error("ledger entry {0} does not match the hash chain")]
    LedgerTampered(u64),
    #[error("key error: {0}")]
    Key(String),
}

/// ECT claims.
#[derive(Debug, Clone, PartialEq)]
pub struct Claims {
    pub iss: String,
    pub aud: Vec<String>,
    pub iat: i64,
    pub exp: i64,
    /// Task identifier (UUID).
    pub jti: String,
    /// Workflow identifier (UUID).
    pub wid: Option<String>,
    /// Action or task type, e.g. `process_payment`.
    pub exec_act: String,
    /// `pred`: `jti` values of the predecessor tasks; empty for a root task.
    pub pred: Vec<String>,
    /// base64url SHA-256 of the input (no padding).
    pub inp_hash: Option<String>,
    /// base64url SHA-256 of the output (no padding).
    pub out_hash: Option<String>,
    /// `ect_ext`: extension object (reverse-domain keys).
    pub ect_ext: Option<Map<String, Value>>,
    /// `exec_status`: what the issuer knows about whether the task was carried
    /// out; `None` means `performed` (draft "Execution Context Claims").
    pub exec_status: Option<String>,
    /// `ath`: base64url SHA-256 of the OAuth access token under which the task
    /// was carried out (format of RFC 9449 Section 4.2).
    pub ath: Option<String>,
}

/// The values of `exec_status`.
pub const STATUS_VALUES: [&str; 4] = ["performed", "intended", "not_performed", "unknown"];

/// base64url (no padding) SHA-256 of a token as presented: what DAG step 1
/// compares to tell a repeated presentation from a conflicting ECT.
pub fn token_digest(token: &str) -> String {
    hash_b64(token.trim().as_bytes())
}

/// base64url (no padding) SHA-256 of `data`, the format of `inp_hash`/`out_hash`.
pub fn hash_b64(data: &[u8]) -> String {
    use sha2::Digest;
    B64.encode(sha2::Sha256::digest(data))
}

/// A fresh random UUID (v4) for `jti` or `wid`.
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// A deterministic UUID (v5) derived from a namespace UUID and a name.
pub fn derived_id(namespace: &str, name: &str) -> Result<String, Error> {
    let ns = uuid::Uuid::parse_str(namespace).map_err(|e| Error::Malformed(e.to_string()))?;
    Ok(uuid::Uuid::new_v5(&ns, name.as_bytes()).to_string())
}

fn depth(v: &Value) -> usize {
    match v {
        Value::Object(m) => 1 + m.values().map(depth).max().unwrap_or(0),
        Value::Array(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        _ => 0,
    }
}

fn is_uuid(s: &str) -> bool {
    uuid::Uuid::parse_str(s).is_ok()
}

fn is_hash(s: &str) -> bool {
    s.len() == 43 && B64.decode(s).map(|b| b.len() == 32).unwrap_or(false)
}

impl Claims {
    /// A root-task claim set with a fresh `jti`, valid for `ttl` seconds.
    pub fn new(iss: &str, aud: &str, exec_act: &str, now: i64, ttl: i64) -> Claims {
        Claims {
            iss: iss.into(),
            aud: vec![aud.into()],
            iat: now,
            exp: now + ttl,
            jti: new_id(),
            wid: None,
            exec_act: exec_act.into(),
            pred: vec![],
            inp_hash: None,
            out_hash: None,
            ect_ext: None,
            exec_status: None,
            ath: None,
        }
    }

    /// Whether this ECT says that the task was carried out (`exec_status`
    /// absent or `performed`).
    pub fn performed(&self) -> bool {
        matches!(self.exec_status.as_deref(), None | Some("performed"))
    }

    /// Check that every claim is present and well-formed (step 12).
    pub fn validate(&self) -> Result<(), Error> {
        let bad = |c: &'static str, m: &str| Err(Error::BadClaim(c, m.to_string()));
        if self.iss.is_empty() {
            return bad("iss", "empty");
        }
        if self.aud.is_empty() || self.aud.iter().any(String::is_empty) {
            return bad("aud", "empty");
        }
        if self.exp <= self.iat {
            return bad("exp", "must be after iat");
        }
        if !is_uuid(&self.jti) {
            return bad("jti", "not a UUID");
        }
        if self.wid.as_deref().is_some_and(|w| !is_uuid(w)) {
            return bad("wid", "not a UUID");
        }
        if self.exec_act.is_empty() {
            return bad("exec_act", "empty");
        }
        for p in &self.pred {
            if !is_uuid(p) {
                return bad("pred", "element is not a UUID");
            }
            if *p == self.jti {
                return bad("pred", "contains the task itself");
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        if !self.pred.iter().all(|p| seen.insert(p)) {
            return bad("pred", "duplicate predecessor");
        }
        if self.inp_hash.as_deref().is_some_and(|h| !is_hash(h)) {
            return bad("inp_hash", "not base64url SHA-256");
        }
        if self.out_hash.as_deref().is_some_and(|h| !is_hash(h)) {
            return bad("out_hash", "not base64url SHA-256");
        }
        if let Some(st) = self.exec_status.as_deref() {
            if !STATUS_VALUES.contains(&st) {
                return bad("exec_status", "not one of performed, intended, not_performed, unknown");
            }
            if (st == "intended" || st == "unknown") && self.out_hash.is_some() {
                return bad("exec_status", "out_hash must be absent when the status is intended or unknown");
            }
        }
        if self.ath.as_deref().is_some_and(|h| !is_hash(h)) {
            return bad("ath", "not base64url SHA-256");
        }
        if let Some(ext) = &self.ect_ext {
            let v = Value::Object(ext.clone());
            if serde_json::to_vec(&v).map(|b| b.len()).unwrap_or(usize::MAX) > EXT_MAX_BYTES {
                return bad("ect_ext", "larger than 4096 bytes");
            }
            if depth(&v) > EXT_MAX_DEPTH {
                return bad("ect_ext", "nested deeper than 5 levels");
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("iss".into(), self.iss.clone().into());
        m.insert(
            "aud".into(),
            if self.aud.len() == 1 {
                self.aud[0].clone().into()
            } else {
                self.aud.clone().into()
            },
        );
        m.insert("iat".into(), self.iat.into());
        m.insert("exp".into(), self.exp.into());
        m.insert("jti".into(), self.jti.clone().into());
        if let Some(w) = &self.wid {
            m.insert("wid".into(), w.clone().into());
        }
        m.insert("exec_act".into(), self.exec_act.clone().into());
        m.insert("pred".into(), self.pred.clone().into());
        if let Some(h) = &self.inp_hash {
            m.insert("inp_hash".into(), h.clone().into());
        }
        if let Some(h) = &self.out_hash {
            m.insert("out_hash".into(), h.clone().into());
        }
        if let Some(e) = &self.ect_ext {
            m.insert("ect_ext".into(), Value::Object(e.clone()));
        }
        if let Some(st) = &self.exec_status {
            m.insert("exec_status".into(), st.clone().into());
        }
        if let Some(h) = &self.ath {
            m.insert("ath".into(), h.clone().into());
        }
        Value::Object(m)
    }

    /// Parse and type-check a payload. Unknown claims are ignored.
    pub fn from_json(v: &Value) -> Result<Claims, Error> {
        let s = |c: &'static str| -> Result<String, Error> {
            v[c].as_str()
                .map(str::to_string)
                .ok_or(Error::BadClaim(c, "missing or not a string".into()))
        };
        let os = |c: &'static str| -> Result<Option<String>, Error> {
            match &v[c] {
                Value::Null => Ok(None),
                Value::String(x) => Ok(Some(x.clone())),
                _ => Err(Error::BadClaim(c, "not a string".into())),
            }
        };
        let n = |c: &'static str| -> Result<i64, Error> {
            v[c].as_i64().ok_or(Error::BadClaim(c, "missing or not an integer".into()))
        };
        let aud = match &v["aud"] {
            Value::String(a) => vec![a.clone()],
            Value::Array(a) => a
                .iter()
                .map(|x| x.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or(Error::BadClaim("aud", "array of non-strings".into()))?,
            _ => return Err(Error::BadClaim("aud", "missing".into())),
        };
        let pred = v["pred"]
            .as_array()
            .ok_or(Error::BadClaim("pred", "missing or not an array".into()))?
            .iter()
            .map(|x| x.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or(Error::BadClaim("pred", "array of non-strings".into()))?;
        let ect_ext = match &v["ect_ext"] {
            Value::Null => None,
            Value::Object(m) => Some(m.clone()),
            _ => return Err(Error::BadClaim("ect_ext", "not an object".into())),
        };
        let c = Claims {
            iss: s("iss")?,
            aud,
            iat: n("iat")?,
            exp: n("exp")?,
            jti: s("jti")?,
            wid: os("wid")?,
            exec_act: s("exec_act")?,
            pred,
            inp_hash: os("inp_hash")?,
            out_hash: os("out_hash")?,
            ect_ext,
            exec_status: os("exec_status")?,
            ath: os("ath")?,
        };
        c.validate()?;
        Ok(c)
    }
}

/// Sign `claims` with `signer`; returns the JWS compact serialization.
pub fn issue(signer: &Signer, claims: &Claims) -> Result<String, Error> {
    claims.validate()?;
    let header = json!({"alg": "ES256", "typ": TYP, "kid": signer.kid});
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_json().to_string())
    );
    let sig: Signature = signer.key.sign(input.as_bytes());
    Ok(format!("{input}.{}", B64.encode(sig.to_bytes())))
}

/// Sign an arbitrary header and payload without any checks. For building
/// negative test vectors and interop tests; use [`issue`] otherwise.
pub fn issue_unchecked(signer: &Signer, header: &Value, payload: &Value) -> String {
    let input = format!("{}.{}", B64.encode(header.to_string()), B64.encode(payload.to_string()));
    let sig: Signature = signer.key.sign(input.as_bytes());
    format!("{input}.{}", B64.encode(sig.to_bytes()))
}

impl Error {
    /// Stable machine-readable code (used in test vectors).
    pub fn code(&self) -> &'static str {
        match self {
            Error::Malformed(_) => "malformed",
            Error::BadTyp => "bad_typ",
            Error::AlgNotAllowed(_) => "alg_not_allowed",
            Error::UnknownKid(_) => "unknown_kid",
            Error::BadSignature => "bad_signature",
            Error::KeyRevoked(_) => "key_revoked",
            Error::AlgMismatch { .. } => "alg_mismatch",
            Error::IssuerMismatch { .. } => "issuer_mismatch",
            Error::WrongAudience(_) => "wrong_audience",
            Error::Expired => "expired",
            Error::IssuedTooLongAgo => "iat_too_old",
            Error::IssuedInFuture => "iat_in_future",
            Error::BadClaim(..) => "bad_claim",
            Error::DuplicateJti(_) => "duplicate_jti",
            Error::UnknownParent(_) => "unknown_parent",
            Error::ParentInFuture(_) => "parent_in_future",
            Error::Cycle(_) => "cycle",
            Error::TooManyAncestors(_) => "too_many_ancestors",
            Error::TrustDomain(_) => "trust_domain",
            Error::WorkflowMismatch(_) => "workflow_mismatch",
            Error::LedgerTampered(_) => "ledger_tampered",
            Error::Key(_) => "key",
        }
    }
}

/// Which time the time checks (steps 10 and 11) compare against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeProfile {
    /// Against `now` (the draft as written; for tokens in flight).
    Live { now: i64 },
    /// Against the time the token was recorded in a ledger, for verifying a
    /// ledger after the tokens expired (draft "L3 Ledger Verification", step 3).
    Archival { recorded_at: i64 },
}

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// The verifier's identity; must appear in `aud` (step 9).
    pub audience: String,
    pub time: TimeProfile,
    pub allowed_algs: Vec<String>,
    /// Clock skew tolerance in seconds (default 30).
    pub skew: i64,
    /// Maximum age of `iat` in seconds (default 900).
    pub max_iat_age: i64,
    pub dag: dag::DagOptions,
}

impl VerifyOptions {
    pub fn live(audience: &str, now: i64) -> Self {
        VerifyOptions {
            audience: audience.into(),
            time: TimeProfile::Live { now },
            allowed_algs: vec!["ES256".into()],
            skew: 30,
            max_iat_age: 900,
            dag: dag::DagOptions::default(),
        }
    }
    pub fn archival(audience: &str, recorded_at: i64) -> Self {
        VerifyOptions {
            time: TimeProfile::Archival { recorded_at },
            ..Self::live(audience, recorded_at)
        }
    }
}

/// A verified token.
#[derive(Debug, Clone, PartialEq)]
pub struct Verified {
    pub kid: String,
    pub claims: Claims,
    /// The store already holds this very token (DAG step 1, repeated
    /// presentation). It must not be recorded a second time.
    pub known: bool,
}

fn part(s: &str, what: &str) -> Result<Value, Error> {
    let b = B64
        .decode(s)
        .map_err(|_| Error::Malformed(format!("{what} is not base64url")))?;
    let v: Value =
        serde_json::from_slice(&b).map_err(|_| Error::Malformed(format!("{what} is not JSON")))?;
    if !v.is_object() {
        return Err(Error::Malformed(format!("{what} is not a JSON object")));
    }
    Ok(v)
}

/// Verify a token (draft "L2 Verification", steps 1-13). With `store`, the DAG rules
/// are checked against it (step 13); recording in a ledger (step 14) is left
/// to the caller, see [`ledger::Ledger::verify_and_append`].
pub fn verify(
    token: &str,
    keys: &dyn KeyResolver,
    opts: &VerifyOptions,
    store: Option<&dyn dag::EctStore>,
) -> Result<Verified, Error> {
    // 1. Parse.
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 {
        return Err(Error::Malformed("expected three dot-separated parts".into()));
    }
    let header = part(parts[0], "header")?;
    let payload = part(parts[1], "payload")?;
    let sig = B64
        .decode(parts[2])
        .map_err(|_| Error::Malformed("signature is not base64url".into()))?;
    // 2. typ: exec+jwt, or the -00 value wimse-exec+jwt.
    if header["typ"] != TYP && header["typ"] != TYP_LEGACY {
        return Err(Error::BadTyp);
    }
    // 3. alg allowlist (never none or symmetric).
    let alg = header["alg"].as_str().unwrap_or("").to_string();
    if alg == "none" || alg.starts_with("HS") || !opts.allowed_algs.contains(&alg) {
        return Err(Error::AlgNotAllowed(alg));
    }
    // 4. kid.
    let kid = header["kid"]
        .as_str()
        .filter(|k| !k.is_empty())
        .ok_or_else(|| Error::Malformed("header without kid".into()))?;
    let info = keys.resolve(kid).ok_or_else(|| Error::UnknownKid(kid.into()))?;
    // 5. alg matches the algorithm of the key's identity credential.
    if alg != info.alg {
        return Err(Error::AlgMismatch { alg, key_alg: info.alg });
    }
    // 6. Revocation.
    if info.revoked {
        return Err(Error::KeyRevoked(kid.into()));
    }
    // 7. Signature.
    let sig = Signature::from_slice(&sig).map_err(|_| Error::BadSignature)?;
    let sig = sig.normalize_s().unwrap_or(sig);
    let input = format!("{}.{}", parts[0], parts[1]);
    info.key
        .verify(input.as_bytes(), &sig)
        .map_err(|_| Error::BadSignature)?;
    // 12 (needed by 8-11): claims present and well-formed.
    let claims = Claims::from_json(&payload)?;
    // 8. iss matches the workload identity of the key.
    if let Some(sub) = &info.subject {
        if *sub != claims.iss {
            return Err(Error::IssuerMismatch { iss: claims.iss, sub: sub.clone() });
        }
    }
    // 9. Audience.
    if !claims.aud.contains(&opts.audience) {
        return Err(Error::WrongAudience(opts.audience.clone()));
    }
    // 10./11. Time.
    let t = match opts.time {
        TimeProfile::Live { now } => now,
        TimeProfile::Archival { recorded_at } => recorded_at,
    };
    if t > claims.exp + opts.skew {
        return Err(Error::Expired);
    }
    if claims.iat > t + opts.skew {
        return Err(Error::IssuedInFuture);
    }
    if t - claims.iat > opts.max_iat_age {
        return Err(Error::IssuedTooLongAgo);
    }
    // 13. DAG.
    let mut known = false;
    if let Some(store) = store {
        known = dag::validate(&claims, Some(&token_digest(token)), store, &opts.dag, opts.skew)?;
    }
    Ok(Verified { kid: kid.into(), claims, known })
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod vector_tests {
    #[test]
    fn committed_vectors_are_reproducible() {
        let generated = serde_json::to_string_pretty(&crate::vectors::generate()).unwrap() + "\n";
        let committed = include_str!("../vectors/ect-vectors.json");
        assert_eq!(generated, committed, "regenerate: cargo run --example vectors > vectors/ect-vectors.json");
    }
}
