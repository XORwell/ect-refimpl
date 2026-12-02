//! Python bindings for `wimse-ect` (draft-nennemann-wimse-ect).
//!
//! The native module is `wimse_ect._wimse_ect`; the Python package
//! `wimse_ect` re-exports it and adds a few pure-Python helpers. Claims,
//! JWKs and ledger entries cross the boundary as plain dicts (via serde).
//! All checks are done by the Rust crate; this layer only converts types.

use std::time::{SystemTime, UNIX_EPOCH};

use pyo3::create_exception;
use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyList, PyString};
use pythonize::{depythonize, pythonize};
use serde_json::{json, Value};

use wimse_ect::dag::{self, DagOptions, EctStore};
use wimse_ect::keys::KeyResolver;
use wimse_ect::ledger;
use wimse_ect::{Claims, Verified, VerifyOptions};

create_exception!(
    _wimse_ect,
    EctError,
    PyValueError,
    "Verification or validation failure. `code` holds the stable machine-readable \
     code used in the test vectors (e.g. `bad_signature`, `expired`, `replay`)."
);

fn ect_err(py: Python<'_>, code: &str, msg: String) -> PyErr {
    let e = EctError::new_err(msg);
    // Setting an attribute on a fresh exception instance cannot fail in practice;
    // if it does, the exception is still raised, only without `code`.
    let _ = e.value(py).setattr("code", code);
    e
}

fn to_py(py: Python<'_>, e: wimse_ect::Error) -> PyErr {
    ect_err(py, e.code(), e.to_string())
}

fn ser_err(e: impl std::fmt::Display) -> PyErr {
    PyValueError::new_err(e.to_string())
}

fn to_obj<'py, T: serde::Serialize>(py: Python<'py>, v: &T) -> PyResult<Bound<'py, PyAny>> {
    pythonize(py, v).map_err(ser_err)
}

/// A JSON value from either a `str` (JSON text) or a Python object (dict/list).
fn json_arg(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    if let Ok(s) = obj.cast::<PyString>() {
        serde_json::from_str(s.to_str()?).map_err(ser_err)
    } else {
        depythonize(obj).map_err(ser_err)
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Claims from a dict; `jti` (fresh UUIDv4) and `pred` (`[]`) are filled in when absent.
fn claims_arg(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<Claims> {
    let mut v = json_arg(obj)?;
    let m = v
        .as_object_mut()
        .ok_or_else(|| PyTypeError::new_err("claims must be a dict"))?;
    m.entry("jti").or_insert_with(|| wimse_ect::new_id().into());
    m.entry("pred").or_insert_with(|| json!([]));
    Claims::from_json(&v).map_err(|e| to_py(py, e))
}

fn verified_obj<'py>(py: Python<'py>, v: &Verified) -> PyResult<Bound<'py, PyAny>> {
    to_obj(py, &json!({"kid": v.kid, "claims": v.claims.to_json(), "known": v.known}))
}

#[allow(clippy::too_many_arguments)]
fn options(
    audience: &str,
    now: Option<i64>,
    recorded_at: Option<i64>,
    skew: i64,
    max_iat_age: i64,
    allowed_algs: Option<Vec<String>>,
    max_ancestors: usize,
    same_trust_domain: bool,
    federated: Option<Vec<String>>,
    allow_cross_workflow: bool,
) -> PyResult<VerifyOptions> {
    let mut o = match (now, recorded_at) {
        (Some(_), Some(_)) => {
            return Err(PyValueError::new_err(
                "pass either now (live) or recorded_at (archival), not both",
            ))
        }
        (None, Some(t)) => VerifyOptions::archival(audience, t),
        (Some(t), None) => VerifyOptions::live(audience, t),
        (None, None) => VerifyOptions::live(audience, unix_now()),
    };
    o.skew = skew;
    o.max_iat_age = max_iat_age;
    if let Some(a) = allowed_algs {
        o.allowed_algs = a;
    }
    o.dag = DagOptions {
        max_ancestors,
        same_trust_domain,
        federated: federated.unwrap_or_default(),
        allow_cross_workflow,
    };
    Ok(o)
}

/// Call the replay hook; `True` means the `jti` was seen before.
fn check_replay(py: Python<'_>, hook: Option<&Bound<'_, PyAny>>, jti: &str) -> PyResult<()> {
    if let Some(h) = hook {
        if h.call1((jti,))?.is_truthy()? {
            return Err(ect_err(
                py,
                "replay",
                format!("jti already seen (replay): {jti}"),
            ));
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ keys

/// An ES256 (P-256) signing key with its `kid`.
#[pyclass(module = "wimse_ect", frozen)]
struct Signer {
    inner: wimse_ect::Signer,
}

#[pymethods]
impl Signer {
    /// A fresh random key.
    #[staticmethod]
    fn generate(kid: &str) -> Self {
        Signer {
            inner: wimse_ect::Signer::generate(kid),
        }
    }

    /// Load from a private JWK (`str` or dict with `kty`, `crv`, `d`, `x`, `y`, `kid`).
    #[staticmethod]
    fn from_jwk(py: Python<'_>, jwk: &Bound<'_, PyAny>) -> PyResult<Self> {
        let text = json_arg(jwk)?.to_string();
        let inner = wimse_ect::Signer::from_jwk(&text).map_err(|e| to_py(py, e))?;
        Ok(Signer { inner })
    }

    /// A key from a fixed 32-byte scalar. For test vectors only.
    #[staticmethod]
    fn from_scalar(py: Python<'_>, kid: &str, d: &[u8]) -> PyResult<Self> {
        let d: [u8; 32] = d
            .try_into()
            .map_err(|_| PyValueError::new_err("scalar must be 32 bytes"))?;
        let inner = wimse_ect::Signer::from_scalar(kid, d).map_err(|e| to_py(py, e))?;
        Ok(Signer { inner })
    }

    #[getter]
    fn kid(&self) -> &str {
        &self.inner.kid
    }

    /// Public JWK as a dict.
    fn public_jwk<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        to_obj(py, &self.inner.public_jwk())
    }

    /// Private JWK as a dict. Contains the secret; store it like a password.
    fn private_jwk<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        to_obj(py, &self.inner.to_private_jwk())
    }

    fn __repr__(&self) -> String {
        format!("Signer(kid={:?})", self.inner.kid)
    }
}

/// Standalone key profile: a JWK Set with optional `sub` (workload identity)
/// and `revoked` per key.
#[pyclass(module = "wimse_ect")]
#[derive(Default)]
struct Jwks {
    inner: wimse_ect::Jwks,
}

#[pymethods]
impl Jwks {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Parse a JWK Set (`str` or dict with a `keys` array).
    #[staticmethod]
    fn parse(py: Python<'_>, jwks: &Bound<'_, PyAny>) -> PyResult<Self> {
        let text = json_arg(jwks)?.to_string();
        let inner = wimse_ect::Jwks::parse(&text).map_err(|e| to_py(py, e))?;
        Ok(Jwks { inner })
    }

    /// Add (or replace) the public key of `signer` under its `kid`.
    #[pyo3(signature = (signer, *, sub=None, revoked=false, alg="ES256"))]
    fn add_signer(&mut self, signer: &Signer, sub: Option<String>, revoked: bool, alg: &str) {
        self.inner.insert(
            signer.inner.kid.clone(),
            wimse_ect::KeyInfo {
                key: signer.inner.verifying_key(),
                alg: alg.to_string(),
                revoked,
                subject: sub,
            },
        );
    }

    /// Add (or replace) a public JWK (dict or `str`); `sub`, `revoked` and
    /// `alg` are read from the JWK.
    fn add_jwk(&mut self, py: Python<'_>, jwk: &Bound<'_, PyAny>) -> PyResult<()> {
        let v = json_arg(jwk)?;
        let one =
            wimse_ect::Jwks::parse(&json!({"keys": [v]}).to_string()).map_err(|e| to_py(py, e))?;
        let kid = v["kid"].as_str().unwrap_or_default().to_string();
        let info = one
            .resolve(&kid)
            .ok_or_else(|| PyValueError::new_err("JWK without kid"))?;
        self.inner.insert(kid, info);
        Ok(())
    }

    /// Public keys as a JWK Set dict.
    fn to_dict<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        to_obj(py, &self.inner.to_json())
    }

    fn kids(&self) -> Vec<String> {
        self.inner.to_json()["keys"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|k| k["kid"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn __contains__(&self, kid: &str) -> bool {
        self.inner.resolve(kid).is_some()
    }

    fn __len__(&self) -> usize {
        self.kids().len()
    }
}

// ------------------------------------------------------------------ ledger

fn dag_node_obj<'py>(py: Python<'py>, n: &dag::DagNode) -> PyResult<Bound<'py, PyAny>> {
    to_obj(
        py,
        &json!({"jti": n.jti, "wid": n.wid, "iss": n.iss, "iat": n.iat, "pred": n.pred, "digest": n.digest}),
    )
}

/// Append-only ECT ledger with a hash chain (draft L3 audit ledger). Also the ECT store
/// that DAG validation looks parents up in.
#[pyclass(module = "wimse_ect")]
#[derive(Default)]
struct Ledger {
    inner: ledger::Ledger,
}

#[pymethods]
impl Ledger {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    /// Load from JSON Lines. The chain is not checked; call `verify_chain()`.
    #[staticmethod]
    fn from_jsonl(py: Python<'_>, text: &str) -> PyResult<Self> {
        let inner = ledger::Ledger::from_jsonl(text).map_err(|e| to_py(py, e))?;
        Ok(Ledger { inner })
    }

    fn to_jsonl(&self) -> String {
        self.inner.to_jsonl()
    }

    /// Entries as dicts: `seq`, `recorded_at`, `jti`, `token`, `prev_hash`, `hash`.
    fn entries<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyAny>> {
        to_obj(py, &self.inner.entries())
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }

    fn __contains__(&self, jti: &str) -> bool {
        self.inner.get(jti).is_some()
    }

    /// The DAG node recorded for `jti` (`jti`, `wid`, `iss`, `iat`, `pred`), or None.
    fn get<'py>(&self, py: Python<'py>, jti: &str) -> PyResult<Option<Bound<'py, PyAny>>> {
        self.inner
            .get(jti)
            .map(|n| dag_node_obj(py, &n))
            .transpose()
    }

    /// Entries whose ECT lists `jti` in `pred` (lookup by predecessor), in
    /// recording order.
    fn successors<'py>(&self, py: Python<'py>, jti: &str) -> PyResult<Bound<'py, PyAny>> {
        to_obj(py, &self.inner.successors(jti))
    }

    /// Verify a token (DAG against this ledger) and record it at `recorded_at`.
    /// Returns `{"kid", "claims", "entry", "known"}`; `known` is true when the
    /// ledger already held this very token, which is then not recorded again. `jti_seen` is the optional replay
    /// hook (see `verify`); it is called only for tokens that passed every
    /// other check, before the token is recorded.
    #[pyo3(signature = (token, jwks, audience, recorded_at, *, now=None, skew=30, max_iat_age=900,
                        allowed_algs=None, max_ancestors=10_000, same_trust_domain=false,
                        federated=None, allow_cross_workflow=false, jti_seen=None))]
    #[allow(clippy::too_many_arguments)]
    fn verify_and_append<'py>(
        &mut self,
        py: Python<'py>,
        token: &str,
        jwks: &Jwks,
        audience: &str,
        recorded_at: i64,
        now: Option<i64>,
        skew: i64,
        max_iat_age: i64,
        allowed_algs: Option<Vec<String>>,
        max_ancestors: usize,
        same_trust_domain: bool,
        federated: Option<Vec<String>>,
        allow_cross_workflow: bool,
        jti_seen: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let o = options(
            audience,
            Some(now.unwrap_or(recorded_at)),
            None,
            skew,
            max_iat_age,
            allowed_algs,
            max_ancestors,
            same_trust_domain,
            federated,
            allow_cross_workflow,
        )?;
        if let Some(hook) = jti_seen.as_ref() {
            // Full verification first, so the hook only records accepted tokens.
            let v = wimse_ect::verify(token, &jwks.inner, &o, Some(&self.inner))
                .map_err(|e| to_py(py, e))?;
            // A token the ledger already holds is a repeated presentation
            // (DAG step 1), not a replay; the hook is for new tokens.
            if !v.known {
                check_replay(py, Some(hook), &v.claims.jti)?;
            }
        }
        let (v, e) = self
            .inner
            .verify_and_append(token, &jwks.inner, &o, recorded_at)
            .map_err(|e| to_py(py, e))?;
        to_obj(
            py,
            &json!({"kid": v.kid, "claims": v.claims.to_json(), "entry": e, "known": v.known}),
        )
    }

    /// Check the hash chain and sequence numbers; raises `EctError` (`ledger_tampered`).
    fn verify_chain(&self, py: Python<'_>) -> PyResult<()> {
        self.inner.verify_chain().map_err(|e| to_py(py, e))
    }

    /// Re-verify an archived ledger: chain, then every token with the
    /// archival time profile and the DAG rules. Returns the verified tokens.
    #[pyo3(signature = (jwks, audience, *, skew=30, max_iat_age=900))]
    fn verify_archive<'py>(
        &self,
        py: Python<'py>,
        jwks: &Jwks,
        audience: &str,
        skew: i64,
        max_iat_age: i64,
    ) -> PyResult<Bound<'py, PyList>> {
        let vs = self
            .inner
            .verify_archive(&jwks.inner, audience, |o| {
                o.skew = skew;
                o.max_iat_age = max_iat_age;
            })
            .map_err(|e| to_py(py, e))?;
        let out = PyList::empty(py);
        for v in &vs {
            out.append(verified_obj(py, v)?)?;
        }
        Ok(out)
    }

    fn __repr__(&self) -> String {
        format!("Ledger(entries={})", self.inner.len())
    }
}

// ------------------------------------------------------------------ functions

/// Validate a claims dict and sign it (ES256, `typ: exec+jwt`).
/// `jti` and `pred` default to a fresh UUID and `[]`.
#[pyfunction]
fn issue(py: Python<'_>, signer: &Signer, claims: &Bound<'_, PyAny>) -> PyResult<String> {
    let c = claims_arg(py, claims)?;
    wimse_ect::issue(&signer.inner, &c).map_err(|e| to_py(py, e))
}

/// Sign an arbitrary header and payload without checks (negative tests, interop).
#[pyfunction]
fn issue_unchecked(
    signer: &Signer,
    header: &Bound<'_, PyAny>,
    payload: &Bound<'_, PyAny>,
) -> PyResult<String> {
    Ok(wimse_ect::issue_unchecked(
        &signer.inner,
        &json_arg(header)?,
        &json_arg(payload)?,
    ))
}

/// A root-task claim set (fresh `jti`, `exp = now + ttl`) as a dict to fill in further.
#[pyfunction]
#[pyo3(signature = (iss, aud, exec_act, now=None, ttl=600))]
fn new_claims<'py>(
    py: Python<'py>,
    iss: &str,
    aud: &str,
    exec_act: &str,
    now: Option<i64>,
    ttl: i64,
) -> PyResult<Bound<'py, PyAny>> {
    to_obj(
        py,
        &Claims::new(iss, aud, exec_act, now.unwrap_or_else(unix_now), ttl).to_json(),
    )
}

/// Validate a claims dict (verification step 12); returns the normalised dict.
#[pyfunction]
fn validate_claims<'py>(py: Python<'py>, claims: &Bound<'_, PyAny>) -> PyResult<Bound<'py, PyAny>> {
    let v = json_arg(claims)?;
    let c = Claims::from_json(&v).map_err(|e| to_py(py, e))?;
    to_obj(py, &c.to_json())
}

/// Verify a token (draft "L2 Verification", steps 1-13) against a JWKS.
///
/// Time profile: `now` (live, default: the current time) or `recorded_at`
/// (archival). With `store` (a `Ledger`), the DAG rules are checked.
/// `jti_seen(jti) -> bool` is the replay-cache hook: called after every other
/// check passed; returning True raises `EctError` with code `replay`.
/// Returns `{"kid", "claims"}`.
#[pyfunction]
#[pyo3(signature = (token, jwks, audience, *, now=None, recorded_at=None, skew=30, max_iat_age=900,
                    allowed_algs=None, store=None, max_ancestors=10_000, same_trust_domain=false,
                    federated=None, allow_cross_workflow=false, jti_seen=None))]
#[allow(clippy::too_many_arguments)]
fn verify<'py>(
    py: Python<'py>,
    token: &str,
    jwks: &Jwks,
    audience: &str,
    now: Option<i64>,
    recorded_at: Option<i64>,
    skew: i64,
    max_iat_age: i64,
    allowed_algs: Option<Vec<String>>,
    store: Option<PyRef<'py, Ledger>>,
    max_ancestors: usize,
    same_trust_domain: bool,
    federated: Option<Vec<String>>,
    allow_cross_workflow: bool,
    jti_seen: Option<Bound<'py, PyAny>>,
) -> PyResult<Bound<'py, PyAny>> {
    let o = options(
        audience,
        now,
        recorded_at,
        skew,
        max_iat_age,
        allowed_algs,
        max_ancestors,
        same_trust_domain,
        federated,
        allow_cross_workflow,
    )?;
    let s: Option<&dyn EctStore> = store.as_ref().map(|l| &l.inner as &dyn EctStore);
    let v = wimse_ect::verify(token, &jwks.inner, &o, s).map_err(|e| to_py(py, e))?;
    if !v.known {
        check_replay(py, jti_seen.as_ref(), &v.claims.jti)?;
    }
    verified_obj(py, &v)
}

/// DAG validation (draft "DAG Validation") of a claims dict against a `Ledger`.
#[pyfunction]
#[pyo3(signature = (claims, store, *, skew=30, max_ancestors=10_000, same_trust_domain=false, federated=None,
                    allow_cross_workflow=false))]
#[allow(clippy::too_many_arguments)]
fn dag_validate(
    py: Python<'_>,
    claims: &Bound<'_, PyAny>,
    store: &Ledger,
    skew: i64,
    max_ancestors: usize,
    same_trust_domain: bool,
    federated: Option<Vec<String>>,
    allow_cross_workflow: bool,
) -> PyResult<()> {
    let v = json_arg(claims)?;
    let c = Claims::from_json(&v).map_err(|e| to_py(py, e))?;
    let o = DagOptions {
        max_ancestors,
        same_trust_domain,
        federated: federated.unwrap_or_default(),
        allow_cross_workflow,
    };
    // No token here, so an ECT with a jti the ledger holds is always a conflict.
    dag::validate(&c, None, &store.inner, &o, skew)
        .map(|_| ())
        .map_err(|e| to_py(py, e))
}

/// Trust domain of an issuer: the authority of a SPIFFE ID, else the issuer.
#[pyfunction]
fn trust_domain(iss: &str) -> String {
    dag::trust_domain(iss).to_string()
}

/// base64url (no padding) SHA-256, the format of `inp_hash` / `out_hash`.
#[pyfunction]
fn hash_b64(data: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(b) = data.cast::<PyBytes>() {
        Ok(wimse_ect::hash_b64(b.as_bytes()))
    } else if let Ok(s) = data.cast::<PyString>() {
        Ok(wimse_ect::hash_b64(s.to_str()?.as_bytes()))
    } else {
        Err(PyTypeError::new_err("hash_b64 expects bytes or str"))
    }
}

/// A fresh random UUID (v4) for `jti` or `wid`.
#[pyfunction]
fn new_id() -> String {
    wimse_ect::new_id()
}

/// A deterministic UUID (v5) from a namespace UUID and a name.
#[pyfunction]
fn derived_id(py: Python<'_>, namespace: &str, name: &str) -> PyResult<String> {
    wimse_ect::derived_id(namespace, name).map_err(|e| to_py(py, e))
}

/// The test vectors as generated by the crate (same JSON as `vectors/ect-vectors.json`).
#[pyfunction]
fn generate_vectors(py: Python<'_>) -> PyResult<Bound<'_, PyAny>> {
    to_obj(py, &wimse_ect::vectors::generate())
}

#[pymodule]
fn _wimse_ect(m: &Bound<'_, PyModule>) -> PyResult<()> {
    let py = m.py();
    m.add("EctError", py.get_type::<EctError>())?;
    m.add_class::<Signer>()?;
    m.add_class::<Jwks>()?;
    m.add_class::<Ledger>()?;
    m.add_function(wrap_pyfunction!(issue, m)?)?;
    m.add_function(wrap_pyfunction!(issue_unchecked, m)?)?;
    m.add_function(wrap_pyfunction!(new_claims, m)?)?;
    m.add_function(wrap_pyfunction!(validate_claims, m)?)?;
    m.add_function(wrap_pyfunction!(verify, m)?)?;
    m.add_function(wrap_pyfunction!(dag_validate, m)?)?;
    m.add_function(wrap_pyfunction!(trust_domain, m)?)?;
    m.add_function(wrap_pyfunction!(hash_b64, m)?)?;
    m.add_function(wrap_pyfunction!(new_id, m)?)?;
    m.add_function(wrap_pyfunction!(derived_id, m)?)?;
    m.add_function(wrap_pyfunction!(generate_vectors, m)?)?;
    m.add("TYP", wimse_ect::TYP)?;
    m.add("TYP_LEGACY", wimse_ect::TYP_LEGACY)?;
    m.add("MEDIA_TYPE", wimse_ect::MEDIA_TYPE)?;
    m.add("HEADER", wimse_ect::HEADER)?;
    m.add("EXT_MAX_BYTES", wimse_ect::EXT_MAX_BYTES)?;
    m.add("EXT_MAX_DEPTH", wimse_ect::EXT_MAX_DEPTH)?;
    m.add("LEDGER_GENESIS", ledger::GENESIS)?;
    m.add("CRATE_VERSION", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
