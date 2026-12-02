//! Keys: signing keys, public keys as JWK, and key resolution.

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use base64::Engine;
use p256::ecdsa::{SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::EncodedPoint;
use p256::FieldBytes;
use serde_json::{json, Value};

use crate::Error;

/// What a verifier knows about a key: the key itself, whether it is revoked,
/// and (when the key comes from a WIMSE Workload Identity Token) the WIT's
/// `sub`, which an ECT's `iss` must match (verification step 8).
#[derive(Debug, Clone)]
pub struct KeyInfo {
    pub key: VerifyingKey,
    /// Algorithm of the key's WIT; an ECT's `alg` must match it (step 5).
    pub alg: String,
    pub revoked: bool,
    pub subject: Option<String>,
}

/// Resolves a `kid` to a key. WIMSE deployments resolve through WITs; the
/// [`Jwks`] resolver serves environments without WIMSE infrastructure.
pub trait KeyResolver {
    fn resolve(&self, kid: &str) -> Option<KeyInfo>;
}

/// An ES256 signing key with its `kid`.
#[derive(Clone)]
pub struct Signer {
    pub kid: String,
    pub(crate) key: SigningKey,
}

impl std::fmt::Debug for Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Signer").field("kid", &self.kid).finish_non_exhaustive()
    }
}

fn coord(v: &Value, name: &str) -> Result<FieldBytes, Error> {
    let s = v[name]
        .as_str()
        .ok_or_else(|| Error::Key(format!("JWK without `{name}`")))?;
    let b = B64
        .decode(s)
        .map_err(|_| Error::Key(format!("JWK `{name}` is not base64url")))?;
    if b.len() != 32 {
        return Err(Error::Key(format!("JWK `{name}` must be 32 bytes")));
    }
    let mut fb = FieldBytes::default();
    fb.copy_from_slice(&b);
    Ok(fb)
}

fn check_ec(v: &Value) -> Result<(), Error> {
    if v["kty"] != "EC" || v["crv"] != "P-256" {
        return Err(Error::Key("only EC P-256 keys are supported".into()));
    }
    Ok(())
}

fn verifying_from_jwk(v: &Value) -> Result<VerifyingKey, Error> {
    check_ec(v)?;
    let p = EncodedPoint::<p256::NistP256>::from_affine_coordinates(&coord(v, "x")?, &coord(v, "y")?, false);
    VerifyingKey::from_encoded_point(&p).map_err(|_| Error::Key("JWK is not a valid P-256 point".into()))
}

/// Public JWK (EC P-256) for a verifying key.
pub fn public_jwk(key: &VerifyingKey, kid: &str) -> Value {
    let p = key.to_encoded_point(false);
    json!({
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "kid": kid,
        "x": B64.encode(p.x().expect("uncompressed")),
        "y": B64.encode(p.y().expect("uncompressed")),
    })
}

impl Signer {
    /// A fresh random key.
    pub fn generate(kid: impl Into<String>) -> Signer {
        Signer {
            kid: kid.into(),
            key: SigningKey::random(&mut rand_core::OsRng),
        }
    }

    /// A key from a fixed 32-byte scalar. For test vectors only.
    pub fn from_scalar(kid: impl Into<String>, d: [u8; 32]) -> Result<Signer, Error> {
        let key = SigningKey::from_bytes(&d.into()).map_err(|_| Error::Key("invalid scalar".into()))?;
        Ok(Signer { kid: kid.into(), key })
    }

    /// Load from a private JWK (`kty: EC`, `crv: P-256`, `d`, `x`, `y`, `kid`).
    pub fn from_jwk(text: &str) -> Result<Signer, Error> {
        let v: Value = serde_json::from_str(text).map_err(|e| Error::Key(e.to_string()))?;
        check_ec(&v)?;
        let key = SigningKey::from_bytes(&coord(&v, "d")?)
            .map_err(|_| Error::Key("JWK `d` is not a valid P-256 scalar".into()))?;
        if verifying_from_jwk(&v)? != *key.verifying_key() {
            return Err(Error::Key("JWK `d` does not match `x`/`y`".into()));
        }
        let kid = v["kid"]
            .as_str()
            .filter(|k| !k.is_empty())
            .ok_or_else(|| Error::Key("JWK without `kid`".into()))?;
        Ok(Signer { kid: kid.to_string(), key })
    }

    /// Private JWK. Contains the secret; store it like a password.
    pub fn to_private_jwk(&self) -> Value {
        let mut v = public_jwk(self.key.verifying_key(), &self.kid);
        v["d"] = B64.encode(self.key.to_bytes()).into();
        v
    }

    pub fn public_jwk(&self) -> Value {
        public_jwk(self.key.verifying_key(), &self.kid)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        *self.key.verifying_key()
    }
}

/// Standalone key profile: a JWK Set, optionally with `sub` (the workload
/// identity the key belongs to) and `revoked: true` per key.
#[derive(Debug, Clone, Default)]
pub struct Jwks {
    keys: Vec<(String, KeyInfo)>,
}

impl Jwks {
    pub fn parse(text: &str) -> Result<Jwks, Error> {
        let v: Value = serde_json::from_str(text).map_err(|e| Error::Key(e.to_string()))?;
        let arr = v["keys"]
            .as_array()
            .ok_or_else(|| Error::Key("JWKS without `keys` array".into()))?;
        let mut keys = Vec::new();
        for k in arr {
            let kid = k["kid"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| Error::Key("JWK without `kid`".into()))?;
            if keys.iter().any(|(id, _)| id == kid) {
                return Err(Error::Key(format!("duplicate kid `{kid}`")));
            }
            keys.push((
                kid.to_string(),
                KeyInfo {
                    key: verifying_from_jwk(k)?,
                    alg: k["alg"].as_str().unwrap_or("ES256").to_string(),
                    revoked: k["revoked"].as_bool().unwrap_or(false),
                    subject: k["sub"].as_str().map(str::to_string),
                },
            ));
        }
        Ok(Jwks { keys })
    }

    pub fn insert(&mut self, kid: impl Into<String>, info: KeyInfo) {
        let kid = kid.into();
        self.keys.retain(|(k, _)| *k != kid);
        self.keys.push((kid, info));
    }

    /// JSON form of the set (public keys only).
    pub fn to_json(&self) -> Value {
        json!({ "keys": self.keys.iter().map(|(kid, i)| {
            let mut j = public_jwk(&i.key, kid);
            j["alg"] = i.alg.clone().into();
            if let Some(s) = &i.subject { j["sub"] = s.clone().into(); }
            if i.revoked { j["revoked"] = true.into(); }
            j
        }).collect::<Vec<_>>() })
    }
}

impl KeyResolver for Jwks {
    fn resolve(&self, kid: &str) -> Option<KeyInfo> {
        self.keys.iter().find(|(k, _)| k == kid).map(|(_, i)| i.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwk_roundtrip() {
        let s = Signer::generate("k1");
        let back = Signer::from_jwk(&s.to_private_jwk().to_string()).unwrap();
        assert_eq!(back.verifying_key(), s.verifying_key());
        let set = Jwks::parse(&json!({"keys": [s.public_jwk()]}).to_string()).unwrap();
        assert_eq!(set.resolve("k1").unwrap().key, s.verifying_key());
        assert!(set.resolve("k2").is_none());
    }

    #[test]
    fn rejects_bad_keys() {
        assert!(Jwks::parse(r#"{"keys":[{"kty":"RSA","kid":"a"}]}"#).is_err());
        let mut j = Signer::generate("k").to_private_jwk();
        j["d"] = B64.encode([7u8; 32]).into();
        assert!(Signer::from_jwk(&j.to_string()).is_err(), "d must match x/y");
    }
}
