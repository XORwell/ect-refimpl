//! Append-only ECT ledger with a hash chain (draft "Audit Ledger Interface"; L2 verification step 14).
//!
//! Each entry stores the token as received, the time it was recorded and a
//! sequence number; `hash = SHA-256(prev_hash || seq || recorded_at || token)`
//! chains the entries so that editing, deleting or reordering any entry is
//! detected by [`Ledger::verify_chain`]. Serialised as JSON Lines.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::dag::{DagNode, EctStore};
use crate::{verify, Claims, Error, KeyResolver, Verified, VerifyOptions};

pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub seq: u64,
    pub recorded_at: i64,
    pub jti: String,
    pub token: String,
    pub prev_hash: String,
    pub hash: String,
}

fn entry_hash(prev: &str, seq: u64, recorded_at: i64, token: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(seq.to_be_bytes());
    h.update(recorded_at.to_be_bytes());
    h.update(token.as_bytes());
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// In-memory ledger; persist with [`Ledger::to_jsonl`] / [`Ledger::from_jsonl`].
#[derive(Debug, Default, Clone)]
pub struct Ledger {
    entries: Vec<Entry>,
    nodes: BTreeMap<String, DagNode>,
}

impl EctStore for Ledger {
    fn get(&self, jti: &str) -> Option<DagNode> {
        self.nodes.get(jti).cloned()
    }
}

/// Claims of a token without verifying it (the ledger only accepts tokens
/// that were verified before they were appended).
fn unverified_claims(token: &str) -> Result<Claims, Error> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine;
    let p = token
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::Malformed("not a JWS".into()))?;
    let v: serde_json::Value = serde_json::from_slice(
        &B64.decode(p).map_err(|_| Error::Malformed("payload".into()))?,
    )
    .map_err(|_| Error::Malformed("payload".into()))?;
    Claims::from_json(&v)
}

impl Ledger {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn push(&mut self, token: &str, claims: &Claims, recorded_at: i64) -> Entry {
        let seq = self.entries.last().map_or(1, |e| e.seq + 1);
        let prev = self.entries.last().map_or(GENESIS.to_string(), |e| e.hash.clone());
        let e = Entry {
            seq,
            recorded_at,
            jti: claims.jti.clone(),
            token: token.to_string(),
            hash: entry_hash(&prev, seq, recorded_at, token),
            prev_hash: prev,
        };
        self.nodes.insert(claims.jti.clone(), DagNode::of_token(claims, token));
        self.entries.push(e.clone());
        e
    }

    /// The entries whose ECT lists `jti` in `pred` (draft "Baseline Ledger
    /// Requirements", lookup by predecessor), in recording order.
    pub fn successors(&self, jti: &str) -> Vec<&Entry> {
        self.entries
            .iter()
            .filter(|e| self.nodes.get(&e.jti).is_some_and(|n| n.pred.iter().any(|p| p == jti)))
            .collect()
    }

    /// Verify a token live (DAG against this ledger) and record it. A token
    /// the ledger already holds is verified again and not recorded a second
    /// time; its existing entry is returned.
    pub fn verify_and_append(
        &mut self,
        token: &str,
        keys: &dyn KeyResolver,
        opts: &VerifyOptions,
        recorded_at: i64,
    ) -> Result<(Verified, Entry), Error> {
        let v = verify(token, keys, opts, Some(&*self))?;
        if v.known {
            let e = self
                .entries
                .iter()
                .find(|e| e.jti == v.claims.jti)
                .cloned()
                .ok_or_else(|| Error::DuplicateJti(v.claims.jti.clone()))?;
            return Ok((v, e));
        }
        let e = self.push(token, &v.claims, recorded_at);
        Ok((v, e))
    }

    /// The claims of the recorded ECT with this `jti`.
    pub fn claims(&self, jti: &str) -> Option<Claims> {
        let e = self.entries.iter().find(|e| e.jti == jti)?;
        unverified_claims(&e.token).ok()
    }

    /// Append a token without verifying it. For tests and for tools that
    /// build ledger files; a ledger built this way proves nothing until
    /// [`Ledger::verify_archive`] has passed.
    pub fn record_unchecked(&mut self, token: &str, recorded_at: i64) -> Result<Entry, Error> {
        let c = unverified_claims(token)?;
        Ok(self.push(token, &c, recorded_at))
    }

    /// Check the hash chain and sequence numbers.
    pub fn verify_chain(&self) -> Result<(), Error> {
        let mut prev = GENESIS.to_string();
        for (i, e) in self.entries.iter().enumerate() {
            if e.seq != i as u64 + 1
                || e.prev_hash != prev
                || e.hash != entry_hash(&prev, e.seq, e.recorded_at, &e.token)
            {
                return Err(Error::LedgerTampered(e.seq));
            }
            prev = e.hash.clone();
        }
        Ok(())
    }

    /// Re-verify an archived ledger: the hash chain, then every token in
    /// order with the archival time profile (each against its own
    /// `recorded_at`) and the DAG rules against the entries before it.
    pub fn verify_archive(
        &self,
        keys: &dyn KeyResolver,
        audience: &str,
        configure: impl Fn(&mut VerifyOptions),
    ) -> Result<Vec<Verified>, Error> {
        self.verify_chain()?;
        let mut replay = Ledger::new();
        let mut out = Vec::new();
        for e in &self.entries {
            let mut o = VerifyOptions::archival(audience, e.recorded_at);
            configure(&mut o);
            let (v, _) = replay.verify_and_append(&e.token, keys, &o, e.recorded_at)?;
            // A ledger holds each ECT once: no earlier entry has the same jti.
            if v.known {
                return Err(Error::DuplicateJti(e.jti.clone()));
            }
            if v.claims.jti != e.jti {
                return Err(Error::LedgerTampered(e.seq));
            }
            out.push(v);
        }
        Ok(out)
    }

    pub fn to_jsonl(&self) -> String {
        self.entries
            .iter()
            .map(|e| serde_json::to_string(e).expect("serializable") + "\n")
            .collect()
    }

    /// Load a ledger. The chain is not checked here; call
    /// [`Ledger::verify_chain`] or [`Ledger::verify_archive`].
    pub fn from_jsonl(text: &str) -> Result<Ledger, Error> {
        let mut l = Ledger::new();
        for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let e: Entry = serde_json::from_str(line)
                .map_err(|x| Error::Malformed(format!("ledger line {}: {x}", i + 1)))?;
            let c = unverified_claims(&e.token)?;
            l.nodes.insert(c.jti.clone(), DagNode::of_token(&c, &e.token));
            l.entries.push(e);
        }
        Ok(l)
    }
}
