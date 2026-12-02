//! DAG validation (draft "DAG Validation").

use std::collections::{BTreeSet, VecDeque};

use crate::{Claims, Error};

/// The parts of a recorded ECT that DAG validation needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagNode {
    pub jti: String,
    pub wid: Option<String>,
    pub iss: String,
    pub iat: i64,
    pub pred: Vec<String>,
    /// [`crate::token_digest`] of the recorded token, if the store keeps it.
    /// Without it, any second ECT with this `jti` counts as a conflict.
    pub digest: Option<String>,
}

impl From<&Claims> for DagNode {
    fn from(c: &Claims) -> Self {
        DagNode {
            jti: c.jti.clone(),
            wid: c.wid.clone(),
            iss: c.iss.clone(),
            iat: c.iat,
            pred: c.pred.clone(),
            digest: None,
        }
    }
}

impl DagNode {
    /// The node of a recorded token, with the digest that identifies it.
    pub fn of_token(c: &Claims, token: &str) -> Self {
        DagNode { digest: Some(crate::token_digest(token)), ..DagNode::from(c) }
    }
}

/// Where previously accepted ECTs are looked up (an ECT store or ledger).
pub trait EctStore {
    fn get(&self, jti: &str) -> Option<DagNode>;
}

#[derive(Debug, Clone)]
pub struct DagOptions {
    /// Upper bound on ancestors visited (DoS protection; draft: ~10,000).
    pub max_ancestors: usize,
    /// Require parents to be in the same trust domain as the child. Trust
    /// domains are compared for `spiffe://` issuers; other issuers are
    /// compared as a whole.
    pub same_trust_domain: bool,
    /// Additional trust domains accepted as federated.
    pub federated: Vec<String>,
    /// Deployment policy permitting parents from another workflow (draft
    /// "Workflow Consistency"). Off by default: when the child carries `wid`,
    /// a parent whose `wid` differs (or is absent) is rejected.
    pub allow_cross_workflow: bool,
}

impl Default for DagOptions {
    fn default() -> Self {
        DagOptions {
            max_ancestors: 10_000,
            same_trust_domain: false,
            federated: vec![],
            allow_cross_workflow: false,
        }
    }
}

/// Trust domain of an issuer: the authority of a SPIFFE ID, else the issuer.
pub fn trust_domain(iss: &str) -> &str {
    iss.strip_prefix("spiffe://")
        .map(|r| r.split('/').next().unwrap_or(r))
        .unwrap_or(iss)
}

/// DAG validation of `c` against `store`. `digest` is the
/// [`crate::token_digest`] of the token being validated. Returns `true` when
/// the store already holds that very token (a repeated presentation, which
/// is accepted and must not be recorded again), `false` for a new ECT.
pub fn validate(
    c: &Claims,
    digest: Option<&str>,
    store: &dyn EctStore,
    o: &DagOptions,
    skew: i64,
) -> Result<bool, Error> {
    // 1. Uniqueness across the store, whatever the `wid`. The same token
    // again is a repeated presentation; another ECT with this `jti` is
    // rejected.
    if let Some(prev) = store.get(&c.jti) {
        return match (digest, prev.digest.as_deref()) {
            (Some(a), Some(b)) if a == b => Ok(true),
            _ => Err(Error::DuplicateJti(c.jti.clone())),
        };
    }
    let my_domain = trust_domain(&c.iss);
    for p in &c.pred {
        // 2. Parent exists.
        let node = store.get(p).ok_or_else(|| Error::UnknownParent(p.clone()))?;
        // 3. Temporal order: parent.iat < child.iat + skew.
        if node.iat >= c.iat + skew {
            return Err(Error::ParentInFuture(p.clone()));
        }
        // 5. Trust domain.
        if o.same_trust_domain {
            let d = trust_domain(&node.iss);
            if d != my_domain && !o.federated.iter().any(|f| f == d) {
                return Err(Error::TrustDomain(p.clone()));
            }
        }
        // 6. Workflow consistency: a child with `wid` only links to parents
        // of the same workflow, unless deployment policy permits otherwise.
        if c.wid.is_some() && node.wid != c.wid && !o.allow_cross_workflow {
            return Err(Error::WorkflowMismatch(p.clone()));
        }
    }
    // 4. Acyclicity and the ancestor limit.
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<String> = c.pred.iter().cloned().collect();
    while let Some(j) = queue.pop_front() {
        if j == c.jti {
            return Err(Error::Cycle(j));
        }
        if !seen.insert(j.clone()) {
            continue;
        }
        if seen.len() > o.max_ancestors {
            return Err(Error::TooManyAncestors(o.max_ancestors));
        }
        if let Some(n) = store.get(&j) {
            queue.extend(n.pred);
        }
    }
    Ok(false)
}
