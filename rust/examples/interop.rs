//! Rust adapter for `interop/run.sh`.
//!
//! - `cargo run --example interop -- verify < cases.json`: input has the shape of
//!   `vectors/ect-vectors.json` (`jwks`, `cases[].{name, token, context}`); prints
//!   `{"name": "code"}` with the vectors' error codes (`valid` on success).
//! - `cargo run --example interop -- sign < items.json`: input is
//!   `{"private_jwks": {"keys": [...]}, "items": [{"name", "kid", "claims"}]}`;
//!   prints `{"name": "token"}` signed with [`wimse_ect::issue`].

use std::io::Read;

use serde_json::{Map, Value};
use wimse_ect::ledger::Ledger;
use wimse_ect::{issue, verify, Claims, Jwks, Signer, VerifyOptions};

fn verify_cases(input: &Value) -> Result<Map<String, Value>, String> {
    let keys = Jwks::parse(&input["jwks"].to_string()).map_err(|e| e.to_string())?;
    let mut out = Map::new();
    for case in input["cases"].as_array().ok_or("no cases")? {
        let name = case["name"].as_str().ok_or("case without name")?;
        let ctx = &case["context"];
        let audience = ctx["audience"].as_str().ok_or("no audience")?;
        let skew = ctx["skew"].as_i64().unwrap_or(30);
        let max_age = ctx["max_iat_age"].as_i64().unwrap_or(900);
        let mut ledger = Ledger::new();
        let prior_now = ctx["prior_now"].as_i64().unwrap_or(0);
        let priors: Vec<&Value> = ctx["prior_tokens"]
            .as_array()
            .into_iter()
            .flatten()
            .collect();
        // Optional: one recording time per prior token (archival verification of a
        // ledger); without it every prior token is verified at `prior_now`.
        let prior_times: Option<Vec<i64>> = match ctx.get("prior_recorded_at") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_array()
                    .ok_or("prior_recorded_at not an array")?
                    .iter()
                    .map(|t| t.as_i64().ok_or("prior_recorded_at entry not an integer"))
                    .collect::<Result<_, _>>()?,
            ),
        };
        if let Some(times) = &prior_times {
            if times.len() != priors.len() {
                return Err(format!(
                    "case {name}: {} prior_recorded_at values for {} prior tokens",
                    times.len(),
                    priors.len()
                ));
            }
        }
        for (i, prior) in priors.into_iter().enumerate() {
            let prior_now = prior_times.as_ref().map_or(prior_now, |t| t[i]);
            let mut o = VerifyOptions::live(audience, prior_now);
            o.skew = skew;
            o.max_iat_age = max_age;
            ledger
                .verify_and_append(
                    prior.as_str().ok_or("prior not a string")?,
                    &keys,
                    &o,
                    prior_now,
                )
                .map_err(|e| format!("case {name}: prior token rejected: {e}"))?;
        }
        let t = &ctx["time"];
        let mut o = match t["profile"].as_str() {
            Some("archival") => VerifyOptions::archival(
                audience,
                t["recorded_at"].as_i64().ok_or("no recorded_at")?,
            ),
            _ => VerifyOptions::live(audience, t["now"].as_i64().ok_or("no now")?),
        };
        o.skew = skew;
        o.max_iat_age = max_age;
        let token = case["token"].as_str().ok_or("token not a string")?;
        let code = match verify(token, &keys, &o, Some(&ledger)) {
            Ok(_) => "valid".to_string(),
            Err(e) => e.code().to_string(),
        };
        out.insert(name.into(), code.into());
    }
    Ok(out)
}

fn sign_items(input: &Value) -> Result<Map<String, Value>, String> {
    let mut signers = Vec::new();
    for k in input["private_jwks"]["keys"]
        .as_array()
        .ok_or("no private_jwks")?
    {
        signers.push(Signer::from_jwk(&k.to_string()).map_err(|e| e.to_string())?);
    }
    let mut out = Map::new();
    for item in input["items"].as_array().ok_or("no items")? {
        let name = item["name"].as_str().ok_or("item without name")?;
        let kid = item["kid"].as_str().ok_or("item without kid")?;
        let signer = signers
            .iter()
            .find(|s| s.kid == kid)
            .ok_or(format!("no private key {kid}"))?;
        let claims = Claims::from_json(&item["claims"]).map_err(|e| format!("item {name}: {e}"))?;
        let token = issue(signer, &claims).map_err(|e| format!("item {name}: {e}"))?;
        out.insert(name.into(), token.into());
    }
    Ok(out)
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let mut text = String::new();
    std::io::stdin()
        .read_to_string(&mut text)
        .expect("read stdin");
    let input: Value = serde_json::from_str(&text).expect("input is JSON");
    let result = match mode.as_str() {
        "verify" => verify_cases(&input),
        "sign" => sign_items(&input),
        _ => Err("usage: interop verify|sign < input.json".into()),
    };
    match result {
        Ok(m) => println!(
            "{}",
            serde_json::to_string_pretty(&Value::Object(m)).expect("json")
        ),
        Err(e) => {
            eprintln!("interop: {e}");
            std::process::exit(1);
        }
    }
}
