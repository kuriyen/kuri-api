//! Runs a case through the crate, and says what it answers in the model's
//! words.

use ed25519_dalek::SigningKey;
use kuri_api::grant::{Grant, IssuerKey, Malformed, PrincipalId, Rejection, Target, Verified};
use kuri_api::registry::{CapabilityKind, NodeId, Scope};
use kuri_api::request::{HolderKey, Refusal, RequestDigest, Requests};
use kuri_api::revocation::{Heard, Revocation, RevocationError, RevocationList, RevokeHeartbeat};
use serde_json::Value;

use crate::cases::{hex, holder, issuer, unhex};

pub fn run(case: &Value) -> Vec<String> {
    let key = IssuerKey::from_bytes(&issuer().verifying_key().to_bytes()).expect("a key");
    // Started long before anything, so that no request is from before.
    let mut requests = Requests::new(key.clone(), i64::MIN);
    let steps = case["steps"].as_array().expect("steps");
    let mut out = Vec::new();
    for (i, step) in steps.iter().enumerate() {
        let now = || step["now"].as_i64().expect("a time");
        let answer = match step["do"].as_str().expect("what to do") {
            "signed bytes" => match grant(&step["grant"]).signed_bytes() {
                Ok(bytes) => hex(&bytes),
                Err(e) => malformed(e),
            },
            "check" => with_target(&step["target"], |target| {
                match grant(&step["grant"]).check(&key, target, now()) {
                    Ok(v) => verified(&v),
                    Err(e) => rejection(e),
                }
            }),
            "serve" => with_target(&step["target"], |target| {
                let grant = grant(&step["grant"]);
                let digest = RequestDigest::of("registry/1.Watch", b"body");
                let mut nonce = [0; 16];
                nonce[..8].copy_from_slice(&(i as u64).to_le_bytes());
                let id = grant.grant_id.as_deref().unwrap_or_default();
                let holder = HolderKey::from_seed(&SigningKey::to_bytes(&holder()));
                let signature = holder.sign(id, &digest, now(), nonce);
                match requests.check(&grant, target, &digest, &signature, now()) {
                    Ok(v) => verified(&v),
                    Err(Refusal::NotReady) => "not ready".into(),
                    Err(Refusal::Revoked) => "revoked".into(),
                    Err(Refusal::Grant(e)) => rejection(e),
                    Err(e) => format!("not modelled: {e}"),
                }
            }),
            "answer" => {
                let list = RevocationList {
                    revocations: step["list"]
                        .as_array()
                        .expect("a list")
                        .iter()
                        .map(revocation)
                        .collect(),
                    newest: heartbeat(&step["newest"]),
                };
                taken(requests.revocations().answer(&list))
            }
            "revocation" => {
                let revocation = revocation(&step["revocation"]);
                taken(requests.revocations().revoked(&revocation))
            }
            "heartbeat" => {
                let heartbeat = heartbeat(&step["heartbeat"]);
                match requests.revocations().heartbeat(&heartbeat) {
                    Ok(Heard::UpToDate) => "up to date".into(),
                    Ok(Heard::AskAgain) => "ask again".into(),
                    Err(e) => revocation_error(e),
                }
            }
            "prune" => {
                requests.prune(now());
                "ok".into()
            }
            "is revoked" => {
                let principal = PrincipalId {
                    bytes: bytes(&step["principal"]),
                };
                requests
                    .revocations()
                    .is_revoked(&principal, now())
                    .to_string()
            }
            other => panic!("no such step: {other}"),
        };
        out.push(format!("{answer} [{}]", requests.revocations().len()));
    }
    out
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().expect("bytes as hex"))
}

fn some_bytes(v: &Value) -> Option<Vec<u8>> {
    v.as_str().map(unhex)
}

fn grant(v: &Value) -> Grant {
    Grant {
        principal: some_bytes(&v["principal"]).map(|bytes| PrincipalId { bytes }),
        provider: some_bytes(&v["provider"]).map(|bytes| NodeId { bytes }),
        kind: v["kind"].as_str().map(CapabilityKind::from_name),
        instance: some_bytes(&v["instance"]).map(|b| String::from_utf8(b).expect("text")),
        scope: v["scope"].as_str().map(Scope::from_name),
        holder_key: some_bytes(&v["holder_key"]),
        grant_id: some_bytes(&v["grant_id"]),
        expires_utc_ns: v["expires"].as_i64(),
        issued_epoch: some_bytes(&v["epoch"]),
        max_lifetime_ns: v["lifetime"].as_i64(),
        signature: some_bytes(&v["signature"]),
    }
}

fn with_target(v: &Value, then: impl FnOnce(&Target<'_>) -> String) -> String {
    let node = NodeId {
        bytes: bytes(&v["node"]),
    };
    let instance = String::from_utf8(bytes(&v["instance"])).expect("text");
    then(&Target {
        node: &node,
        kind: CapabilityKind::from_name(v["kind"].as_str().expect("a kind")),
        instance: &instance,
    })
}

fn signature(v: &Value) -> [u8; 64] {
    bytes(&v["signature"]).try_into().expect("64 bytes")
}

fn revocation(v: &Value) -> Revocation {
    Revocation {
        principal: PrincipalId {
            bytes: bytes(&v["principal"]),
        },
        revoked_ns: v["revoked"].as_i64().expect("a time"),
        until_ns: v["until"].as_i64().expect("a time"),
        signature: signature(v),
    }
}

fn heartbeat(v: &Value) -> RevokeHeartbeat {
    RevokeHeartbeat {
        revoked_ns: v["revoked"].as_i64().expect("a time"),
        signature: signature(v),
    }
}

fn malformed(e: Malformed) -> String {
    format!("malformed {}", e.0)
}

fn rejection(e: Rejection) -> String {
    match e {
        Rejection::Malformed(e) => malformed(e),
        Rejection::BadSignature => "bad signature".into(),
        Rejection::WrongTarget => "wrong target".into(),
        Rejection::Expired => "expired".into(),
        Rejection::DeadlineTooFar => "deadline too far".into(),
        e => format!("not modelled: {e}"),
    }
}

fn verified(v: &Verified) -> String {
    format!(
        "ok {} {} {} {} {}",
        hex(&v.principal.bytes),
        hex(&v.grant_id),
        hex(&v.holder_key),
        v.scope.name(),
        v.expires_ns
    )
}

fn revocation_error(e: RevocationError) -> String {
    match e {
        RevocationError::BadSignature => "bad signature".into(),
        RevocationError::Malformed => "malformed".into(),
        e => format!("not modelled: {e}"),
    }
}

fn taken(result: Result<(), RevocationError>) -> String {
    result.map_or_else(revocation_error, |()| "ok".into())
}
