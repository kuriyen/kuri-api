//! Making cases: the issuer that signs, and the steps.

use ed25519_dalek::{Signer, SigningKey};
use kuri_api::grant::{Grant, PrincipalId};
use kuri_api::revocation::{Revocation, RevokeHeartbeat};
use serde_json::{json, Value};

pub const SECOND: i64 = 1_000_000_000;
pub const LIFETIME: i64 = 300 * SECOND;
/// The longest lifetime and the slack: the furthest off that a deadline is
/// taken, and how long a revocation lasts.
pub const FURTHEST: i64 = 330 * SECOND;
pub const STEP_BACK: i64 = 2 * SECOND;
pub const NOW: i64 = 1_800_000_000 * SECOND;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

pub fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

pub fn holder() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

/// A case as it is made: what the issuer signed, and the steps so far.
#[derive(Default)]
pub struct Case {
    signed: Vec<Value>,
    steps: Vec<Value>,
}

impl Case {
    fn sign(&mut self, bytes: &[u8]) -> [u8; 64] {
        let signature = issuer().sign(bytes).to_bytes();
        self.signed
            .push(json!({"bytes": hex(bytes), "signature": hex(&signature)}));
        signature
    }

    /// Signs a grant, if it has bytes to sign.
    pub fn sign_grant(&mut self, grant: &mut Grant) {
        if let Ok(bytes) = grant.signed_bytes() {
            grant.signature = Some(self.sign(&bytes).to_vec());
        }
    }

    pub fn revocation(&mut self, principal: &[u8], revoked_ns: i64, until_ns: i64) -> Revocation {
        let principal = PrincipalId {
            bytes: principal.to_vec(),
        };
        let bytes = Revocation::signed_bytes(&principal, revoked_ns, until_ns);
        Revocation {
            signature: self.sign(&bytes),
            principal,
            revoked_ns,
            until_ns,
        }
    }

    pub fn heartbeat(&mut self, revoked_ns: i64) -> RevokeHeartbeat {
        RevokeHeartbeat {
            signature: self.sign(&RevokeHeartbeat::signed_bytes(revoked_ns)),
            revoked_ns,
        }
    }

    pub fn step(&mut self, step: Value) {
        self.steps.push(step);
    }

    pub fn take(&mut self, revocation: &Revocation) {
        self.step(json!({"do": "revocation", "revocation": revocation_json(revocation)}));
    }

    pub fn answer(&mut self, list: &[Revocation], newest: &RevokeHeartbeat) {
        let list: Vec<Value> = list.iter().map(revocation_json).collect();
        self.step(json!({"do": "answer", "list": list, "newest": heartbeat_json(newest)}));
    }

    pub fn hear(&mut self, heartbeat: &RevokeHeartbeat) {
        self.step(json!({"do": "heartbeat", "heartbeat": heartbeat_json(heartbeat)}));
    }

    pub fn prune(&mut self, now: i64) {
        self.step(json!({"do": "prune", "now": now}));
    }

    pub fn is_revoked(&mut self, principal: &[u8], now: i64) {
        self.step(json!({"do": "is revoked", "principal": hex(principal), "now": now}));
    }

    pub fn signed_bytes(&mut self, grant: &Grant) {
        self.step(json!({"do": "signed bytes", "grant": grant_json(grant)}));
    }

    pub fn present(&mut self, how: &str, grant: &Grant, target: &Value, now: i64) {
        self.step(json!({"do": how, "grant": grant_json(grant), "target": target, "now": now}));
    }

    pub fn done(self, name: Option<&str>) -> Value {
        let mut case = json!({"signed": self.signed, "steps": self.steps});
        if let Some(name) = name {
            case["name"] = name.into();
        }
        case
    }
}

pub fn revocation_json(r: &Revocation) -> Value {
    json!({"principal": hex(&r.principal.bytes), "revoked": r.revoked_ns, "until": r.until_ns,
           "signature": hex(&r.signature)})
}

pub fn heartbeat_json(h: &RevokeHeartbeat) -> Value {
    json!({"revoked": h.revoked_ns, "signature": hex(&h.signature)})
}

pub fn grant_json(g: &Grant) -> Value {
    json!({
        "principal": g.principal.as_ref().map(|p| hex(&p.bytes)),
        "provider": g.provider.as_ref().map(|p| hex(&p.bytes)),
        "kind": g.kind.map(|k| k.name()),
        "instance": g.instance.as_ref().map(|i| hex(i.as_bytes())),
        "scope": g.scope.map(|s| s.name()),
        "holder_key": g.holder_key.as_deref().map(hex),
        "grant_id": g.grant_id.as_deref().map(hex),
        "expires": g.expires_utc_ns,
        "epoch": g.issued_epoch.as_deref().map(hex),
        "lifetime": g.max_lifetime_ns,
        "signature": g.signature.as_deref().map(hex),
    })
}
