//! Cases made up from a seed. Most start from a grant that passes and change
//! a thing or two, and most times lie on or next to a bound, since that is
//! where the two could differ.

use kuri_api::grant::{Grant, PrincipalId};
use kuri_api::registry::{CapabilityKind, NodeId, Scope};
use serde_json::{json, Value};

use crate::cases::{hex, holder, Case, FURTHEST, LIFETIME, NOW, SECOND, STEP_BACK};

/// What 10 000 cases must have reached, whatever the seed.
pub const REACHES: &[&str] = &[
    "answer: bad signature",
    "answer: malformed",
    "answer: ok",
    "check: bad signature",
    "check: deadline too far",
    "check: expired",
    "check: malformed expires_utc_ns",
    "check: malformed grant_id",
    "check: malformed holder_key",
    "check: malformed instance",
    "check: malformed issued_epoch",
    "check: malformed kind",
    "check: malformed max_lifetime_ns",
    "check: malformed principal",
    "check: malformed provider",
    "check: malformed scope",
    "check: malformed signature",
    "check: ok",
    "check: wrong target",
    "heartbeat: ask again",
    "heartbeat: bad signature",
    "heartbeat: up to date",
    "is revoked: false",
    "is revoked: true",
    "prune: ok",
    "revocation: bad signature",
    "revocation: malformed",
    "revocation: ok",
    "serve: expired",
    "serve: not ready",
    "serve: ok",
    "serve: revoked",
    "signed bytes: bytes",
];

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(from.len())].clone()
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.next() as u8).collect()
    }

    /// A time on or next to a bound that lies this far after `from`.
    fn near(&mut self, from: i64, bounds: &[i64]) -> i64 {
        let step = self.pick(&[-1, 0, 0, 1]);
        from.saturating_add(self.pick(bounds)).saturating_add(step)
    }

    /// A field whose length is within `1..=max`, or just outside.
    fn field(&mut self, max: usize) -> Option<Vec<u8>> {
        match self.below(6) {
            0 => None,
            1 => Some(Vec::new()),
            2 => Some(self.bytes(max + 1)),
            3 => Some(self.bytes(max)),
            4 => Some(self.bytes(1)),
            _ => {
                let len = 1 + self.below(max);
                Some(self.bytes(len))
            }
        }
    }

    fn text(&mut self) -> Option<String> {
        match self.below(6) {
            0 => None,
            1 => Some(String::new()),
            2 => Some("x".repeat(65)),
            3 => Some("x".repeat(64)),
            // 63 and 66 bytes, by fewer characters.
            4 => Some("門".repeat(21)),
            _ => Some("門".repeat(22)),
        }
    }
}

const EXTREMES: &[i64] = &[i64::MIN, i64::MIN + 1, -1, 0, 1, i64::MAX - 1, i64::MAX];

pub fn cases(seed: u64, count: u64) -> impl Iterator<Item = Value> {
    (0..count).map(move |i| {
        let mut r = Random(seed.rotate_left(32) ^ i);
        r.next();
        if r.one_in(2) {
            grants(&mut r)
        } else {
            revocations(&mut r)
        }
    })
}

/// A grant that passes for [`target`] until `expires`.
pub fn good(principal: &[u8], expires: i64) -> Grant {
    Grant {
        principal: Some(PrincipalId {
            bytes: principal.to_vec(),
        }),
        provider: Some(NodeId {
            bytes: b"camera".to_vec(),
        }),
        kind: Some(CapabilityKind::Sensor),
        instance: Some("front-door".into()),
        scope: Some(Scope::OwnerPrivate),
        holder_key: Some(holder().verifying_key().to_bytes().to_vec()),
        grant_id: Some(vec![1; 16]),
        expires_utc_ns: Some(expires),
        issued_epoch: Some(vec![2; 8]),
        max_lifetime_ns: Some(LIFETIME),
        signature: None,
    }
}

pub fn target() -> Value {
    json!({"node": hex(b"camera"), "kind": "sensor", "instance": hex(b"front-door")})
}

fn change(r: &mut Random, g: &mut Grant) {
    let kinds = [CapabilityKind::ALL, &[CapabilityKind::Unknown]].concat();
    let scopes = [Scope::ALL, &[Scope::Unknown]].concat();
    match r.below(10) {
        0 => g.principal = r.field(64).map(|bytes| PrincipalId { bytes }),
        1 => g.provider = r.field(64).map(|bytes| NodeId { bytes }),
        2 => g.kind = (!r.one_in(5)).then(|| r.pick(&kinds)),
        3 => g.instance = r.text(),
        4 => g.scope = (!r.one_in(5)).then(|| r.pick(&scopes)),
        5 => g.holder_key = r.field(32),
        6 => g.grant_id = r.field(32),
        7 => {
            g.expires_utc_ns = match r.below(4) {
                0 => None,
                1 => Some(r.pick(EXTREMES)),
                _ => Some(r.near(NOW, &[0, SECOND, LIFETIME, FURTHEST, FURTHEST + SECOND])),
            }
        }
        8 => g.issued_epoch = r.field(32),
        _ => {
            g.max_lifetime_ns = match r.below(4) {
                0 => None,
                1 => Some(r.pick(EXTREMES)),
                2 => Some(r.near(0, &[0, 1, LIFETIME])),
                _ => Some(1 + (r.next() % LIFETIME as u64) as i64),
            }
        }
    }
}

fn grants(r: &mut Random) -> Value {
    let mut case = Case::default();
    let expires = r.near(NOW, &[SECOND, LIFETIME, FURTHEST]);
    let mut g = good(b"owner", expires);
    for _ in 0..r.pick(&[0, 1, 1, 1, 2, 3]) {
        change(r, &mut g);
    }
    case.sign_grant(&mut g);
    case.signed_bytes(&g);
    // Changed after it was signed.
    if r.one_in(5) {
        change(r, &mut g);
        case.signed_bytes(&g);
    }
    match (r.below(16), &mut g.signature) {
        (0, s) => *s = None,
        (1, Some(s)) => s.truncate(63),
        (2, Some(s)) => s.push(0),
        (3, Some(s)) => {
            let i = r.below(s.len());
            s[i] ^= 1 << r.below(8);
        }
        _ => {}
    }
    // Most of the time for what the grant names, whatever that has become.
    let mut target = target();
    if !r.one_in(8) {
        if let Some(p) = &g.provider {
            target["node"] = hex(&p.bytes).into();
        }
        if let Some(k) = g.kind {
            target["kind"] = k.name().into();
        }
        if let Some(i) = &g.instance {
            target["instance"] = hex(i.as_bytes()).into();
        }
    }
    if r.one_in(8) {
        match r.below(3) {
            0 => target["node"] = hex(b"another").into(),
            1 => target["kind"] = "actuator".into(),
            _ => target["instance"] = "".into(),
        }
    }
    let mut times = vec![NOW, r.pick(EXTREMES)];
    if let Some(e) = g.expires_utc_ns {
        times.push(r.near(e, &[0, -SECOND, -FURTHEST]));
        times.push(r.near(e, &[0, -FURTHEST]));
    }
    for now in times {
        case.present("check", &g, &target, now);
    }
    case.done(None)
}

fn revocations(r: &mut Random) -> Value {
    let mut case = Case::default();
    let long = [3; 65];
    let principals: [&[u8]; 3] = [b"owner", b"guest", &long[..64]];
    // Mostly in real time; now and then at the ends of what there is.
    let base = if r.one_in(10) { r.pick(EXTREMES) } else { NOW };
    let bounds = [
        0,
        SECOND,
        FURTHEST - STEP_BACK,
        FURTHEST,
        FURTHEST + SECOND,
        FURTHEST + STEP_BACK,
        FURTHEST + 2 * STEP_BACK,
    ];
    if !r.one_in(6) {
        let newest = case.heartbeat(base);
        case.answer(&[], &newest);
    }
    for _ in 0..2 + r.below(10) {
        match r.below(12) {
            0..=2 => {
                let revocation = made(r, &mut case, &principals, &long, base);
                case.take(&revocation);
            }
            3 | 4 => {
                let list: Vec<_> = (0..r.below(4))
                    .map(|_| made(r, &mut case, &principals, &long, base))
                    .collect();
                let at = r.near(base, &[0, SECOND]);
                let mut newest = case.heartbeat(at);
                if r.one_in(6) {
                    newest.revoked_ns = newest.revoked_ns.wrapping_add(1);
                }
                case.answer(&list, &newest);
            }
            5 => {
                let at = r.near(base, &[0, SECOND]);
                let mut heartbeat = case.heartbeat(at);
                if r.one_in(4) {
                    heartbeat.signature[5] ^= 1;
                }
                case.hear(&heartbeat);
            }
            6 | 7 => {
                let now = r.near(base, &bounds);
                case.prune(now);
            }
            8 => {
                let now = r.near(base, &bounds);
                let principal = r.pick(&principals);
                case.is_revoked(principal, now);
            }
            _ => {
                let expires = r.near(base, &[SECOND, LIFETIME, FURTHEST - SECOND, FURTHEST]);
                let mut g = good(r.pick(&principals), expires);
                case.sign_grant(&mut g);
                let now = r.near(base, &bounds);
                // A provider that starts at the beginning of time takes no
                // request for four seconds.
                if now > i64::MIN + 5 * SECOND {
                    // The Rust prunes at a check when a second has passed. Here
                    // it always does, so that the model need not know when.
                    case.prune(now);
                    case.present("serve", &g, &target(), now);
                }
            }
        }
    }
    for principal in principals {
        let now = r.near(base, &bounds);
        case.is_revoked(principal, now);
    }
    case.done(None)
}

fn made(
    r: &mut Random,
    case: &mut Case,
    principals: &[&[u8]],
    long: &[u8],
    base: i64,
) -> kuri_api::revocation::Revocation {
    let principal = match r.below(20) {
        0 => &[],
        1 => long,
        _ => r.pick(principals),
    };
    let revoked = r.near(base, &[0, SECOND, -SECOND]);
    // The issuer's, one that is short of it, and one that is longer.
    let until = r.near(
        revoked,
        &[FURTHEST, FURTHEST, 0, LIFETIME, FURTHEST + SECOND],
    );
    let mut revocation = case.revocation(principal, revoked, until);
    match r.below(24) {
        0 => revocation.signature[9] ^= 1,
        1 => revocation.until_ns = revocation.until_ns.wrapping_sub(1),
        2 => revocation.revoked_ns = revocation.revoked_ns.wrapping_sub(1),
        _ => {}
    }
    revocation
}
