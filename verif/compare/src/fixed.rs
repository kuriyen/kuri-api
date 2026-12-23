//! The cases that are kept: each bound of the claims, and each case that was
//! once answered wrongly.

use kuri_api::grant::Grant;
use serde_json::{json, Value};

use crate::cases::{hex, Case, FURTHEST, LIFETIME, NOW, SECOND, STEP_BACK};
use crate::random::{good, target};

pub fn all() -> Vec<Value> {
    vec![
        checked("a grant for five minutes", |_| {}, NOW),
        checked("its last nanosecond", |_| {}, NOW + LIFETIME - 1),
        checked("its deadline", |_| {}, NOW + LIFETIME),
        checked(
            "as far off as a deadline may be",
            |g| g.expires_utc_ns = Some(NOW + FURTHEST),
            NOW,
        ),
        checked(
            "a nanosecond further",
            |g| g.expires_utc_ns = Some(NOW + FURTHEST + 1),
            NOW,
        ),
        checked(
            "no deadline further than time goes",
            |g| g.expires_utc_ns = Some(i64::MAX),
            i64::MAX - 1,
        ),
        checked("no deadline", |g| g.expires_utc_ns = None, NOW),
        checked(
            "no instance name",
            |g| g.instance = Some(String::new()),
            NOW,
        ),
        another_target(),
        changed_after_signing(),
        clock_steps_back_after_a_prune(),
        revoked_before_the_answer(),
        a_forged_entry_spoils_the_list(),
        an_end_that_is_short(),
    ]
}

fn checked(name: &str, change: impl FnOnce(&mut Grant), now: i64) -> Value {
    let mut case = Case::default();
    let mut grant = good(b"owner", NOW + LIFETIME);
    change(&mut grant);
    case.sign_grant(&mut grant);
    case.signed_bytes(&grant);
    let mut target = target();
    target["instance"] = hex(grant.instance.as_deref().unwrap_or_default().as_bytes()).into();
    case.present("check", &grant, &target, now);
    case.done(Some(name))
}

fn another_target() -> Value {
    let mut case = Case::default();
    let mut grant = good(b"owner", NOW + LIFETIME);
    case.sign_grant(&mut grant);
    for (field, other) in [
        ("node", json!(hex(b"another"))),
        ("kind", json!("actuator")),
        ("instance", json!(hex(b"back-door"))),
    ] {
        let mut target = target();
        target[field] = other;
        case.present("check", &grant, &target, NOW);
    }
    case.done(Some("another node, another kind, another instance"))
}

fn changed_after_signing() -> Value {
    let mut case = Case::default();
    let mut grant = good(b"owner", NOW + LIFETIME);
    case.sign_grant(&mut grant);
    grant.expires_utc_ns = Some(NOW + LIFETIME + 1);
    case.present("check", &grant, &target(), NOW);
    case.done(Some("a deadline changed after signing"))
}

fn clock_steps_back_after_a_prune() -> Value {
    let mut case = Case::default();
    let newest = case.heartbeat(0);
    case.answer(&[], &newest);
    let revocation = case.revocation(b"owner", NOW, NOW + FURTHEST);
    case.take(&revocation);
    let mut grant = good(b"owner", NOW + FURTHEST);
    case.sign_grant(&mut grant);
    for pruned in [FURTHEST, FURTHEST + STEP_BACK - 1, FURTHEST + STEP_BACK] {
        case.prune(NOW + pruned);
        let now = NOW + pruned - STEP_BACK;
        case.prune(now);
        case.present("serve", &grant, &target(), now);
    }
    case.done(Some("the clock steps back after a prune"))
}

fn revoked_before_the_answer() -> Value {
    let mut case = Case::default();
    let mut grant = good(b"owner", NOW + LIFETIME);
    case.sign_grant(&mut grant);
    let revocation = case.revocation(b"owner", NOW, NOW + FURTHEST);
    let newest = case.heartbeat(NOW);
    let serve = |case: &mut Case| {
        case.prune(NOW + SECOND);
        case.present("serve", &grant, &target(), NOW + SECOND);
    };
    serve(&mut case);
    case.take(&revocation);
    case.hear(&newest);
    serve(&mut case);
    // The list does not have it yet: what was taken in stays.
    case.answer(&[], &newest);
    case.hear(&newest);
    serve(&mut case);
    case.done(Some("a revocation that comes before the answer"))
}

fn a_forged_entry_spoils_the_list() -> Value {
    let mut case = Case::default();
    let newest = case.heartbeat(NOW);
    let good = case.revocation(b"owner", NOW, NOW + FURTHEST);
    let mut forged = case.revocation(b"guest", NOW, NOW + FURTHEST);
    forged.signature[0] ^= 1;
    case.answer(&[good, forged], &newest);
    case.is_revoked(b"owner", NOW);
    case.hear(&newest);
    case.done(Some("a list with a forged entry"))
}

fn an_end_that_is_short() -> Value {
    let mut case = Case::default();
    let short = case.revocation(b"owner", NOW, NOW + SECOND);
    case.take(&short);
    case.is_revoked(b"owner", NOW + FURTHEST - 1);
    case.is_revoked(b"owner", NOW + FURTHEST);
    let earlier = case.revocation(b"owner", NOW - SECOND, NOW - SECOND + FURTHEST);
    case.take(&earlier);
    case.is_revoked(b"owner", NOW + FURTHEST - 1);
    case.done(Some("a revocation that ends too soon, then an earlier one"))
}
