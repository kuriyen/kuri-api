# Changelog

## Unreleased

- A revocation is forgotten two seconds after it runs out, no longer at once.
  A node's reading of the home's clock can step back by that much, and a
  revoked grant whose deadline used up more than 28 of the 30 seconds of slack
  could then pass again. `clock::MAX_STEP_BACK_NS` names the bound, and
  `NONCE_MARGIN_NS` is that bound now, with the value it had.

## 0.1.3 — 2026-11-21

- `MAX_MESSAGE_BYTES`: the longest message on the home's mesh, 64 KiB, as a
  FIDL channel message. Every message this crate defines fits with every
  field at its bound, and `tests/sizes.rs` checks that; the largest, a watch
  answer of eight events, is 43 457 bytes.
- Documentation: a reader bounds a message's bytes, checks its signature where
  that covers the raw bytes, and only then decodes it. Before, it said to
  bound the decoded value, which by then has taken its memory.
- `from_cbor` refuses bytes after the value, for every type. A writer never
  sends them, and they would hide a framing error. It still sets no limit on
  the input's size, since it also decodes messages other than these.
- `MAX_REVOCATIONS`: the most revocations in a `RevocationList`, 128.
- Tests: the surface lists the clock and revocation types, each union
  member's type, the constants that bound fields, and which constant bounds
  each bounded field.

## 0.1.2 — 2026-11-20

- `Grant::check_without_clock`: the grant check without its deadline, for a
  provider that has not read the home's clock yet. It returns a `Genuine`
  grant, which carries `max_lifetime_ns`; such a provider bounds the grant by
  that from its first sight instead. `Genuine::at` checks the deadline and
  gives the `Verified` grant, so `Grant::check` is `check_without_clock`
  followed by `at`.
- Documentation: a revocation's `until_ns` includes `DEADLINE_SLACK_NS`.
- Tests: the vector files are generated the same in a build where
  serde_json's `preserve_order` is on, as it is in the Fuchsia tree, and CI
  runs the tests that way too.

## 0.1.1 — 2026-11-20

- Holder-signed requests: a request's time may be at most 2 seconds ahead of
  the peer's reading of the home's clock (`REQUEST_AHEAD_NS`), and still
  30 seconds behind; a peer refuses requests signed up to 4 seconds after it
  started (`START_GUARD_NS`). In 0.1.0 a request could be 30 seconds ahead,
  and one signed ahead could pass a second time at a peer that restarted
  before its time.
- Revocations last for `DEADLINE_SLACK_NS` past the longest grant lifetime,
  so a grant whose deadline overshoots by up to the slack does not outlive
  its principal's revocation.
- `Requests::check` forgets expired nonces at most once a second instead of
  on every request.
- `rust-version` is 1.88, which `sha2` 0.11.1 needs; 0.1.0 claimed 1.85.
- Documentation: a hold's id is not a secret, and a hold is bound to its
  holder; what `max_lifetime_ns` is for; method examples use
  `registry/1.Watch`. The request vectors follow the new rules.

## 0.1.0 — 2026-11-14

- Grants: `Grant`, `GrantRequest` and `GrantError`, and `Grant::check`, the
  check a provider runs offline: the issuer's Ed25519 signature over the
  signed layout `kuri-api.Grant/v1`, the node, kind and instance it names, and
  its deadline on the home's clock.
- Holder-signed requests: `HolderKey` signs a request's digest, time and
  nonce under the layout `kuri-api.HolderRequest/v1`; `Requests::check` runs
  the grant check, takes the time only within 30 seconds of the home's clock
  and not before the peer started, verifies the holder's signature, and
  refuses a nonce seen within the window.
- The home's clock: `HomeClock` from the issuer's signed answer to `Now`
  (`kuri-api.Time/v1`), kept as an offset from the node's monotonic clock;
  answers slower than a second are discarded.
- Revocations: `Revocation` (`kuri-api.Revoke/v1`), the issuer's heartbeat
  (`kuri-api.RevokeHeartbeat/v1`) and the list's answer; `Revocations` keeps
  each revoked principal until its grants have expired, and says when a
  heartbeat means the list should be asked for again. Only an answer sets how
  new the provider's list is. `Requests` refuses a revoked principal, and
  every request until the first answer.
- The registry, for readers: `NodeId`, `CapabilityKind` (with `compute`),
  `Scope`; `Announcement` with its `Capability` list, a compute capability's
  `Compute` and `Accelerator`s, and the node's `Link`s; `Health` (with
  `asleep`), `NodeState`, and `NodeEvent`, the graph as changes: `existing`
  nodes, `idle`, then `added`, `changed` and `removed`.
- Power: `PowerError` and the requests and answers of `Wake`, `Hold`,
  `Renew` and `Release`; a hold lasts at most `MAX_HOLD_NS` (ten minutes)
  unless renewed.
- CBOR maps with named keys for every type; unknown keys are ignored, and an
  unknown enum or union member reads as `Unknown`. A union is a map of `type`
  and `value`.
- Test vectors for the grant check, `tests/vectors/grants.json`, and for
  holder-signed requests, `tests/vectors/requests.json`.
- `tests/surface.json`, generated from the types: every table, struct, enum,
  union and constant this crate mirrors, with its members, for the check
  that keeps it in step with the definition. Every flexible enum lists its
  members in `ALL`.
