# What is proved about grants and revocations

A provider decides offline whether to serve someone: it checks the grant they
present, and that they are not revoked. This directory holds a small model of
that decision in [Lean](https://lean-lang.org), proofs of what it can never do,
and a program that holds the crate to the model's answers.

Tests try cases. A proof covers every case there is: every grant, every time,
and every order in which things can arrive.

## What is proved

The exact claims are in [`Spec/Statements.lean`](Spec/Statements.lean), under
the names given here.

1. **What a grant needs to pass** (`CheckAccepts`). A grant passes if, and only
   if, all of this holds: every field is there and within its bounds; the
   signature verifies; it names this node, this kind of capability and this
   instance; its deadline has not passed; and the deadline is at most five and
   a half minutes off. The provider then gets the grant's own fields, unchanged.

2. **A signature is for one grant** (`SignedBytesTell`). Two grants that differ
   in any signed field, be it who, what for or until when, never have the same
   signed bytes. So a signature cannot be moved from one to the other.

   The issuer's key signs three more things: revocations, heartbeats and
   readings of the clock. None of them can pass for a grant, or for each other
   (`LayoutsApart`).

3. **Who is revoked stays out** (`RevokedStaysRefused`). Once a provider has
   taken in a revocation, it refuses that person's grants whose deadline is at
   most five and a half minutes after the revocation, whatever else arrives and
   in whatever order. That covers every grant issued before the revocation, as
   long as the issuer keeps to the rule below. If it also issues that person
   nothing afterwards, they are served nothing at all
   (`NothingForTheRevoked`).

## What is assumed

The third claim needs these, and nothing in this directory can show them:

- **The signature scheme is sound.** A signature verifies only over bytes that
  the issuer signed. That is what Ed25519 is for.
- **The issuer keeps to its rule**: no deadline further off than five and a half
  minutes from when it issues the grant, on the same clock that dates the
  revocation. A grant does not say when it was issued, so a provider cannot
  check this.
- **A provider's clock steps back by two seconds at most** between two
  readings. If it stepped back further, a revocation could be forgotten while a
  grant it ends still looks alive.

## What is not covered

- A revocation that never reaches the provider. The heartbeat is there to find
  that out; the claims begin where a revocation was taken in.
- The holder's own signature on a request, and requests that are sent twice.
- A provider that has not read the home's clock yet, which uses
  `Grant::check_without_clock`.
- Decoding: fields that this version does not know are dropped before the grant
  is checked, and are not part of what was signed.
- Ed25519, SHA-256 and CBOR themselves, and the Rust compiler.

## What ties this to the crate

The proofs are about the model, not about the Rust. [`compare/`](compare) gives
both the same inputs and stops at the first answer that differs. The inputs are
a fixed set, in [`compare/cases.jsonl`](compare/cases.jsonl), and 20 000 that are
made up anew for each run, most of them right at a bound. That is testing: it
makes a difference between the two unlikely to go unseen, and does not rule one
out.

A model that was written from the code can also copy a mistake of the code. So
the claims are there to be read, against this page and the crate's
documentation.

## Running it

With Lean's version from `lean-toolchain`:

```sh
lake build --wfail          # check the proofs
lake exe axioms             # every claim is proved, with no gap and no axiom of ours
lake build model
cargo run --manifest-path compare/Cargo.toml --release -- .lake/build/bin/model
```

Where Linux allows user namespaces, `lake check` has the proofs checked a second
time, by a separate program.

## When it fails

- **A proof fails**: the model changed. Either the change is wrong, or the claim
  has to change, and then that is a change of what this crate promises.
- **The answers differ**: the message shows the step, and what each side says.
  If the Rust is right, change the model in `Spec/`, and see whether the proofs
  still hold. If the model is right, a fault was found: keep the case, by adding
  it to `compare/src/fixed.rs` and running `compare --write`.
