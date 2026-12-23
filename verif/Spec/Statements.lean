import Spec.Revocation

/-!
# What is claimed

Each claim is a proposition here, and is proved in `Proofs/` under its own
name. `README.md` says the same in plain words.
-/

namespace Spec

/-- The grant has these fields, every one, and each is within its bounds. -/
structure WellFormed (g : Grant) (f : Fields) : Prop where
  principal : g.principal = some f.principal ∧ 1 ≤ f.principal.length ∧ f.principal.length ≤ 64
  provider : g.provider = some f.provider ∧ 1 ≤ f.provider.length ∧ f.provider.length ≤ 64
  kind : g.kind = some f.kind ∧ f.kind ≠ .unknown
  inst : g.inst = some f.inst ∧ f.inst.length ≤ 64
  scope : g.scope = some f.scope ∧ f.scope ≠ .unknown
  holderKey : g.holderKey = some f.holderKey ∧ f.holderKey.length = 32
  grantId : g.grantId = some f.grantId ∧ 1 ≤ f.grantId.length ∧ f.grantId.length ≤ 32
  expires : g.expires = f.expires
  epoch : g.epoch = some f.epoch ∧ 1 ≤ f.epoch.length ∧ f.epoch.length ≤ 32
  lifetime : g.lifetime = some f.lifetime ∧ 1 ≤ f.lifetime.toInt ∧ f.lifetime.toInt ≤ maxLifetime

/-- **1.** The check accepts a grant if and only if it is well formed, the
signature verifies, it names the target, its deadline has not passed, and that
is no further off than a grant can live. What it returns is the grant's own. -/
def CheckAccepts : Prop :=
  ∀ (verify : Verify) (key : Bytes) (g : Grant) (target : Target) (now : Int64) (v : Verified),
    g.check verify key target now = .ok v ↔
      ∃ f signature expires,
        WellFormed g f ∧
        f.expires = some expires ∧
        g.signature = some signature ∧ signature.length = 64 ∧
        verify key f.signedBytes signature = true ∧
        f.provider = target.node ∧ f.kind = target.kind ∧ f.inst = target.inst ∧
        now.toInt < expires.toInt ∧
        expires.toInt ≤ now.toInt + (maxLifetime + slack) ∧
        v = { principal := f.principal, grantId := f.grantId, holderKey := f.holderKey,
              scope := f.scope, expires }

/-- **2.** Two grants with the same signed bytes have the same signed fields. -/
def SignedBytesTell : Prop :=
  ∀ (g₁ g₂ : Grant) (b : Bytes),
    g₁.signedBytes = .ok b → g₂.signedBytes = .ok b →
      { g₁ with signature := none } = { g₂ with signature := none }

/-- **2, the other layouts.** What the issuer's key signs as a grant, as a
revocation, as a heartbeat and as a reading of its clock are never the same
bytes. -/
def LayoutsApart : Prop :=
  ∀ (f : Fields) (r : Revocation) (revoked : Int64) (nonce : Bytes) (utc : Int64),
    [f.signedBytes, r.signedBytes, heartbeatBytes revoked, timeBytes nonce utc].Pairwise (· ≠ ·)

/-- A state in which a revocation was just taken in, by itself or with an
answer. -/
def TakenIn (verify : Verify) (key : Bytes) (r : Revocation) (s : State) : Prop :=
  ∃ before : State,
    before.takeRevocation verify key r = .ok s ∨
    ∃ list newest, r ∈ list ∧ before.takeAnswer verify key list newest = .ok s

/-- The reading `now` is no more than the clock can step back before that of
any prune among the events. -/
def ClockHolds (events : List Event) (now : Int64) : Prop :=
  ∀ t, Event.prune t ∈ events → t.toInt - stepBack ≤ now.toInt

/-- **3.** Once a revocation is taken in, then whatever comes after it in
whatever order, a grant of its principal is refused whose deadline is no later
than the longest lifetime and the slack after the revocation. -/
def RevokedStaysRefused : Prop :=
  ∀ (verify : Verify) (key : Bytes) (r : Revocation) (s : State) (events : List Event)
    (g : Grant) (target : Target) (now : Int64),
    TakenIn verify key r s →
    ClockHolds events now →
    g.principal = some r.principal →
    (∀ e, g.expires = some e → e.toInt ≤ r.revoked.toInt + (maxLifetime + slack)) →
    ∀ v, (s.run verify key events).serve verify key g target now ≠ .ok v

/-- One grant as the issuer issued it: its fields, and when on the home's
clock. -/
structure Issue where
  fields : Fields
  time : Int64

/-- What is assumed of the issuer and of Ed25519: a signature verifies only over
bytes that the issuer signed, which are a grant it issued, a revocation, a
heartbeat or a reading of its clock; and it gives no deadline further off than
a grant can live. -/
structure HonestIssuer (verify : Verify) (key : Bytes) (issued : Issue → Prop) : Prop where
  signed : ∀ b s, verify key b s = true →
    (∃ i, issued i ∧ b = i.fields.signedBytes) ∨
    (∃ r : Revocation, b = r.signedBytes) ∨
    (∃ t, b = heartbeatBytes t) ∨
    (∃ nonce t, b = timeBytes nonce t)
  wellFormed : ∀ i, issued i → ∃ g, WellFormed g i.fields
  deadline : ∀ i e, issued i → i.fields.expires = some e →
    e.toInt ≤ i.time.toInt + (maxLifetime + slack)

/-- **3, by when a grant was issued.** If the issuer issued a principal nothing
after its revocation, then once that is taken in, nothing at all is served to
the principal. -/
def NothingForTheRevoked : Prop :=
  ∀ (verify : Verify) (key : Bytes) (issued : Issue → Prop) (r : Revocation) (s : State)
    (events : List Event) (g : Grant) (target : Target) (now : Int64),
    HonestIssuer verify key issued →
    (∀ i, issued i → i.fields.principal = r.principal → i.time.toInt ≤ r.revoked.toInt) →
    TakenIn verify key r s →
    ClockHolds events now →
    g.principal = some r.principal →
    ∀ v, (s.run verify key events).serve verify key g target now ≠ .ok v

end Spec
