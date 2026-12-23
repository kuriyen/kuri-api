import Proofs.Revocation

/-!
# The claims are about something

For each claim, a case that meets all it asks for: a claim whose conditions
nothing can meet would hold and say nothing.
-/

namespace Spec.Examples

deriving instance DecidableEq for Except

def key : Bytes := List.replicate 32 7
def sig : Bytes := List.replicate 64 9

/-- 27 January 2027, in nanoseconds. -/
def t0 : Int64 := 1800000000000000000

def fields : Fields where
  principal := [111, 119, 110, 101, 114]
  provider := [99, 97, 109]
  kind := .sensor
  inst := []
  scope := .ownerPrivate
  holderKey := List.replicate 32 5
  grantId := [1]
  expires := some (t0 + 330000000000)
  epoch := [2]
  lifetime := 300000000000

/-- A grant whose deadline is as far off as one may be. -/
def grant : Grant where
  principal := some fields.principal
  provider := some fields.provider
  kind := some fields.kind
  inst := some fields.inst
  scope := some fields.scope
  holderKey := some fields.holderKey
  grantId := some fields.grantId
  expires := fields.expires
  epoch := some fields.epoch
  lifetime := some fields.lifetime
  signature := some sig

/-- What a provider has of it. -/
def verified : Verified where
  principal := fields.principal
  grantId := fields.grantId
  holderKey := fields.holderKey
  scope := fields.scope
  expires := t0 + 330000000000

def target : Target := { node := fields.provider, kind := .sensor, inst := [] }

def revocation : Revocation where
  principal := fields.principal
  revoked := t0
  until_ := t0 + 330000000000
  signature := sig

/-- Signatures that verify over these two messages and no other. -/
def verify : Verify := fun _ b s => s = sig ∧ (b = fields.signedBytes ∨ b = revocation.signedBytes)

def before : State := { answered := some 0 }
def taken : State := before.keep revocation

/-- Pruned when the revocation has just run out, and read two seconds back. -/
def events : List Event := [.heartbeat ⟨t0, sig⟩, .prune (t0 + 330000000000)]
def now : Int64 := t0 + 328000000000

theorem well_formed : WellFormed grant fields := fields_ok.mp (by decide +kernel)

/-- **1.** A grant that is accepted. -/
example : grant.check verify key target t0 = .ok verified := by decide +kernel

/-- **2.** A grant that has signed bytes. -/
example : grant.signedBytes = .ok fields.signedBytes := by decide +kernel

theorem taken_in : TakenIn verify key revocation taken := ⟨before, .inl (by decide +kernel)⟩

/-- The same revocation, taken in with an answer. -/
example : ∃ s, TakenIn (fun _ _ _ => true) key revocation s :=
  ⟨{ taken with answered := some t0 }, before,
    .inr ⟨[revocation], ⟨t0, sig⟩, by simp, by decide +kernel⟩⟩

theorem clock_holds : ClockHolds events now := by
  intro t h
  simp only [events, List.mem_cons, reduceCtorEq, Event.prune.injEq, List.not_mem_nil, or_false,
    false_or] at h
  subst h
  decide +kernel

/-- **3.** It was served before the revocation, and is refused after it, at a
reading at which it has not expired. -/
example : before.serve verify key grant target now = .ok verified := by decide +kernel

example : ∀ v, (taken.run verify key events).serve verify key grant target now ≠ .ok v :=
  revoked_stays_refused verify key revocation taken events grant target now taken_in clock_holds
    rfl (by intro e h; cases h; decide +kernel)

/-- The issuer that issued this one grant, as it revoked it. -/
def issued : Issue → Prop := (· = ⟨fields, t0⟩)

theorem honest : HonestIssuer verify key issued where
  signed b s h := by
    simp only [verify, decide_eq_true_eq] at h
    rcases h.2 with h | h
    · exact .inl ⟨_, rfl, h⟩
    · exact .inr (.inl ⟨_, h⟩)
  wellFormed i h := by cases h; exact ⟨grant, well_formed⟩
  deadline i e h he := by cases h; cases he; decide +kernel

example : ∀ v, (taken.run verify key events).serve verify key grant target now ≠ .ok v :=
  nothing_for_the_revoked verify key issued revocation taken events grant target now honest
    (by intro i h _; cases h; decide) taken_in clock_holds rfl

end Spec.Examples
