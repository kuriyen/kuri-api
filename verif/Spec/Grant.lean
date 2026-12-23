import Spec.Basic

/-!
# The grant and its check

What `src/grant.rs` decides. Text is its UTF-8 bytes.
-/

namespace Spec

/-- The kinds of capability, and any that this version does not know. -/
inductive Kind where
  | sensor | inference | actuator | compute | unknown
  deriving DecidableEq, Repr

/-- The number a signed layout carries. An unknown kind has none. -/
def Kind.number : Kind → Option Nat
  | sensor => some 1
  | inference => some 2
  | actuator => some 3
  | compute => some 4
  | unknown => none

/-- The scopes, and any that this version does not know. -/
inductive Scope where
  | ownerPrivate | broodPrivate | broodShared | unknown
  deriving DecidableEq, Repr

def Scope.number : Scope → Option Nat
  | ownerPrivate => some 1
  | broodPrivate => some 2
  | broodShared => some 3
  | unknown => none

/-- A grant as it was decoded: any field may be missing. -/
structure Grant where
  principal : Option Bytes := none
  provider : Option Bytes := none
  kind : Option Kind := none
  inst : Option Bytes := none
  scope : Option Scope := none
  holderKey : Option Bytes := none
  grantId : Option Bytes := none
  expires : Option Int64 := none
  epoch : Option Bytes := none
  lifetime : Option Int64 := none
  signature : Option Bytes := none
  deriving DecidableEq, Repr

/-- The fields that the signature covers, all there but perhaps the
deadline. -/
structure Fields where
  principal : Bytes
  provider : Bytes
  kind : Kind
  inst : Bytes
  scope : Scope
  holderKey : Bytes
  grantId : Bytes
  expires : Option Int64
  epoch : Bytes
  lifetime : Int64
  deriving DecidableEq, Repr

/-- Why a grant is refused. -/
inductive Rejection where
  | malformed (field : String)
  | badSignature
  | wrongTarget
  | expired
  | deadlineTooFar
  deriving DecidableEq, Repr

/-- A field that is there, not empty, and at most `max` long. -/
def bounded (b : Option Bytes) (max : Nat) (name : String) : Except Rejection Bytes :=
  match b with
  | some b => if b ≠ [] ∧ b.length ≤ max then .ok b else .error (.malformed name)
  | none => .error (.malformed name)

/-- The signed fields of a well-formed grant, or the first field at fault, in
the order in which the Rust looks at them. -/
def Grant.fields (g : Grant) : Except Rejection Fields := do
  let inst ← match g.inst with
    | some i => if i.length ≤ 64 then pure i else throw (.malformed "instance")
    | none => throw (.malformed "instance")
  let holderKey ← match g.holderKey with
    | some k => if k.length = 32 then pure k else throw (.malformed "holder_key")
    | none => throw (.malformed "holder_key")
  let lifetime ← match g.lifetime with
    | some l =>
      if 1 ≤ l.toInt ∧ l.toInt ≤ maxLifetime then pure l
      else throw (.malformed "max_lifetime_ns")
    | none => throw (.malformed "max_lifetime_ns")
  let principal ← bounded g.principal 64 "principal"
  let provider ← bounded g.provider 64 "provider"
  let kind ← match g.kind with
    | some k => if k ≠ .unknown then pure k else throw (.malformed "kind")
    | none => throw (.malformed "kind")
  let scope ← match g.scope with
    | some s => if s ≠ .unknown then pure s else throw (.malformed "scope")
    | none => throw (.malformed "scope")
  let grantId ← bounded g.grantId 32 "grant_id"
  let epoch ← bounded g.epoch 32 "issued_epoch"
  return { principal, provider, kind, inst, scope, holderKey, grantId,
           expires := g.expires, epoch, lifetime }

def grantContext : Bytes := context "kuri-api.Grant/v1"

/-- The deadline as it is signed: whether there is one, and which. -/
def deadlineBytes : Option Int64 → Bytes
  | none => [0]
  | some t => 1 :: i64le t

/-- The bytes that a grant's signature covers. -/
def Fields.signedBytes (f : Fields) : Bytes :=
  grantContext ++ sized f.principal ++ sized f.provider
    ++ u32le (f.kind.number.getD 0) ++ sized f.inst
    ++ u32le (f.scope.number.getD 0) ++ sized f.holderKey ++ sized f.grantId
    ++ deadlineBytes f.expires ++ sized f.epoch ++ i64le f.lifetime

def Grant.signedBytes (g : Grant) : Except Rejection Bytes := do
  return (← g.fields).signedBytes

/-- What a grant is presented for. -/
structure Target where
  node : Bytes
  kind : Kind
  inst : Bytes
  deriving DecidableEq, Repr

/-- What a provider has of a grant that passed. -/
structure Verified where
  principal : Bytes
  grantId : Bytes
  holderKey : Bytes
  scope : Scope
  expires : Int64
  deriving DecidableEq, Repr

/-- Whether a signature over some bytes verifies against a key. Nothing is
known of it here: a theorem that needs more says so. -/
abbrev Verify := Bytes → Bytes → Bytes → Bool

/-- `Grant::check`: a grant, presented for `target` at `now`, by the issuer's
`key`. -/
def Grant.check (verify : Verify) (key : Bytes) (g : Grant) (target : Target) (now : Int64) :
    Except Rejection Verified := do
  let f ← g.fields
  let expires ← match f.expires with
    | some e => pure e
    | none => throw (.malformed "expires_utc_ns")
  let signature ← match g.signature with
    | some s => if s.length = 64 then pure s else throw (.malformed "signature")
    | none => throw (.malformed "signature")
  if verify key f.signedBytes signature = false then throw .badSignature
  if ¬(f.provider = target.node ∧ f.kind = target.kind ∧ f.inst = target.inst) then
    throw .wrongTarget
  if expires.toInt ≤ now.toInt then throw .expired
  if (shift now (maxLifetime + slack)).toInt < expires.toInt then throw .deadlineTooFar
  return { principal := f.principal, grantId := f.grantId, holderKey := f.holderKey,
           scope := f.scope, expires }

end Spec
