import Spec.Grant

/-!
# Revocations

What `src/revocation.rs` decides, and how `src/request.rs` uses it.
-/

namespace Spec

structure Revocation where
  principal : Bytes
  revoked : Int64
  until_ : Int64
  signature : Bytes
  deriving DecidableEq, Repr

def revokeContext : Bytes := context "kuri-api.Revoke/v1"

def Revocation.signedBytes (r : Revocation) : Bytes :=
  revokeContext ++ sized r.principal ++ i64le r.revoked ++ i64le r.until_

/-- The newest revocation's time: a heartbeat, or a part of an answer. -/
structure Heartbeat where
  revoked : Int64
  signature : Bytes
  deriving DecidableEq, Repr

def heartbeatContext : Bytes := context "kuri-api.RevokeHeartbeat/v1"

def heartbeatBytes (revoked : Int64) : Bytes := heartbeatContext ++ i64le revoked

def timeContext : Bytes := context "kuri-api.Time/v1"

/-- What the issuer signs for a reading of its clock (`src/clock.rs`). -/
def timeBytes (nonce : Bytes) (utc : Int64) : Bytes := timeContext ++ nonce ++ i64le utc

/-- What a provider holds. -/
structure State where
  /-- Each revoked principal, with the time until which it stays revoked. -/
  revoked : List (Bytes × Int64) := []
  /-- The newest revocation that the last answer named. -/
  answered : Option Int64 := none
  deriving DecidableEq, Repr

inductive RevocationError where
  | badSignature
  | malformed
  deriving DecidableEq, Repr

inductive Heard where
  | upToDate
  | askAgain
  deriving DecidableEq, Repr

/-- The time until which a principal is kept as revoked. -/
def State.lasts (s : State) (principal : Bytes) : Option Int64 :=
  (s.revoked.find? (fun e => e.1 = principal)).map (·.2)

/-- Why a revocation is not taken in, if it is not. -/
def Revocation.fault (verify : Verify) (key : Bytes) (r : Revocation) : Option RevocationError :=
  if r.principal = [] ∨ 64 < r.principal.length then some .malformed
  else if verify key r.signedBytes r.signature then none
  else some .badSignature

/-- When every grant issued before `revoked` has expired. -/
def end_ (revoked : Int64) : Int64 := shift revoked (maxLifetime + slack)

def later (a b : Int64) : Int64 := if a.toInt < b.toInt then b else a

/-- Keeps a revocation that was verified: until the time it names, and at least
until every grant issued before it has expired. -/
def State.keep (s : State) (r : Revocation) : State :=
  let new := later r.until_ (end_ r.revoked)
  let new := match s.lasts r.principal with
    | some old => later old new
    | none => new
  { s with revoked := (r.principal, new) :: s.revoked.filter (fun e => e.1 ≠ r.principal) }

/-- `Revocations::revoked`. -/
def State.takeRevocation (verify : Verify) (key : Bytes) (s : State) (r : Revocation) :
    Except RevocationError State :=
  match r.fault verify key with
  | some e => .error e
  | none => .ok (s.keep r)

/-- `Revocations::answer`: all of it, or nothing. -/
def State.takeAnswer (verify : Verify) (key : Bytes) (s : State) (list : List Revocation)
    (newest : Heartbeat) : Except RevocationError State :=
  if verify key (heartbeatBytes newest.revoked) newest.signature = false then .error .badSignature
  else match list.findSome? (·.fault verify key) with
    | some e => .error e
    | none => .ok { list.foldl State.keep s with answered := some newest.revoked }

/-- `Revocations::heartbeat`. It changes nothing. -/
def State.hear (verify : Verify) (key : Bytes) (s : State) (h : Heartbeat) :
    Except RevocationError Heard :=
  if verify key (heartbeatBytes h.revoked) h.signature = false then .error .badSignature
  else match s.answered with
    | some a => if h.revoked.toInt ≤ a.toInt then .ok .upToDate else .ok .askAgain
    | none => .ok .askAgain

/-- `Revocations::is_revoked`. -/
def State.isRevoked (s : State) (principal : Bytes) (now : Int64) : Bool :=
  match s.lasts principal with
  | some t => now.toInt < t.toInt
  | none => false

/-- `Revocations::prune`. -/
def State.prune (s : State) (now : Int64) : State :=
  { s with revoked := s.revoked.filter (fun e => (shift now (-stepBack)).toInt < e.2.toInt) }

/-- What may come to a provider, in any order. A check prunes too, sometimes:
that is a `prune` at the check's own reading. -/
inductive Event where
  | answer (list : List Revocation) (newest : Heartbeat)
  | revocation (r : Revocation)
  | heartbeat (h : Heartbeat)
  | prune (now : Int64)
  deriving DecidableEq, Repr

/-- What an event leaves. One that is refused changes nothing. -/
def State.after (verify : Verify) (key : Bytes) (s : State) : Event → State
  | .answer list newest =>
    match s.takeAnswer verify key list newest with
    | .ok s' => s'
    | .error _ => s
  | .revocation r =>
    match s.takeRevocation verify key r with
    | .ok s' => s'
    | .error _ => s
  | .heartbeat _ => s
  | .prune now => s.prune now

def State.run (verify : Verify) (key : Bytes) (s : State) (events : List Event) : State :=
  events.foldl (State.after verify key) s

/-- Why a request is refused, as far as the grant and the revocations go: the
part of `Requests::check` that is modelled. -/
inductive Refusal where
  | notReady
  | grant (why : Rejection)
  | revoked
  deriving DecidableEq, Repr

def State.serve (verify : Verify) (key : Bytes) (s : State) (g : Grant) (target : Target)
    (now : Int64) : Except Refusal Verified :=
  if s.answered = none then .error .notReady
  else match g.check verify key target now with
    | .error why => .error (.grant why)
    | .ok v => if s.isRevoked v.principal now then .error .revoked else .ok v

end Spec
