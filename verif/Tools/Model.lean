import Lean.Data.Json
import Spec.Revocation

/-!
# The model as a program

Reads one case a line, as JSON, and writes one line for each: what the model
answers at every step. `compare/` holds the Rust to the same answers.

A case lists the messages that were signed, each with its signature. A
signature verifies here if it is listed with those very bytes.
-/

open Lean (Json)

namespace Spec.Model

def digit (c : Char) : Except String Nat :=
  if '0' ≤ c ∧ c ≤ '9' then .ok (c.toNat - '0'.toNat)
  else if 'a' ≤ c ∧ c ≤ 'f' then .ok (c.toNat - 'a'.toNat + 10)
  else .error s!"not a hex digit: {c}"

def unhex (s : String) : Except String Bytes :=
  let rec go : List Char → Except String Bytes
    | [] => .ok []
    | [_] => .error "an odd number of hex digits"
    | a :: b :: rest => do return UInt8.ofNat (16 * (← digit a) + (← digit b)) :: (← go rest)
  go s.toList

def hex (b : Bytes) : String :=
  let digits := "0123456789abcdef".toList.toArray
  String.ofList (b.flatMap fun x => [digits[x.toNat / 16]!, digits[x.toNat % 16]!])

def time (j : Json) : Except String Int64 := do
  let n ← j.getInt?
  if n < Int64.minValue.toInt ∨ Int64.maxValue.toInt < n then .error s!"not a time: {n}"
  else return Int64.ofInt n

def bytes (j : Json) : Except String Bytes := do unhex (← j.getStr?)

/-- A field that may be missing, which is written as null. -/
def optional {α : Type} (read : Json → Except String α) (j : Json) (name : String) :
    Except String (Option α) := do
  match ← j.getObjVal? name with
  | .null => return none
  | v => return some (← read v)

def field {α : Type} (read : Json → Except String α) (j : Json) (name : String) :
    Except String α := do
  read (← j.getObjVal? name)

def kind (j : Json) : Except String Kind := do
  match ← j.getStr? with
  | "sensor" => return .sensor
  | "inference" => return .inference
  | "actuator" => return .actuator
  | "compute" => return .compute
  | _ => return .unknown

def scope (j : Json) : Except String Scope := do
  match ← j.getStr? with
  | "owner_private" => return .ownerPrivate
  | "brood_private" => return .broodPrivate
  | "brood_shared" => return .broodShared
  | _ => return .unknown

def scopeName : Scope → String
  | .ownerPrivate => "owner_private"
  | .broodPrivate => "brood_private"
  | .broodShared => "brood_shared"
  | .unknown => "unknown"

def grant (j : Json) : Except String Grant := do
  return { principal := ← optional bytes j "principal"
           provider := ← optional bytes j "provider"
           kind := ← optional kind j "kind"
           inst := ← optional bytes j "instance"
           scope := ← optional scope j "scope"
           holderKey := ← optional bytes j "holder_key"
           grantId := ← optional bytes j "grant_id"
           expires := ← optional time j "expires"
           epoch := ← optional bytes j "epoch"
           lifetime := ← optional time j "lifetime"
           signature := ← optional bytes j "signature" }

def target (j : Json) : Except String Target := do
  return { node := ← field bytes j "node", kind := ← field kind j "kind"
           inst := ← field bytes j "instance" }

def revocation (j : Json) : Except String Revocation := do
  return { principal := ← field bytes j "principal", revoked := ← field time j "revoked"
           until_ := ← field time j "until", signature := ← field bytes j "signature" }

def heartbeat (j : Json) : Except String Heartbeat := do
  return { revoked := ← field time j "revoked", signature := ← field bytes j "signature" }

def rejection : Rejection → String
  | .malformed f => s!"malformed {f}"
  | .badSignature => "bad signature"
  | .wrongTarget => "wrong target"
  | .expired => "expired"
  | .deadlineTooFar => "deadline too far"

def verified (v : Verified) : String :=
  s!"ok {hex v.principal} {hex v.grantId} {hex v.holderKey} {scopeName v.scope} {v.expires.toInt}"

def revocationError : RevocationError → String
  | .badSignature => "bad signature"
  | .malformed => "malformed"

/-- One step: what it answers, and the state after it. -/
def step (verify : Verify) (s : State) (j : Json) : Except String (String × State) := do
  match ← field Json.getStr? j "do" with
  | "signed bytes" =>
    return (match (← field grant j "grant").signedBytes with
      | .ok b => hex b
      | .error e => rejection e, s)
  | "check" =>
    return (match (← field grant j "grant").check verify [] (← field target j "target")
        (← field time j "now") with
      | .ok v => verified v
      | .error e => rejection e, s)
  | "serve" =>
    return (match s.serve verify [] (← field grant j "grant") (← field target j "target")
        (← field time j "now") with
      | .ok v => verified v
      | .error .notReady => "not ready"
      | .error (.grant e) => rejection e
      | .error .revoked => "revoked", s)
  | "answer" =>
    let list ← (← field Json.getArr? j "list").toList.mapM revocation
    return match s.takeAnswer verify [] list (← field heartbeat j "newest") with
      | .ok s' => ("ok", s')
      | .error e => (revocationError e, s)
  | "revocation" =>
    return match s.takeRevocation verify [] (← field revocation j "revocation") with
      | .ok s' => ("ok", s')
      | .error e => (revocationError e, s)
  | "heartbeat" =>
    return (match s.hear verify [] (← field heartbeat j "heartbeat") with
      | .ok .upToDate => "up to date"
      | .ok .askAgain => "ask again"
      | .error e => revocationError e, s)
  | "prune" => return ("ok", s.prune (← field time j "now"))
  | "is revoked" =>
    return (toString (s.isRevoked (← field bytes j "principal") (← field time j "now")), s)
  | other => throw s!"no such step: {other}"

def runCase (line : String) : Except String Json := do
  let j ← Json.parse line
  let signed ← (← field Json.getArr? j "signed").toList.mapM fun pair => do
    return (← field bytes pair "bytes", ← field bytes pair "signature")
  let verify : Verify := fun _ b s => signed.contains (b, s)
  let mut state : State := {}
  let mut out := #[]
  for j in ← field Json.getArr? j "steps" do
    let (answer, after) ← step verify state j
    state := after
    -- How many are kept, too: a state that differs shows at once.
    out := out.push (Json.str s!"{answer} [{state.revoked.length}]")
  return Json.arr out

end Spec.Model

partial def main : IO UInt32 := do
  let stdin ← IO.getStdin
  let stdout ← IO.getStdout
  let rec go (n : Nat) : IO UInt32 := do
    let line ← stdin.getLine
    if line.isEmpty then return 0
    match Spec.Model.runCase line with
    | .ok out => stdout.putStrLn out.compress; go (n + 1)
    | .error e => IO.eprintln s!"case {n}: {e}"; return 1
  go 1
