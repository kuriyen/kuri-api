/-!
# Bytes, times and constants

Times are `Int64`, nanoseconds on the home's clock, as `i64` in the Rust. They
are compared and added as the whole numbers they stand for.
-/

namespace Spec

abbrev Bytes := List UInt8

/-- The longest `max_lifetime_ns`: five minutes. -/
def maxLifetime : Int := 300000000000

/-- How much further off than that a deadline may lie: 30 seconds. -/
def slack : Int := 30000000000

/-- How much earlier than one before it a reading of the clock can be: two
seconds. -/
def stepBack : Int := 2000000000

/-- `t + d`, or the nearest time there is, as `saturating_add`. -/
def shift (t : Int64) (d : Int) : Int64 :=
  let sum := t.toInt + d
  if sum < Int64.minValue.toInt then Int64.minValue
  else if Int64.maxValue.toInt < sum then Int64.maxValue
  else Int64.ofInt sum

/-- The lowest `k` bytes of `n`, the lowest first. -/
def littleEndian : Nat → Nat → Bytes
  | 0, _ => []
  | k + 1, n => UInt8.ofNat (n % 256) :: littleEndian k (n / 256)

/-- `u32::to_le_bytes`. -/
def u32le (n : Nat) : Bytes := littleEndian 4 n

/-- `i64::to_le_bytes`: two's complement. -/
def i64le (t : Int64) : Bytes := littleEndian 8 (t.toInt % 2 ^ 64).toNat

/-- A field with its length before it. -/
def sized (b : Bytes) : Bytes := u32le b.length ++ b

/-- The bytes of a context string, which ends with a zero byte. -/
def context (s : String) : Bytes := s.toList.map (fun c => UInt8.ofNat c.toNat) ++ [0]

end Spec
