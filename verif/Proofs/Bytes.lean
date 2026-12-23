import Spec.Statements

/-! Facts about times and bytes that the proofs of the claims use. -/

namespace Spec

theorem max64 : Int64.maxValue.toInt = 9223372036854775807 := by decide
theorem min64 : Int64.minValue.toInt = -9223372036854775808 := by decide

theorem time_lower (t : Int64) : -9223372036854775808 ≤ t.toInt := by
  have h := Int64.le_toInt t
  first | exact h | (rw [min64] at h; exact h)

theorem time_upper (t : Int64) : t.toInt ≤ 9223372036854775807 := by
  have h := Int64.toInt_le t
  first | exact h | (rw [max64] at h; exact h)

/-- What `shift` is, as a number. -/
theorem shift_cases (t : Int64) (d : Int) :
    (t.toInt + d < -9223372036854775808 ∧ (shift t d).toInt = -9223372036854775808) ∨
    (9223372036854775807 < t.toInt + d ∧ (shift t d).toInt = 9223372036854775807) ∨
    (-9223372036854775808 ≤ t.toInt + d ∧ t.toInt + d ≤ 9223372036854775807 ∧
      (shift t d).toInt = t.toInt + d) := by
  unfold shift
  simp only [max64, min64]
  split
  · exact .inl ⟨by assumption, min64⟩
  · split
    · exact .inr (.inl ⟨by assumption, max64⟩)
    · refine .inr (.inr ⟨by omega, by omega, ?_⟩)
      apply Int64.toInt_ofInt_of_le <;> omega

theorem littleEndian_length (k n : Nat) : (littleEndian k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [littleEndian, ih]

theorem littleEndian_inj (k : Nat) : ∀ a b : Nat, a < 256 ^ k → b < 256 ^ k →
    littleEndian k a = littleEndian k b → a = b := by
  induction k with
  | zero => intro a b ha hb _; simp at ha hb; omega
  | succ k ih =>
    intro a b ha hb h
    simp only [littleEndian, List.cons.injEq] at h
    obtain ⟨low, high⟩ := h
    have low := congrArg UInt8.toNat low
    simp at low
    rw [Nat.pow_succ] at ha hb
    have := ih (a / 256) (b / 256) (by omega) (by omega) high
    omega

theorem u32le_length (n : Nat) : (u32le n).length = 4 := littleEndian_length 4 n
theorem i64le_length (t : Int64) : (i64le t).length = 8 := littleEndian_length 8 _

theorem u32le_inj {a b : Nat} (ha : a < 2 ^ 32) (hb : b < 2 ^ 32) (h : u32le a = u32le b) :
    a = b :=
  littleEndian_inj 4 a b (by omega) (by omega) h

theorem i64le_inj {a b : Int64} (h : i64le a = i64le b) : a = b := by
  have := littleEndian_inj 8 _ _ (by omega) (by omega) h
  have := time_lower a; have := time_upper a
  have := time_lower b; have := time_upper b
  apply Int64.toInt.inj
  omega

/-- A sized field at the head of some bytes can be told from what follows. -/
theorem sized_append_inj {a b s t : Bytes} (ha : a.length < 2 ^ 32) (hb : b.length < 2 ^ 32)
    (h : sized a ++ s = sized b ++ t) : a = b ∧ s = t := by
  simp only [sized, List.append_assoc] at h
  obtain ⟨len, rest⟩ := List.append_inj h (by simp [u32le_length])
  exact List.append_inj rest (u32le_inj ha hb len)

theorem u32le_append_inj {a b : Nat} {s t : Bytes} (ha : a < 2 ^ 32) (hb : b < 2 ^ 32)
    (h : u32le a ++ s = u32le b ++ t) : a = b ∧ s = t := by
  obtain ⟨n, rest⟩ := List.append_inj h (by simp [u32le_length])
  exact ⟨u32le_inj ha hb n, rest⟩

end Spec
