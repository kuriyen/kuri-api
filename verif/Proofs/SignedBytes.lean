import Proofs.Check

namespace Spec

theorem kind_number_inj {a b : Kind} (ha : a ≠ .unknown) (hb : b ≠ .unknown)
    (h : a.number.getD 0 = b.number.getD 0) : a = b := by
  cases a <;> cases b <;> simp_all [Kind.number]

theorem scope_number_inj {a b : Scope} (ha : a ≠ .unknown) (hb : b ≠ .unknown)
    (h : a.number.getD 0 = b.number.getD 0) : a = b := by
  cases a <;> cases b <;> simp_all [Scope.number]

theorem kind_number_small (k : Kind) : k.number.getD 0 < 2 ^ 32 := by cases k <;> decide
theorem scope_number_small (s : Scope) : s.number.getD 0 < 2 ^ 32 := by cases s <;> decide

theorem deadline_append_inj {a b : Option Int64} {s t : Bytes}
    (h : deadlineBytes a ++ s = deadlineBytes b ++ t) : a = b ∧ s = t := by
  cases a <;> cases b <;> simp [deadlineBytes] at h
  · exact ⟨rfl, h⟩
  · obtain ⟨time, rest⟩ := List.append_inj h (by simp [i64le_length])
    exact ⟨congrArg some (i64le_inj time), rest⟩

/-- The same bytes are the same fields. -/
theorem signed_fields_inj {g₁ g₂ : Grant} {f₁ f₂ : Fields} (w₁ : WellFormed g₁ f₁)
    (w₂ : WellFormed g₂ f₂) (h : f₁.signedBytes = f₂.signedBytes) : f₁ = f₂ := by
  obtain ⟨p₁, r₁, k₁, i₁, s₁, hk₁, gi₁, -, ep₁, -⟩ := w₁
  obtain ⟨p₂, r₂, k₂, i₂, s₂, hk₂, gi₂, -, ep₂, -⟩ := w₂
  simp only [Fields.signedBytes, List.append_assoc] at h
  have h := List.append_cancel_left h
  obtain ⟨principal, h⟩ := sized_append_inj (by omega) (by omega) h
  obtain ⟨provider, h⟩ := sized_append_inj (by omega) (by omega) h
  obtain ⟨kind, h⟩ := u32le_append_inj (kind_number_small _) (kind_number_small _) h
  obtain ⟨inst, h⟩ := sized_append_inj (by omega) (by omega) h
  obtain ⟨scope, h⟩ := u32le_append_inj (scope_number_small _) (scope_number_small _) h
  obtain ⟨holder, h⟩ := sized_append_inj (by omega) (by omega) h
  obtain ⟨grantId, h⟩ := sized_append_inj (by omega) (by omega) h
  obtain ⟨expires, h⟩ := deadline_append_inj h
  obtain ⟨epoch, h⟩ := sized_append_inj (by omega) (by omega) h
  have lifetime := i64le_inj h
  have kind := kind_number_inj k₁.2 k₂.2 kind
  have scope := scope_number_inj s₁.2 s₂.2 scope
  cases f₁; cases f₂; simp_all

theorem signedBytes_ok {g : Grant} {b : Bytes} (h : g.signedBytes = .ok b) :
    ∃ f, WellFormed g f ∧ f.signedBytes = b := by
  simp only [Grant.signedBytes, bind, Except.bind, pure, Except.pure] at h
  cases hf : g.fields with
  | error e => simp [hf] at h
  | ok f => exact ⟨f, fields_ok.mp hf, by simpa [hf] using h⟩

theorem signed_bytes_tell : SignedBytesTell := by
  intro g₁ g₂ b h₁ h₂
  obtain ⟨f₁, w₁, e₁⟩ := signedBytes_ok h₁
  obtain ⟨f₂, w₂, e₂⟩ := signedBytes_ok h₂
  have same := signed_fields_inj w₁ w₂ (e₁.trans e₂.symm)
  subst same
  obtain ⟨p₁, r₁, k₁, i₁, s₁, hk₁, gi₁, ex₁, ep₁, l₁⟩ := w₁
  obtain ⟨p₂, r₂, k₂, i₂, s₂, hk₂, gi₂, ex₂, ep₂, l₂⟩ := w₂
  cases g₁; cases g₂; simp_all

/-- The first bytes of a layout, by which it is told from the others. -/
theorem apart {a b s t : Bytes} (n : Nat) (ha : n ≤ a.length) (hb : n ≤ b.length)
    (h : a.take n ≠ b.take n) : a ++ s ≠ b ++ t := by
  intro e
  apply h
  have := congrArg (List.take n) e
  rwa [List.take_append_of_le_length ha, List.take_append_of_le_length hb] at this

theorem layouts_apart : LayoutsApart := by
  intro f r revoked nonce utc
  simp only [Fields.signedBytes, Revocation.signedBytes, heartbeatBytes, timeBytes,
    List.append_assoc, List.pairwise_cons, List.mem_cons, List.not_mem_nil, or_false,
    forall_eq_or_imp, forall_eq, List.Pairwise.nil, and_true, false_implies, implies_true]
  refine ⟨⟨?_, ?_, ?_⟩, ⟨?_, ?_⟩, ?_⟩ <;> exact apart 16 (by decide) (by decide) (by decide)

end Spec
