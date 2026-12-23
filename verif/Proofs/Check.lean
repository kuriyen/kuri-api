import Proofs.Bytes

namespace Spec

theorem bounded_ok {b : Option Bytes} {max : Nat} {name : String} {v : Bytes} :
    bounded b max name = .ok v ↔ b = some v ∧ 1 ≤ v.length ∧ v.length ≤ max := by
  unfold bounded
  cases b with
  | none => simp
  | some b =>
    have nonempty : b ≠ [] ↔ 1 ≤ b.length := by cases b <;> simp
    simp only [nonempty]
    split
    · constructor
      · intro h; cases h; simp_all
      · intro h; simp_all
    · constructor
      · intro h; cases h
      · rintro ⟨h, h'⟩; cases h; contradiction

theorem fields_ok {g : Grant} {f : Fields} : g.fields = .ok f ↔ WellFormed g f := by
  constructor
  · intro h
    simp only [Grant.fields, bind, Except.bind, pure, Except.pure, throw, throwThe,
      MonadExceptOf.throw] at h
    repeat' split at h
    all_goals simp_all only [reduceCtorEq, bounded_ok, Except.ok.injEq]
    all_goals subst h
    all_goals constructor <;> simp_all
  · intro h
    obtain ⟨p, r, k, i, s, hk, gi, ex, ep, l⟩ := h
    simp [Grant.fields, bind, Except.bind, pure, Except.pure, p, r, k, i, s, hk, gi, ex, ep, l,
      bounded_ok.mpr ⟨rfl, p.2⟩,
      bounded_ok.mpr ⟨rfl, r.2⟩, bounded_ok.mpr ⟨rfl, gi.2⟩, bounded_ok.mpr ⟨rfl, ep.2⟩]

theorem deadline_near (now e : Int64) :
    ¬ (shift now (maxLifetime + slack)).toInt < e.toInt ↔
      e.toInt ≤ now.toInt + (maxLifetime + slack) := by
  have := time_lower now; have := time_upper e
  have := shift_cases now (maxLifetime + slack)
  simp only [maxLifetime, slack] at *
  omega

theorem check_accepts : CheckAccepts := by
  intro verify key g target now v
  constructor
  · intro h
    simp only [Grant.check, bind, Except.bind, pure, Except.pure, throw, throwThe,
      MonadExceptOf.throw] at h
    cases hf : g.fields with
    | error e => simp [hf] at h
    | ok f =>
      cases he : f.expires with
      | none => simp [hf, he] at h
      | some e =>
        cases hs : g.signature with
        | none => simp [hf, he, hs] at h
        | some sig =>
          simp only [hf, he, hs] at h
          by_cases len : sig.length = 64
          · by_cases ver : verify key f.signedBytes sig = false
            · simp [len, ver] at h
            · by_cases tar : f.provider = target.node ∧ f.kind = target.kind ∧ f.inst = target.inst
              · by_cases late : e.toInt ≤ now.toInt
                · simp [len, ver, tar, late] at h
                · by_cases far : (shift now (maxLifetime + slack)).toInt < e.toInt
                  · simp [len, ver, tar, late, far] at h
                  · simp [len, ver, tar, late, far] at h
                    exact ⟨f, sig, e, fields_ok.mp hf, he, rfl, len, by simpa using ver,
                      tar.1, tar.2.1, tar.2.2, by omega, (deadline_near now e).mp far, h.symm⟩
              · simp [len, ver, tar] at h
          · simp [len] at h
  · rintro ⟨f, sig, e, wf, hf, hs, len, ver, node, kind, inst, before, near, rfl⟩
    have far := (deadline_near now e).mpr near
    have late : ¬ e.toInt ≤ now.toInt := by omega
    simp [Grant.check, bind, Except.bind, pure, Except.pure, fields_ok.mpr wf, hf, hs, len, ver,
      node, kind, inst, late, far]

end Spec
