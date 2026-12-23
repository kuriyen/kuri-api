import Proofs.SignedBytes

namespace Spec

theorem later_cases (a b : Int64) :
    a.toInt ≤ (later a b).toInt ∧ b.toInt ≤ (later a b).toInt := by
  unfold later; split <;> omega

theorem find_filter {α : Type} {p q : α → Bool} {x : α} (l : List α)
    (h : l.find? p = some x) (hq : q x = true) : (l.filter q).find? p = some x := by
  induction l with
  | nil => simp at h
  | cons y l ih =>
    by_cases hp : p y = true
    · have : y = x := by simpa [List.find?_cons, hp] using h
      subst this
      simp [hq, hp]
    · have := ih (by simpa [List.find?_cons, hp] using h)
      by_cases hy : q y = true
      · simp [hy, hp, this]
      · simp [hy, this]

/-- A principal is kept as revoked until `e` at least. -/
def Kept (s : State) (p : Bytes) (e : Int) : Prop :=
  ∃ t, s.lasts p = some t ∧ e ≤ t.toInt

theorem lasts_keep_same (s : State) (r : Revocation) :
    ∃ t, (s.keep r).lasts r.principal = some t ∧ (end_ r.revoked).toInt ≤ t.toInt ∧
      ∀ old, s.lasts r.principal = some old → old.toInt ≤ t.toInt := by
  have new := later_cases r.until_ (end_ r.revoked)
  cases h : s.lasts r.principal with
  | none => 
    exact ⟨later r.until_ (end_ r.revoked), by simp only [State.keep, h]; simp [State.lasts],
      new.2, by simp⟩
  | some old =>
    have both := later_cases old (later r.until_ (end_ r.revoked))
    exact ⟨later old (later r.until_ (end_ r.revoked)),
      by simp only [State.keep, h]; simp [State.lasts], by omega,
      by intro o ho; cases ho; exact both.1⟩

theorem lasts_keep_other (s : State) (r : Revocation) (p : Bytes) (h : r.principal ≠ p) :
    ∀ t, s.lasts p = some t → (s.keep r).lasts p = some t := by
  intro t ht
  simp only [State.lasts, Option.map_eq_some_iff] at ht ⊢
  obtain ⟨x, hx, rfl⟩ := ht
  have hp : x.1 = p := by simpa using List.find?_some hx
  refine ⟨x, ?_, rfl⟩
  have := find_filter (q := fun e => decide (e.1 ≠ r.principal)) s.revoked hx
    (by simp [hp, Ne.symm h])
  simpa [State.keep, List.find?_cons, h] using this

theorem kept_keep {s : State} {p : Bytes} {e : Int} (r : Revocation) (h : Kept s p e) :
    Kept (s.keep r) p e := by
  obtain ⟨t, ht, le⟩ := h
  by_cases hp : r.principal = p
  · subst hp
    obtain ⟨t', ht', _, more⟩ := lasts_keep_same s r
    exact ⟨t', ht', by have := more t ht; omega⟩
  · exact ⟨t, lasts_keep_other s r p hp t ht, le⟩

theorem kept_fold {p : Bytes} {e : Int} (list : List Revocation) :
    ∀ s : State, Kept s p e → Kept (list.foldl State.keep s) p e := by
  induction list with
  | nil => exact fun _ h => h
  | cons r list ih => exact fun s h => ih _ (kept_keep r h)

theorem fold_keeps {r : Revocation} (list : List Revocation) (h : r ∈ list) :
    ∀ s : State, Kept (list.foldl State.keep s) r.principal (end_ r.revoked).toInt := by
  induction list with
  | nil => simp at h
  | cons r' list ih =>
    intro s
    rcases List.mem_cons.mp h with rfl | h
    · obtain ⟨t, ht, le, _⟩ := lasts_keep_same s r
      exact kept_fold list _ ⟨t, ht, le⟩
    · exact ih h _

theorem revocation_ok {verify : Verify} {key : Bytes} {s s' : State} {r : Revocation}
    (h : s.takeRevocation verify key r = .ok s') : s' = s.keep r := by
  unfold State.takeRevocation at h
  split at h <;> simp_all

theorem answer_ok {verify : Verify} {key : Bytes} {s s' : State} {list : List Revocation}
    {newest : Heartbeat} (h : s.takeAnswer verify key list newest = .ok s') :
    s' = { list.foldl State.keep s with answered := some newest.revoked } := by
  unfold State.takeAnswer at h
  split at h
  · simp at h
  · split at h <;> simp_all

theorem taken_in_kept {verify : Verify} {key : Bytes} {r : Revocation} {s : State}
    (h : TakenIn verify key r s) : Kept s r.principal (end_ r.revoked).toInt := by
  obtain ⟨before, h | ⟨list, newest, mem, h⟩⟩ := h
  · rw [revocation_ok h]
    obtain ⟨t, ht, le, _⟩ := lasts_keep_same before r
    exact ⟨t, ht, le⟩
  · rw [answer_ok h]
    exact fold_keeps list mem before

/-- Whatever comes, a revocation is kept, or its end has passed at `now`. -/
theorem kept_or_past {verify : Verify} {key : Bytes} {p : Bytes} {e now : Int64}
    (events : List Event) : ∀ s : State, ClockHolds events now →
      Kept s p e.toInt ∨ e.toInt ≤ now.toInt →
      Kept (s.run verify key events) p e.toInt ∨ e.toInt ≤ now.toInt := by
  induction events with
  | nil => exact fun _ _ h => h
  | cons event events ih =>
    intro s clock h
    apply ih _ (fun t ht => clock t (List.mem_cons_of_mem _ ht))
    rcases h with h | h
    · cases event with
      | answer list newest =>
        left
        simp only [State.after]
        split
        · next h' => rw [answer_ok h']; exact kept_fold list s h
        · exact h
      | revocation r =>
        left
        simp only [State.after]
        split
        · next h' => rw [revocation_ok h']; exact kept_keep r h
        · exact h
      | heartbeat _ => exact .inl h
      | prune t =>
        obtain ⟨u, hu, le⟩ := h
        by_cases gone : (shift t (-stepBack)).toInt < u.toInt
        · left
          simp only [State.lasts, Option.map_eq_some_iff] at hu
          obtain ⟨x, hx, rfl⟩ := hu
          refine ⟨x.2, ?_, le⟩
          simp only [State.after, State.prune, State.lasts, Option.map_eq_some_iff]
          exact ⟨x, find_filter _ hx (by simpa using gone), rfl⟩
        · right
          have := clock t (List.mem_cons_self ..)
          have := shift_cases t (-stepBack)
          have := time_lower now
          have := time_lower e
          simp only [stepBack] at *
          omega
    · exact .inr h

theorem serve_ok {verify : Verify} {key : Bytes} {s : State} {g : Grant} {target : Target}
    {now : Int64} {v : Verified} (h : s.serve verify key g target now = .ok v) :
    g.check verify key target now = .ok v ∧ s.isRevoked v.principal now = false := by
  unfold State.serve at h
  split at h
  · simp at h
  · split at h
    · simp at h
    · split at h <;> simp_all

theorem revoked_stays_refused : RevokedStaysRefused := by
  intro verify key r s events g target now taken clock principal deadline v served
  obtain ⟨checked, free⟩ := serve_ok served
  obtain ⟨f, sig, e, wf, hf, -, -, -, -, -, -, before, -, rfl⟩ :=
    (check_accepts verify key g target now v).mp checked
  have same : f.principal = r.principal := by
    have := wf.principal.1; rw [principal] at this; exact (Option.some.inj this).symm
  have near := deadline e (wf.expires.trans hf)
  have := shift_cases r.revoked (maxLifetime + slack)
  have := time_lower r.revoked
  have := time_upper e
  have inside : e.toInt ≤ (end_ r.revoked).toInt := by
    unfold end_; simp only [maxLifetime, slack] at *; omega
  rcases kept_or_past (verify := verify) (key := key) events s clock
    (.inl (taken_in_kept taken)) with ⟨t, ht, le⟩ | past
  · simp only [State.isRevoked, same, ht, decide_eq_false_iff_not] at free
    omega
  · omega

theorem nothing_for_the_revoked : NothingForTheRevoked := by
  intro verify key issued r s events g target now honest none_after taken clock principal v served
  obtain ⟨f, sig, e, wf, hf, -, -, ver, -⟩ :=
    (check_accepts verify key g target now v).mp (serve_ok served).1
  have same : f.principal = r.principal := by
    have := wf.principal.1; rw [principal] at this; exact (Option.some.inj this).symm
  rcases honest.signed _ _ ver with ⟨i, hi, eq⟩ | ⟨r', eq⟩ | ⟨t, eq⟩ | ⟨nonce, t, eq⟩
  · obtain ⟨g', wf'⟩ := honest.wellFormed i hi
    have fields := signed_fields_inj wf wf' eq
    refine revoked_stays_refused verify key r s events g target now taken clock principal ?_ v served
    intro e' he'
    have := honest.deadline i e' hi (by rw [← fields, ← wf.expires, he'])
    have := none_after i hi (by rw [← fields, same])
    omega
  · have := layouts_apart f r' 0 [] 0; simp_all
  · have := layouts_apart f r t [] 0; simp_all
  · have := layouts_apart f r 0 nonce t; simp_all

end Spec
