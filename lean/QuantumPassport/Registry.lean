/-!
# Registry rules

The registry of each chain is computed from the verified registry transactions of its beacon, in chain order
(`aggregateCommitEvents` in `src/registry/aggregate.ts`, specification §8):

* a holder's first `commit` assigns the next passport number, starting at 1;
* a later `commit` replaces the root and key set (rotation), counts up `commits` and clears a revocation;
* `revoke` marks the passport revoked, and is ignored before any commit.

This file models those rules over any type of holders `H` (addresses) and roots `R`, and proves:

* passport numbers are exactly `1, 2, …, n` in issue order, and no holder has two passports;
* holders are numbered in the order of their first commit;
* a passport number never changes: later transactions, rotations and revocations included, never renumber anyone
  (`number_stable`): same number, new keys;
* a passport exists only for a holder that made a commit, so revocations alone never create one;
* a holder's latest commit is their current root and key set, and clears any revocation;
* a revoke after a commit marks the passport revoked;
* transactions from other holders never touch a holder's entry.
-/

namespace QuantumPassport.Registry

/-- A parsed registry memo: `QPASS1|commit|ks<n>|<root>` or `QPASS1|revoke`. -/
inductive Memo (R : Type) where
  | commit (keySet : Nat) (root : R)
  | revoke

/-- One verified registry transaction. -/
structure Event (H R : Type) where
  holder : H
  memo : Memo R

/-- A passport as the registry derives it. -/
structure Entry (H R : Type) where
  number : Nat
  holder : H
  root : R
  keySet : Nat
  commits : Nat
  revoked : Bool

variable {H R : Type} [DecidableEq H]

def Memo.isCommit : Memo R → Bool
  | .commit .. => true
  | .revoke => false

/-- A later commit by `h`: new root and key set, one more commit, revocation cleared. -/
def rotate (h : H) (ks : Nat) (r : R) (e : Entry H R) : Entry H R :=
  if e.holder = h then { e with root := r, keySet := ks, commits := e.commits + 1, revoked := false } else e

/-- A revoke by `h`. -/
def markRevoked (h : H) (e : Entry H R) : Entry H R :=
  if e.holder = h then { e with revoked := true } else e

/-- Apply one transaction. Entries are kept in issue order. -/
def step (reg : List (Entry H R)) (ev : Event H R) : List (Entry H R) :=
  match ev.memo with
  | .revoke => reg.map (markRevoked ev.holder)
  | .commit ks r =>
    if ∃ e ∈ reg, e.holder = ev.holder then reg.map (rotate ev.holder ks r)
    else reg ++ [{ number := reg.length + 1, holder := ev.holder, root := r, keySet := ks, commits := 1,
                   revoked := false }]

/-- The registry after a sequence of transactions in chain order. -/
def build (evs : List (Event H R)) : List (Entry H R) := evs.foldl step []

/-- Holders in the order of their first commit. -/
def firstStep (acc : List H) (ev : Event H R) : List H :=
  match ev.memo with
  | .revoke => acc
  | .commit .. => if ev.holder ∈ acc then acc else acc ++ [ev.holder]

def firstCommitters (evs : List (Event H R)) : List H := evs.foldl firstStep []

/-- What identifies a passport: its number and its holder. -/
def key (e : Entry H R) : Nat × H := (e.number, e.holder)

/-! ## Lemmas about single steps -/

private theorem map_map_of_eq {α β : Type} (f : α → α) (g : α → β) (h : ∀ a, g (f a) = g a) (l : List α) :
    (l.map f).map g = l.map g := by
  induction l with
  | nil => rfl
  | cons a l ih => simp only [List.map_cons, h, ih]

@[simp] theorem rotate_holder (h : H) (ks : Nat) (r : R) (e : Entry H R) : (rotate h ks r e).holder = e.holder := by
  unfold rotate; split <;> rfl

@[simp] theorem rotate_number (h : H) (ks : Nat) (r : R) (e : Entry H R) : (rotate h ks r e).number = e.number := by
  unfold rotate; split <;> rfl

@[simp] theorem markRevoked_holder (h : H) (e : Entry H R) : (markRevoked h e).holder = e.holder := by
  unfold markRevoked; split <;> rfl

@[simp] theorem markRevoked_number (h : H) (e : Entry H R) : (markRevoked h e).number = e.number := by
  unfold markRevoked; split <;> rfl

private theorem key_rotate (h : H) (ks : Nat) (r : R) (e : Entry H R) : key (rotate h ks r e) = key e := by
  simp [key]

private theorem key_markRevoked (h : H) (e : Entry H R) : key (markRevoked h e) = key e := by
  simp [key]

/-- A step only ever appends to the list of (number, holder) pairs. -/
theorem step_key_prefix (reg : List (Entry H R)) (ev : Event H R) :
    reg.map key <+: (step reg ev).map key := by
  unfold step
  split
  · rw [map_map_of_eq _ _ (key_markRevoked _)]; exact List.prefix_refl _
  · split
    · rw [map_map_of_eq _ _ (key_rotate _ _ _)]; exact List.prefix_refl _
    · rw [List.map_append]; exact List.prefix_append _ _

theorem foldl_key_prefix (more : List (Event H R)) (reg : List (Entry H R)) :
    reg.map key <+: (more.foldl step reg).map key := by
  induction more generalizing reg with
  | nil => exact List.prefix_refl _
  | cons ev more ih => exact (step_key_prefix reg ev).trans (ih (step reg ev))

private theorem range'_snoc (s n : Nat) : List.range' s (n + 1) = List.range' s n ++ [s + n] := by
  induction n generalizing s with
  | zero => simp [List.range']
  | succ n ih =>
    rw [List.range'_succ, ih (s + 1), List.range'_succ]
    simp only [List.cons_append, List.cons.injEq, List.append_cancel_left_eq, List.cons.injEq, and_true, true_and]
    omega

theorem step_numbers (reg : List (Entry H R)) (ev : Event H R)
    (h : reg.map Entry.number = List.range' 1 reg.length) :
    (step reg ev).map Entry.number = List.range' 1 (step reg ev).length := by
  unfold step
  split
  · rw [map_map_of_eq _ _ (markRevoked_number _), List.length_map]; exact h
  · split
    · rw [map_map_of_eq _ _ (rotate_number _ _ _), List.length_map]; exact h
    · rw [List.map_append, List.length_append, h, List.length_singleton, range'_snoc]
      simp [Nat.add_comm]

omit [DecidableEq H] in
private theorem mem_holders {reg : List (Entry H R)} {h : H} :
    h ∈ reg.map Entry.holder ↔ ∃ e ∈ reg, e.holder = h := by
  simp [List.mem_map]

theorem step_holders (reg : List (Entry H R)) (ev : Event H R) :
    (step reg ev).map Entry.holder = firstStep (reg.map Entry.holder) ev := by
  unfold step firstStep
  split
  · exact map_map_of_eq _ _ (markRevoked_holder _) _
  · by_cases hex : ∃ e ∈ reg, e.holder = ev.holder
    · rw [ite_eq_left hex, ite_eq_left (mem_holders.mpr hex)]; exact map_map_of_eq _ _ (rotate_holder _ _ _) _
    · rw [ite_eq_right hex, ite_eq_right (fun hm => hex (mem_holders.mp hm)), List.map_append]; rfl

theorem foldl_holders (more : List (Event H R)) (reg : List (Entry H R)) :
    (more.foldl step reg).map Entry.holder = more.foldl firstStep (reg.map Entry.holder) := by
  induction more generalizing reg with
  | nil => rfl
  | cons ev more ih => rw [List.foldl_cons, ih, step_holders, List.foldl_cons]

/-! ## Numbering -/

/-- Passport numbers are exactly `1, 2, …, n`, in issue order. -/
theorem numbers_eq (evs : List (Event H R)) :
    (build evs).map Entry.number = List.range' 1 (build evs).length := by
  unfold build
  suffices ∀ reg : List (Entry H R), reg.map Entry.number = List.range' 1 reg.length →
      (evs.foldl step reg).map Entry.number = List.range' 1 (evs.foldl step reg).length from this [] rfl
  induction evs with
  | nil => intro reg h; exact h
  | cons ev evs ih => intro reg h; exact ih _ (step_numbers reg ev h)

/-- Holders appear in the order of their first commit. -/
theorem holders_eq_firstCommitters (evs : List (Event H R)) :
    (build evs).map Entry.holder = firstCommitters evs := by
  unfold build firstCommitters; rw [foldl_holders]; rfl

private theorem firstStep_nodup (acc : List H) (ev : Event H R) (h : acc.Nodup) : (firstStep acc ev).Nodup := by
  unfold firstStep
  split
  · exact h
  · split
    · exact h
    · rename_i hn
      rw [List.nodup_append]
      refine ⟨h, by simp, ?_⟩
      intro a ha b hb hab
      rw [List.mem_singleton] at hb
      exact hn (by rw [← hb, ← hab]; exact ha)

/-- No holder has two passports. -/
theorem holders_nodup (evs : List (Event H R)) : ((build evs).map Entry.holder).Nodup := by
  rw [holders_eq_firstCommitters]
  unfold firstCommitters
  suffices ∀ acc : List H, acc.Nodup → (evs.foldl firstStep acc).Nodup from this [] List.nodup_nil
  induction evs with
  | nil => intro acc h; exact h
  | cons ev evs ih => intro acc h; exact ih _ (firstStep_nodup acc ev h)

private theorem inj_of_nodup_map {α β : Type} {f : α → β} : ∀ {l : List α}, (l.map f).Nodup →
    ∀ {x y : α}, x ∈ l → y ∈ l → f x = f y → x = y
  | [], _, _, _, hx, _, _ => by simp at hx
  | a :: l, hn, x, y, hx, hy, hxy => by
    rw [List.map_cons, List.nodup_cons] at hn
    rcases List.mem_cons.mp hx with rfl | hx' <;> rcases List.mem_cons.mp hy with rfl | hy'
    · rfl
    · exact (hn.1 (by rw [hxy]; exact List.mem_map_of_mem hy')).elim
    · exact (hn.1 (by rw [← hxy]; exact List.mem_map_of_mem hx')).elim
    · exact inj_of_nodup_map hn.2 hx' hy' hxy

/-- Two entries with the same holder are the same entry. -/
theorem entry_unique (evs : List (Event H R)) {e₁ e₂ : Entry H R} (h₁ : e₁ ∈ build evs) (h₂ : e₂ ∈ build evs)
    (h : e₁.holder = e₂.holder) : e₁ = e₂ :=
  inj_of_nodup_map (holders_nodup evs) h₁ h₂ h

/-- The entry at position `i` is passport number `i + 1`. -/
theorem number_eq_index (evs : List (Event H R)) (i : Nat) (hi : i < (build evs).length) :
    ((build evs)[i]).number = i + 1 := by
  have h := congrArg (fun l => l[i]?) (numbers_eq evs)
  simp only [List.getElem?_map, List.getElem?_eq_getElem hi, List.getElem?_range', hi,
    Option.map_some] at h
  simpa [Nat.add_comm] using h

/--
**Same number, new keys.** Every (number, holder) pair in the registry is still there after any further
transactions, in the same position: rotations, revocations and other holders' passports never renumber anyone.
-/
theorem keys_prefix (evs more : List (Event H R)) :
    (build evs).map key <+: (build (evs ++ more)).map key := by
  unfold build; rw [List.foldl_append]; exact foldl_key_prefix more _

/-- Once a holder has passport number `k`, they keep number `k` after any further transactions. -/
theorem number_stable (evs more : List (Event H R)) {e : Entry H R} (he : e ∈ build evs) :
    ∃ e' ∈ build (evs ++ more), e'.holder = e.holder ∧ e'.number = e.number := by
  have hk : key e ∈ (build (evs ++ more)).map key :=
    (keys_prefix evs more).subset (List.mem_map_of_mem he)
  obtain ⟨e', he', hkey⟩ := List.mem_map.mp hk
  simp only [key, Prod.mk.injEq] at hkey
  exact ⟨e', he', hkey.2, hkey.1⟩

/-! ## Who holds a passport -/

private theorem foldl_firstStep_sub (evs : List (Event H R)) (acc : List H) (h : H)
    (hm : h ∈ evs.foldl firstStep acc) : h ∈ acc ∨ ∃ ev ∈ evs, ev.holder = h ∧ ev.memo.isCommit = true := by
  induction evs generalizing acc with
  | nil => exact Or.inl hm
  | cons ev evs ih =>
    rcases ih _ hm with ha | ⟨c, hc, hch, hcc⟩
    · unfold firstStep at ha
      split at ha
      · exact Or.inl ha
      · rename_i hcm
        split at ha
        · exact Or.inl ha
        · rcases List.mem_append.mp ha with ha | ha
          · exact Or.inl ha
          · exact Or.inr ⟨ev, List.mem_cons_self .., (List.mem_singleton.mp ha).symm, by simp [hcm, Memo.isCommit]⟩
    · exact Or.inr ⟨c, List.mem_cons_of_mem _ hc, hch, hcc⟩

/-- A passport exists only for a holder that made a commit. Revocations alone never create one. -/
theorem holder_committed (evs : List (Event H R)) {e : Entry H R} (he : e ∈ build evs) :
    ∃ ev ∈ evs, ev.holder = e.holder ∧ ev.memo.isCommit = true := by
  have hm : e.holder ∈ firstCommitters evs := holders_eq_firstCommitters evs ▸ List.mem_map_of_mem he
  rcases foldl_firstStep_sub evs [] e.holder hm with h | h
  · simp at h
  · exact h

private theorem firstStep_mono (acc : List H) (ev : Event H R) {h : H} (hm : h ∈ acc) : h ∈ firstStep acc ev := by
  unfold firstStep; split
  · exact hm
  · split
    · exact hm
    · exact List.mem_append_left _ hm

private theorem foldl_firstStep_mono (evs : List (Event H R)) (acc : List H) {h : H} (hm : h ∈ acc) :
    h ∈ evs.foldl firstStep acc := by
  induction evs generalizing acc with
  | nil => exact hm
  | cons ev evs ih => exact ih _ (firstStep_mono acc ev hm)

/-- Every holder that made a commit has a passport. -/
theorem committed_holder (evs : List (Event H R)) {ev : Event H R} (hev : ev ∈ evs)
    (hc : ev.memo.isCommit = true) : ∃ e ∈ build evs, e.holder = ev.holder := by
  apply mem_holders.mp
  rw [holders_eq_firstCommitters]
  obtain ⟨pre, post, rfl⟩ := List.append_of_mem hev
  unfold firstCommitters
  rw [List.foldl_append, List.foldl_cons]
  apply foldl_firstStep_mono
  unfold firstStep
  split
  · rename_i hm; simp [hm, Memo.isCommit] at hc
  · split
    · assumption
    · exact List.mem_append_right _ (List.mem_singleton_self _)

/-! ## Current state of a passport -/

omit [DecidableEq H] in
private theorem mem_map_fix {f : Entry H R → Entry H R} {reg : List (Entry H R)} {e : Entry H R} {h : H}
    (hf : ∀ a, (f a).holder = a.holder) (hfix : ∀ a, a.holder = h → f a = a) (he : e.holder = h) :
    e ∈ reg.map f ↔ e ∈ reg := by
  constructor
  · intro hm
    obtain ⟨a, ha, rfl⟩ := List.mem_map.mp hm
    rw [hfix a (by rw [← hf a]; exact he)]; exact ha
  · intro hm
    exact List.mem_map.mpr ⟨e, hm, hfix e he⟩

/-- A transaction from another holder leaves a holder's entries exactly as they were. -/
theorem step_other (reg : List (Entry H R)) (ev : Event H R) {h : H} (hne : ev.holder ≠ h) {e : Entry H R}
    (he : e.holder = h) : e ∈ step reg ev ↔ e ∈ reg := by
  unfold step
  split
  · exact mem_map_fix (markRevoked_holder _)
      (fun a ha => by unfold markRevoked; rw [ite_eq_right (ha ▸ Ne.symm hne)]) he
  · split
    · exact mem_map_fix (rotate_holder _ _ _)
        (fun a ha => by unfold rotate; rw [ite_eq_right (ha ▸ Ne.symm hne)]) he
    · rw [List.mem_append, List.mem_singleton]
      constructor
      · rintro (hm | rfl)
        · exact hm
        · exact absurd he hne
      · exact Or.inl

theorem foldl_other (post : List (Event H R)) (reg : List (Entry H R)) {h : H}
    (hpost : ∀ ev ∈ post, ev.holder ≠ h) {e : Entry H R} (he : e.holder = h) :
    e ∈ post.foldl step reg ↔ e ∈ reg := by
  induction post generalizing reg with
  | nil => rfl
  | cons ev post ih =>
    rw [List.foldl_cons, ih _ (fun x hx => hpost x (List.mem_cons_of_mem _ hx))]
    exact step_other reg ev (hpost ev (List.mem_cons_self ..)) he

private theorem step_commit_self (reg : List (Entry H R)) (h : H) (ks : Nat) (r : R) :
    (∃ e ∈ step reg ⟨h, .commit ks r⟩, e.holder = h) ∧
    ∀ e ∈ step reg ⟨h, .commit ks r⟩, e.holder = h → e.root = r ∧ e.keySet = ks ∧ e.revoked = false := by
  simp only [step]
  split
  · rename_i hex
    obtain ⟨a, ha, hah⟩ := hex
    refine ⟨⟨rotate h ks r a, List.mem_map_of_mem ha, by simp [hah]⟩, ?_⟩
    intro e he heh
    obtain ⟨b, -, rfl⟩ := List.mem_map.mp he
    simp only [rotate_holder] at heh
    simp [rotate, heh]
  · rename_i hex
    refine ⟨⟨_, List.mem_append_right _ (List.mem_singleton_self _), rfl⟩, ?_⟩
    intro e he heh
    rcases List.mem_append.mp he with he | he
    · exact absurd ⟨e, he, heh⟩ hex
    · rw [List.mem_singleton] at he; subst he; simp

private theorem step_revoke_self (reg : List (Entry H R)) (h : H) (hex : ∃ e ∈ reg, e.holder = h) :
    (∃ e ∈ step reg (⟨h, .revoke⟩ : Event H R), e.holder = h) ∧
    ∀ e ∈ step reg (⟨h, .revoke⟩ : Event H R), e.holder = h → e.revoked = true := by
  simp only [step]
  obtain ⟨a, ha, hah⟩ := hex
  refine ⟨⟨markRevoked h a, List.mem_map_of_mem ha, by simp [hah]⟩, ?_⟩
  intro e he heh
  obtain ⟨b, -, rfl⟩ := List.mem_map.mp he
  simp only [markRevoked_holder] at heh
  simp [markRevoked, heh]

/--
**The latest commitment is current.** If a holder's last transaction is a commit of root `r` under key set `ks`,
their passport exists and shows `r` and `ks`, not revoked, whatever other holders did afterwards.
-/
theorem latest_commit_current (pre post : List (Event H R)) (h : H) (ks : Nat) (r : R)
    (hpost : ∀ ev ∈ post, ev.holder ≠ h) :
    (∃ e ∈ build (pre ++ ⟨h, .commit ks r⟩ :: post), e.holder = h) ∧
    ∀ e ∈ build (pre ++ ⟨h, .commit ks r⟩ :: post), e.holder = h →
      e.root = r ∧ e.keySet = ks ∧ e.revoked = false := by
  unfold build
  rw [List.foldl_append, List.foldl_cons]
  obtain ⟨⟨a, ha, hah⟩, hall⟩ := step_commit_self (pre.foldl step []) h ks r
  refine ⟨⟨a, (foldl_other post _ hpost hah).mpr ha, hah⟩, ?_⟩
  intro e he heh
  exact hall e ((foldl_other post _ hpost heh).mp he) heh

/-- A revoke after a commit, with no later commit from the same holder, marks the passport revoked. -/
theorem latest_revoke (pre post : List (Event H R)) (h : H)
    (hcommit : ∃ ev ∈ pre, ev.holder = h ∧ ev.memo.isCommit = true) (hpost : ∀ ev ∈ post, ev.holder ≠ h) :
    (∃ e ∈ build (pre ++ ⟨h, .revoke⟩ :: post), e.holder = h) ∧
    ∀ e ∈ build (pre ++ ⟨h, .revoke⟩ :: post), e.holder = h → e.revoked = true := by
  obtain ⟨c, hc, hch, hcc⟩ := hcommit
  obtain ⟨a, ha, hah⟩ := committed_holder pre hc hcc
  unfold build at *
  rw [List.foldl_append, List.foldl_cons]
  obtain ⟨⟨b, hb, hbh⟩, hall⟩ := step_revoke_self (pre.foldl step []) h ⟨a, ha, hah.trans hch⟩
  refine ⟨⟨b, (foldl_other post _ hpost hbh).mpr hb, hbh⟩, ?_⟩
  intro e he heh
  exact hall e ((foldl_other post _ hpost heh).mp he) heh

end QuantumPassport.Registry
