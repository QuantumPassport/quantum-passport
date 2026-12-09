/-!
# Low-s normalization of secp256k1 signatures

On Ethereum and Bitcoin the key derivation uses `r ‖ s'` from the wallet's ECDSA signature, where `s'` is `s`
moved to the lower half of the group order (`normalizeEcdsaRS` in `src/pq/derive.ts`):

    s' = if s > n / 2 then n - s else s

`(r, s)` and `(r, n - s)` are the same signature as far as verification goes, and wallets differ in which one they
return. The theorems below show the normalization maps both to the same value, always lands in the lower half, and
never yields zero, so wallets that encode the same signature differently derive the same post-quantum keys.
-/

namespace QuantumPassport.LowS

/-- The order of the secp256k1 group, as in `SECP256K1_N` in `src/pq/derive.ts`. -/
def n : Nat := 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141

/-- The range `normalizeEcdsaRS` accepts for `s`: `0 < s < n`. -/
def Valid (s : Nat) : Prop := 0 < s ∧ s < n

/-- `s` moved to the lower half of the group order. -/
def normalize (s : Nat) : Nat := if s > n / 2 then n - s else s

theorem n_odd : n % 2 = 1 := by decide

/-- The result is always in the lower half: `s' ≤ n / 2`. -/
theorem normalize_le_half {s : Nat} (hs : Valid s) : normalize s ≤ n / 2 := by
  have := n_odd
  unfold normalize Valid at *
  split <;> omega

/-- The result is a valid `s` again: never zero, always below `n`. -/
theorem normalize_valid {s : Nat} (hs : Valid s) : Valid (normalize s) := by
  unfold normalize Valid at *
  split <;> omega

/-- `n - s` is the other encoding of the same signature, and it is valid too. -/
theorem neg_valid {s : Nat} (hs : Valid s) : Valid (n - s) := by
  unfold Valid at *
  omega

/-- Both encodings of a signature, `s` and `n - s`, normalize to the same value. -/
theorem normalize_neg {s : Nat} (hs : Valid s) : normalize (n - s) = normalize s := by
  have := n_odd
  unfold normalize Valid at *
  split <;> split <;> omega

/-- Normalizing twice changes nothing. -/
theorem normalize_idem {s : Nat} (hs : Valid s) : normalize (normalize s) = normalize s := by
  have := n_odd
  unfold normalize Valid at *
  split <;> (try split) <;> omega

/-- A value already in the lower half is left as it is. -/
theorem normalize_of_le_half {s : Nat} (h : s ≤ n / 2) : normalize s = s := by
  unfold normalize
  split <;> omega

/-- Normalization only ever picks one of the two encodings. -/
theorem normalize_cases (s : Nat) : normalize s = s ∨ normalize s = n - s := by
  unfold normalize
  split
  · exact Or.inr rfl
  · exact Or.inl rfl

/--
The property the derivation relies on: two valid encodings of a signature normalize to the same value exactly when
they are equal or each other's negation, so `s` and `n - s` give the same keys and no other `s` does.
-/
theorem normalize_eq_iff {s t : Nat} (hs : Valid s) (ht : Valid t) :
    normalize s = normalize t ↔ s = t ∨ s = n - t := by
  have := n_odd
  unfold normalize Valid at *
  constructor
  · intro h
    split at h <;> split at h <;> omega
  · intro h
    rcases h with h | h <;> subst h <;> (try split) <;> (try split) <;> omega

end QuantumPassport.LowS
