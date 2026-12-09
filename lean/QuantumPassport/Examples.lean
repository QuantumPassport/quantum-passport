import QuantumPassport.Registry

/-!
# Worked examples

The registry model computes. These examples run it on short histories and are checked by the kernel on every build.
Holders and roots are numbers here; on chain they are addresses and base58 Merkle roots.
-/

namespace QuantumPassport.Examples

open QuantumPassport.Registry

private def commit (holder keySet root : Nat) : Event Nat Nat := ⟨holder, .commit keySet root⟩
private def revoke (holder : Nat) : Event Nat Nat := ⟨holder, .revoke⟩

/-- Rendered as (number, holder, root, key set, commits, revoked). -/
private def view (reg : List (Entry Nat Nat)) : List (Nat × Nat × Nat × Nat × Nat × Bool) :=
  reg.map fun e => (e.number, e.holder, e.root, e.keySet, e.commits, e.revoked)

/-- Wallet 7 revokes before committing (ignored), wallet 5 registers first, wallet 7 second, then wallet 5
rotates to key set 2 and revokes, and wallet 9 registers third. -/
example :
    view (build [revoke 7, commit 5 1 100, commit 7 1 200, commit 5 2 300, revoke 5, commit 9 1 400]) =
      [(1, 5, 300, 2, 2, true), (2, 7, 200, 1, 1, false), (3, 9, 400, 1, 1, false)] := by
  decide

/-- A commit after a revoke restores the passport under the same number. -/
example :
    view (build [commit 5 1 100, commit 7 1 200, revoke 5, commit 5 1 500]) =
      [(1, 5, 500, 1, 2, false), (2, 7, 200, 1, 1, false)] := by
  decide

/-- Revocations alone create nothing. -/
example : build [revoke 1, revoke 2] = ([] : List (Entry Nat Nat)) := by
  decide

end QuantumPassport.Examples
