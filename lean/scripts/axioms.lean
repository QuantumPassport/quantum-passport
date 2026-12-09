import Lean
import QuantumPassport

/-!
Audit run in CI after `lake build`: every theorem in the `QuantumPassport` namespace may depend only on Lean's three
standard axioms. `sorry` (`sorryAx`), `native_decide` (`Lean.ofReduceBool`, `Lean.trustCompiler`) and any axiom
declared in this package fail the check.
-/

open Lean Elab Command

#eval show CommandElabM Unit from do
  let env ← getEnv
  let allowed : List Name := [``propext, ``Quot.sound, ``Classical.choice]
  let mut theorems : Nat := 0
  let mut bad : Array (Name × Name) := #[]
  for (name, info) in env.constants.toList do
    let user := privateToUserName name
    unless (`QuantumPassport).isPrefixOf user do continue
    if let .axiomInfo _ := info then
      bad := bad.push (name, name)
    if let .thmInfo _ := info then
      if user.isInternalDetail then continue
      theorems := theorems + 1
      for ax in ← collectAxioms name do
        unless allowed.contains ax do bad := bad.push (name, ax)
  if theorems == 0 then throwError "no theorems found"
  unless bad.isEmpty do throwError m!"disallowed axioms: {bad.toList}"
  logInfo m!"{theorems} theorems checked; axioms used: only propext, Quot.sound, Classical.choice"
