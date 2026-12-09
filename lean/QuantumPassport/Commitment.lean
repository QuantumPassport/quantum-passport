/-!
# The passport commitment

A passport commits to its two post-quantum public keys with a domain-separated Merkle tree
(`src/pq/commitment.ts`, specification §5):

    leaf(id, pk) = SHA-256("QPASS-LEAF-v1" ‖ u8(id) ‖ u16be(len pk) ‖ pk)
    node(a, b)   = SHA-256("QPASS-NODE-v1" ‖ a ‖ b)
    root         = node(leaf(1, pk_mldsa44), leaf(2, pk_slhdsa128s))

SHA-256 is modelled as an arbitrary function `H` with 32-byte outputs, so every result here holds for any such
hash function. The theorems show what the encoding itself guarantees:

* a leaf input and a node input can never be the same bytes, and different scheme ids never give the same leaf input;
* the leaf input determines the scheme id and the public key, and the node input determines both children;
* therefore two different pairs of public keys can only share a root if `H` has a collision
  (`root_binding`): the commitment is exactly as binding as SHA-256 is collision-resistant.
-/

namespace QuantumPassport.Commitment

/-- Byte strings. -/
abbrev Bytes := List UInt8

/-- `"QPASS-LEAF-v1"` in ASCII. -/
def leafTag : Bytes := [0x51, 0x50, 0x41, 0x53, 0x53, 0x2D, 0x4C, 0x45, 0x41, 0x46, 0x2D, 0x76, 0x31]

/-- `"QPASS-NODE-v1"` in ASCII. -/
def nodeTag : Bytes := [0x51, 0x50, 0x41, 0x53, 0x53, 0x2D, 0x4E, 0x4F, 0x44, 0x45, 0x2D, 0x76, 0x31]

/-- Two-byte big-endian length, as `u16be` in `src/pq/commitment.ts`. -/
def u16be (n : Nat) : Bytes := [(n / 256 % 256).toUInt8, (n % 256).toUInt8]

/-- The bytes hashed for a leaf. -/
def leafInput (schemeId : UInt8) (pk : Bytes) : Bytes := leafTag ++ [schemeId] ++ u16be pk.length ++ pk

/-- The bytes hashed for an inner node. -/
def nodeInput (left right : Bytes) : Bytes := nodeTag ++ left ++ right

/-- Scheme ids, as in `src/pq/schemes.ts`. -/
def mldsa44Id : UInt8 := 1
def slhdsa128sId : UInt8 := 2

section Hash

variable (H : Bytes → Bytes)

def leaf (schemeId : UInt8) (pk : Bytes) : Bytes := H (leafInput schemeId pk)

def node (left right : Bytes) : Bytes := H (nodeInput left right)

/-- The passport root over the ML-DSA-44 and SLH-DSA-SHA2-128s public keys. -/
def root (pkMldsa pkSlhdsa : Bytes) : Bytes := node H (leaf H mldsa44Id pkMldsa) (leaf H slhdsa128sId pkSlhdsa)

/-- `H` maps two different inputs to the same output. -/
def Collision : Prop := ∃ x y, x ≠ y ∧ H x = H y

end Hash

theorem leafTag_length : leafTag.length = 13 := rfl
theorem nodeTag_length : nodeTag.length = 13 := rfl
theorem u16be_length (n : Nat) : (u16be n).length = 2 := rfl

/-- The two tags differ (in their seventh byte, `L` against `N`). -/
theorem leafTag_ne_nodeTag : leafTag ≠ nodeTag := by decide

private theorem leafInput_eq (i : UInt8) (pk : Bytes) :
    leafInput i pk = leafTag ++ ([i] ++ (u16be pk.length ++ pk)) := by
  simp [leafInput, List.append_assoc]

private theorem nodeInput_eq (a b : Bytes) : nodeInput a b = nodeTag ++ (a ++ b) := by
  simp [nodeInput, List.append_assoc]

/-- Domain separation: no byte string is both a leaf input and a node input. -/
theorem leafInput_ne_nodeInput (i : UInt8) (pk a b : Bytes) : leafInput i pk ≠ nodeInput a b := by
  intro h
  rw [leafInput_eq, nodeInput_eq] at h
  exact leafTag_ne_nodeTag (List.append_inj h rfl).1

/-- A leaf input determines its scheme id and public key. -/
theorem leafInput_injective {i j : UInt8} {p q : Bytes} (h : leafInput i p = leafInput j q) : i = j ∧ p = q := by
  rw [leafInput_eq, leafInput_eq] at h
  have h1 := (List.append_inj h rfl).2
  have h2 := List.append_inj h1 rfl
  have h3 := List.append_inj h2.2 (by simp [u16be_length])
  exact ⟨List.singleton_inj.mp h2.1, h3.2⟩

/-- Keys of different schemes never produce the same leaf input, so one scheme's key can't pose as the other's. -/
theorem leafInput_ne_of_scheme_ne {i j : UInt8} (p q : Bytes) (hij : i ≠ j) : leafInput i p ≠ leafInput j q :=
  fun h => hij (leafInput_injective h).1

/-- A node input over equal-length left children determines both children. -/
theorem nodeInput_injective {a b c d : Bytes} (h : nodeInput a b = nodeInput c d) (hlen : a.length = c.length) :
    a = c ∧ b = d := by
  rw [nodeInput_eq, nodeInput_eq] at h
  exact List.append_inj (List.append_inj h rfl).2 hlen

/-- A leaf hash equals a node hash only through a collision of `H`. -/
theorem leaf_eq_node_collision (H : Bytes → Bytes) {i : UInt8} {pk a b : Bytes}
    (h : leaf H i pk = node H a b) : Collision H :=
  ⟨_, _, leafInput_ne_nodeInput i pk a b, h⟩

/-- Equal leaves under different scheme ids or keys mean `H` has a collision. -/
theorem leaf_binding (H : Bytes → Bytes) {i j : UInt8} {p q : Bytes} (h : leaf H i p = leaf H j q) :
    (i = j ∧ p = q) ∨ Collision H := by
  by_cases hin : leafInput i p = leafInput j q
  · exact Or.inl (leafInput_injective hin)
  · exact Or.inr ⟨_, _, hin, h⟩

/--
**Binding.** If two pairs of public keys produce the same passport root, then either they are the same keys or
`H` has a collision. With `H` = SHA-256, finding a second pair of keys for a published root is as hard as finding a
SHA-256 collision.
-/
theorem root_binding (H : Bytes → Bytes) (hlen : ∀ x, (H x).length = 32) {p q p' q' : Bytes}
    (h : root H p q = root H p' q') : (p = p' ∧ q = q') ∨ Collision H := by
  unfold root node at h
  by_cases hn : nodeInput (leaf H mldsa44Id p) (leaf H slhdsa128sId q)
      = nodeInput (leaf H mldsa44Id p') (leaf H slhdsa128sId q')
  · have hc := nodeInput_injective hn (by unfold leaf; rw [hlen, hlen])
    rcases leaf_binding H hc.1 with ⟨-, hp⟩ | hcol
    · rcases leaf_binding H hc.2 with ⟨-, hq⟩ | hcol
      · exact Or.inl ⟨hp, hq⟩
      · exact Or.inr hcol
    · exact Or.inr hcol
  · exact Or.inr ⟨_, _, hn, h⟩

/-- The ML-DSA-44 and SLH-DSA leaves of a passport never share an input, whatever the keys. -/
theorem passport_leaves_distinct (p q : Bytes) : leafInput mldsa44Id p ≠ leafInput slhdsa128sId q :=
  leafInput_ne_of_scheme_ne p q (by decide)

end QuantumPassport.Commitment
