import Orchard.Action.AddressIntegrity
import Orchard.Action.SpendAuthority
import Orchard.Ecc.Add
import Orchard.Ecc.Mul.Assign
import Orchard.Ecc.MulFixed.BaseFieldElem
import Orchard.Ecc.WitnessPoint
import Orchard.Utilities
import Spec

/-!
The model of `src/name_vote/circuit.rs`, in the same order, and the two facts about it:
`soundness` (it accepts only valid encrypted votes) and `completeness` (it accepts every honest
one).

The address and signing-key checks are clean-orchard's `AddressIntegrity` and `SpendAuthority`.
The entry hash, the voter tree and the nullifier hash are modelled here. So are the ciphertexts,
from clean-orchard's point multiplications, addition and short range check, and the check that
the randomness is not zero, from Valar's `nonzero.rs`.
-/

namespace NameVote

section Pieces

open Orchard Orchard.Poseidon.Hash

namespace EntryHash

def main (entry : Var VoterEntry Fp) : Circuit Fp (Expression Fp) :=
  ConstantLength.circuit 6
    #v[(voterEntryLabel : Expression Fp), entry.number, entry.diversifiedBase.x,
      entry.diversifiedBase.y, entry.transmissionKey.x, entry.transmissionKey.y]

instance inferred : ElaboratedCircuit Fp VoterEntry field main := by
  elaborate_circuit

instance elaborated : ElaboratedCircuit Fp VoterEntry field main where
  localLength _ := 435
  localLength_eq input offset := inferred.localLength_eq input offset
  output _ offset := var ⟨offset + 432⟩
  output_eq input offset := inferred.output_eq input offset
  subcircuitsConsistent := inferred.subcircuitsConsistent
  channelsWithGuarantees := []
  channelsLawful := inferred.channelsLawful

def circuit : FormalCircuit Fp VoterEntry field where
  main
  elaborated
  Spec entry output := output = entry.hash
  soundness := by
    circuit_proof_start [main]
    rw [VoterEntry.hash_eq, VoterEntry.message, ← h_input.2.1, ← h_input.2.2]
    refine ⟨h_holds trivial, Or.inl rfl⟩
  completeness := by
    circuit_proof_start [main]
    trivial

end EntryHash

namespace NullifierHash

structure Input (F : Type) where
  nk : F
  pollId : F
  number : F
deriving ProvableStruct

def main (input : Var Input Fp) : Circuit Fp (Expression Fp) :=
  ConstantLength.circuit 4
    #v[(nullifierLabel : Expression Fp), input.nk, input.pollId, input.number]

instance inferred : ElaboratedCircuit Fp Input field main := by
  elaborate_circuit

instance elaborated : ElaboratedCircuit Fp Input field main where
  localLength _ := 291
  localLength_eq input offset := inferred.localLength_eq input offset
  output _ offset := var ⟨offset + 288⟩
  output_eq input offset := inferred.output_eq input offset
  subcircuitsConsistent := inferred.subcircuitsConsistent
  channelsWithGuarantees := []
  channelsLawful := inferred.channelsLawful

def circuit : FormalCircuit Fp Input field where
  main
  elaborated
  Spec input output := output = nullifier input.nk input.pollId input.number
  soundness := by
    circuit_proof_start [main]
    rw [nullifier_eq]
    refine ⟨h_holds trivial, Or.inl rfl⟩
  completeness := by
    circuit_proof_start [main]
    trivial

end NullifierHash

theorem pathTo_of_steps {Value : Type} (join : Value → Value → Value) (depth : ℕ) (value : ℕ → Value)
    (h : ∀ level < depth, IsStep join (value level) (value (level + 1))) :
    PathTo join depth (value 0) (value depth) := by
  induction depth generalizing value with
  | zero => rfl
  | succ depth ih =>
    exact ⟨value 1, h 0 (by omega),
      ih (fun level => value (level + 1)) fun level hlevel => h (level + 1) (by omega)⟩

namespace TreeLevel

structure Input (F : Type) where
  runningHash : F
  sibling : Unconstrained field F
  isRightChild : UnconstrainedBool F
deriving CircuitType

instance : Inhabited (Var Input Fp) :=
  ⟨{ runningHash := default, sibling := unconstrained (do return default),
     isRightChild := unconstrainedBool (do return .false) }⟩

def main (input : Var Input Fp) : Circuit Fp (Var field Fp) := do
  let pair ← Utilities.CondSwap.Swap.circuit
    { a := input.runningHash, b := input.sibling, swap := input.isRightChild }
  ConstantLength.circuit 2 #v[pair.aSwapped, pair.bSwapped]

instance inferred : ElaboratedCircuit Fp Input field main := by
  elaborate_circuit

instance elaborated : ElaboratedCircuit Fp Input field main where
  localLength _ := 152
  localLength_eq input offset := inferred.localLength_eq input offset
  output _ offset := var ⟨offset + 149⟩
  output_eq input offset := inferred.output_eq input offset
  subcircuitsConsistent := inferred.subcircuitsConsistent
  channelsWithGuarantees := []
  channelsLawful := inferred.channelsLawful

theorem parent_congr {left right left' right' : Fp} (hleft : left = left') (hright : right = right') :
    ConstantLength.value #v[left, right] = ConstantLength.value #v[left', right'] := by
  rw [hleft, hright]

def Spec (input : Value Input Fp) (output : Fp) (_ : ProverData Fp) : Prop :=
  IsStep parent input.runningHash output

def honestParent (runningHash sibling : Fp) (isRightChild : Bool) : Fp :=
  if isRightChild then parent sibling runningHash else parent runningHash sibling

def ProverSpec (input : ProverValue Input Fp) (output : Fp) (_ : ProverHint Fp) : Prop :=
  output = honestParent input.runningHash input.sibling input.isRightChild

theorem soundness :
    GeneralFormalCircuit.WithHint.Soundness Fp main (fun _ _ => True) Spec := by
  circuit_proof_start [main, Spec, Utilities.CondSwap.Swap.circuit,
    Utilities.CondSwap.Swap.Spec]
  obtain ⟨⟨sibling, swap, -, hpair⟩, hhash⟩ := h_holds
  have hparent := hhash trivial
  refine ⟨⟨sibling, ?_⟩, Or.inl rfl⟩
  rw [parent_eq, parent_eq]
  by_cases hswap : swap = 1
  · rw [if_pos hswap] at hpair
    injection hpair with hleft hright
    exact Or.inr (Eq.trans hparent (parent_congr hleft hright))
  · rw [if_neg hswap] at hpair
    injection hpair with hleft hright
    exact Or.inl (Eq.trans hparent (parent_congr hleft hright))

theorem completeness :
    GeneralFormalCircuit.WithHint.Completeness Fp main (fun _ _ _ => True) ProverSpec := by
  circuit_proof_start [main, ProverSpec, Utilities.CondSwap.Swap.circuit,
    Utilities.CondSwap.Swap.ProverSpec, Utilities.CondSwap.Swap.outputValue]
  obtain ⟨⟨-, hpair⟩, hhash⟩ := h_env
  have hparent := hhash trivial
  refine ⟨trivial, ?_⟩
  injection hpair with hleft hright
  rw [honestParent, parent_eq, parent_eq]
  cases input_isRightChild
  all_goals exact Eq.trans hparent (parent_congr hleft hright)

def circuit : GeneralFormalCircuit.WithHint Fp Input field where
  main
  elaborated
  Spec
  ProverSpec
  soundness
  completeness

end TreeLevel

namespace TreePath

structure Input (F : Type) where
  entry : F
  siblings : Unconstrained (fields 20) F
  position : UnconstrainedNat F
deriving CircuitType

instance : Inhabited (Var Input Fp) :=
  ⟨{ entry := default, siblings := unconstrained (do return default),
     position := unconstrainedNat (do return 0) }⟩

def main (input : Var Input Fp) : Circuit Fp (Var field Fp) :=
  Circuit.foldl (.finRange 20) input.entry fun runningHash level =>
    TreeLevel.circuit
      { runningHash
        sibling := unconstrained (do return (← input.siblings)[level])
        isRightChild := unconstrainedBool (do return (← input.position).testBit level.val =? 1) }

instance elaborated : ElaboratedCircuit Fp Input field main where
  localLength _ := 20 * 152
  localLength_eq input offset := by simp only [main, circuit_norm, TreeLevel.circuit]
  output _ offset := var ⟨offset + 19 * 152 + 149⟩
  output_eq input offset := by simp only [main, circuit_norm, TreeLevel.circuit]
  subcircuitsConsistent input offset := by simp only [main, circuit_norm, TreeLevel.circuit]
  channelsLawful := by simp only [main, circuit_norm, TreeLevel.circuit]

def Spec (input : Value Input Fp) (output : Fp) (_ : ProverData Fp) : Prop :=
  PathTo parent 20 input.entry output

theorem soundness :
    GeneralFormalCircuit.WithHint.Soundness Fp main (fun _ _ => True) Spec := by
  circuit_proof_start [main, Spec, TreeLevel.circuit, TreeLevel.Spec]
  obtain ⟨hfirst, hrest⟩ := h_holds
  let value : ℕ → Fp
    | 0 => input_entry
    | level + 1 => env.get (i₀ + level * 152 + 149)
  refine pathTo_of_steps parent 20 value fun level hlevel => ?_
  cases level with
  | zero => simpa [value] using hfirst
  | succ level => exact hrest level hlevel

def honestHash (entry : Fp) (siblings : Vector Fp 20) (position : ℕ) : ℕ → Fp
  | 0 => entry
  | level + 1 =>
    if h : level < 20 then
      TreeLevel.honestParent (honestHash entry siblings position level) siblings[level]
        (decide (position >>> level % 2 = 1))
    else honestHash entry siblings position level

def ProverSpec (input : ProverValue Input Fp) (output : Fp) (_ : ProverHint Fp) : Prop :=
  output = honestHash input.entry input.siblings input.position 20

theorem completeness :
    GeneralFormalCircuit.WithHint.Completeness Fp main (fun _ _ _ => True) ProverSpec := by
  circuit_proof_start [main, ProverSpec, TreeLevel.circuit, TreeLevel.ProverSpec]
  obtain ⟨⟨-, hfirst⟩, hrest⟩ := h_env
  have hvalue : ∀ level < 20, env.get (i₀ + level * 152 + 149) =
      honestHash input_entry input_siblings input_position (level + 1) := by
    intro level hlevel
    induction level with
    | zero =>
      rw [honestHash, dif_pos hlevel, honestHash]
      simpa using hfirst
    | succ level ih =>
      rw [honestHash, dif_pos hlevel, ← ih (by omega)]
      exact (hrest level hlevel).2
  exact hvalue 19 (by omega)

def circuit : GeneralFormalCircuit.WithHint Fp Input field where
  main
  elaborated
  Spec
  ProverSpec
  soundness
  completeness

end TreePath

/-! `src/name_vote/nonzero.rs`: the value has an inverse, so it is not zero. -/
namespace NonZero

def main (value : Var field Fp) : Circuit Fp Unit := do
  let hidden : Witgen.FExpr Fp := value
  let inverse ← witness hidden⁻¹
  assertZero (value * inverse - 1)

def circuit : FormalAssertion Fp field where
  name := "GATE field element != 0"
  main
  Spec value := value ≠ 0
  soundness := by
    circuit_proof_start [main]
    rintro rfl
    simp at h_holds
  completeness := by
    circuit_proof_start [main]
    rw [h_env, mul_inv_cancel₀ h_spec, sub_self]

end NonZero

open CompElliptic.Fields.Pasta (PALLAS_SCALAR_CARD PALLAS_BASE_CARD) in
/-- A base field element keeps its value as a scalar: the base field is the smaller one. -/
theorem val_asScalar (value : Fp) : ((value.val : ℕ) : Fq).val = value.val :=
  ZMod.val_natCast_of_lt
    (lt_trans (ZMod.val_lt value) (by decide : PALLAS_BASE_CARD < PALLAS_SCALAR_CARD))

theorem zero_nsmul_point (point : Point Fp) : 0 • point = 0 := rfl

theorem one_nsmul_point (point : Point Fp) : 1 • point = point := by
  rw [Point.nsmul_def]
  simp [CompElliptic.CurveForms.ShortWeierstrass.smul,
    CompElliptic.CurveForms.ShortWeierstrass.zero_add, Point.ofCoords, Point.coords]

/-! One pass of the loop in `checks/bits_are_encrypted.rs`: one ciphertext. -/
namespace Encryption

open Orchard.Ecc

structure Input (F : Type) where
  eaPk : Point F
  bit : F
  r : Unconstrained field F
deriving CircuitType

instance : Inhabited (Var Input Fp) :=
  ⟨{ eaPk := { x := default, y := default }, bit := default,
     r := unconstrained (do return default) }⟩

def main (G : MulFixed.FixedBase) (input : Var Input Fp) : Circuit Fp (Var Ciphertext Fp) := do
  let r ← witnessProgram input.r
  NonZero.circuit r
  let c1 ← MulFixed.BaseFieldElem.circuit G r
  let mask ← Mul.circuit { alpha := r, base := input.eaPk }
  Utilities.LookupRangeCheck.shortRangeCircuit 1 (by decide) { word := input.bit }
  let bitPoint ← MulFixed.BaseFieldElem.circuit G input.bit
  let c2 ← Add.circuit { p := mask, q := bitPoint }
  return { c1, c2 }

instance elaborated (G : MulFixed.FixedBase) :
    ElaboratedCircuit Fp Input Ciphertext (main G) := by
  elaborate_circuit

/-- `ct` encrypts `bit`, which is 0 or 1, with randomness that is not zero. -/
def Spec (G : MulFixed.FixedBase) (eaPk : Point Fp) (bit : Fp) (ct : Ciphertext Fp) : Prop :=
  ∃ b : Bool, bit = (if b then 1 else 0) ∧
    ∃ r : Fq, r ≠ 0 ∧ ct = encrypt G.point eaPk b r

def HonestProver (eaPk : Point Fp) (bit r : Fp) : Prop :=
  eaPk.OnCurve ∧ r ≠ 0 ∧ (bit = 0 ∨ bit = 1)

/-- The ciphertext an honest prover gets. -/
def honest (G : MulFixed.FixedBase) (eaPk : Point Fp) (bit r : Fp) : Ciphertext Fp :=
  encrypt G.point eaPk (decide (bit = 1)) ((r.val : ℕ) : Fq)

/-- What the gadgets calculate is the ciphertext of the spec. -/
theorem parts_eq_honest (G : MulFixed.FixedBase) {eaPk : Point Fp} (heaPk : eaPk.OnCurve)
    (r : Fp) {bit : Fp} (hbit : bit = 0 ∨ bit = 1) :
    ({ c1 := ((r.val : ℕ) : Fq) • G, c2 := r.val • eaPk + ((bit.val : ℕ) : Fq) • G } :
      Ciphertext Fp) = honest G eaPk bit r := by
  have hvalid : (r.val • eaPk).Valid := Point.valid_nsmul (.inl heaPk) _
  have hscalar (value : Fp) :
      (((value.val : ℕ) : Fq) • G : Point Fp) = value.val • G.point := by
    show G.scalarMul _ = _
    rw [MulFixed.FixedBase.scalarMul, val_asScalar]
  rw [hscalar r, hscalar bit, honest]
  rcases hbit with rfl | rfl
  · rw [ZMod.val_zero, zero_nsmul_point, Point.add_comm hvalid Point.valid_zero]
    simp only [encrypt, val_asScalar, zero_ne_one, decide_false, Bool.false_eq_true, if_false]
  · rw [ZMod.val_one, one_nsmul_point, Point.add_comm hvalid (.inl G.onCurve)]
    simp only [encrypt, val_asScalar, decide_true, if_true]

theorem bit_of_val_lt {bit : Fp} (h : bit.val < 2 ^ 1) : bit = 0 ∨ bit = 1 := by
  have hval : bit.val = 0 ∨ bit.val = 1 := by omega
  rcases hval with hval | hval
  · exact Or.inl ((ZMod.val_eq_zero bit).mp hval)
  · right
    rw [← ZMod.natCast_zmod_val bit, hval]
    simp

theorem soundness (G : MulFixed.FixedBase) :
    GeneralFormalCircuit.WithHint.Soundness Fp (main G) (fun input _ => Point.OnCurve input.eaPk)
      (fun input ct _ => Spec G input.eaPk input.bit ct) := by
  circuit_proof_start [main, NonZero.circuit, MulFixed.BaseFieldElem.circuit,
    MulFixed.BaseFieldElem.Spec, MulFixed.BaseFieldElem.Assumptions, Mul.circuit, Mul.Spec,
    Mul.Assumptions, Add.circuit, Add.Spec, Add.Assumptions,
    Utilities.LookupRangeCheck.shortRangeCircuit, Utilities.LookupRangeCheck.shortRangeSpec]
  obtain ⟨hr, hc1, hmask, hbit, hbitPoint, hc2⟩ := h_holds
  generalize env.get i₀ = r at hr hc1 hmask
  change Fp at input_bit
  replace hbit := bit_of_val_lt hbit
  rw [hmask h_assumptions, hbitPoint] at hc2
  rw [hc1, (hc2 ⟨Point.valid_nsmul (.inl h_assumptions) _, G.smul_valid _⟩).2,
    parts_eq_honest G h_assumptions r hbit]
  refine ⟨decide (input_bit = 1), ?_, _, ?_, rfl⟩
  · rcases hbit with rfl | rfl <;> simp
  · intro h
    have hval := val_asScalar r
    rw [h, ZMod.val_zero] at hval
    exact hr ((ZMod.val_eq_zero r).mp hval.symm)

theorem completeness (G : MulFixed.FixedBase) :
    GeneralFormalCircuit.WithHint.Completeness Fp (main G)
      (fun input _ _ => HonestProver input.eaPk input.bit input.r)
      (fun input ct _ => ct = honest G input.eaPk input.bit input.r) := by
  circuit_proof_start [main, NonZero.circuit, MulFixed.BaseFieldElem.circuit,
    MulFixed.BaseFieldElem.Spec, MulFixed.BaseFieldElem.Assumptions, Mul.circuit, Mul.Spec,
    Mul.Assumptions, Add.circuit, Add.Spec, Add.Assumptions,
    Utilities.LookupRangeCheck.shortRangeCircuit, Utilities.LookupRangeCheck.shortRangeSpec,
    HonestProver]
  obtain ⟨heaPk, hr, hbit⟩ := h_assumptions
  obtain ⟨hrEnv, hc1, hmask, hbitPoint, hc2⟩ := h_env
  change Fp at input_r input_bit
  change Point Fp at input_eaPk
  rw [hrEnv] at hc1 hmask
  have hmaskValid : (ZMod.val input_r • (show Point Fp from input_eaPk)).Valid :=
    Point.valid_nsmul (.inl heaPk) _
  rw [hmask heaPk, hbitPoint] at hc2 ⊢
  refine ⟨⟨by rw [hrEnv]; exact hr, heaPk, ?_, hmaskValid, G.smul_valid _⟩, ?_⟩
  · rcases hbit with rfl | rfl
    · simp
    · rw [ZMod.val_one]; norm_num
  · rw [hc1, (hc2 ⟨hmaskValid, G.smul_valid _⟩).2]
    exact parts_eq_honest G heaPk input_r hbit

def circuit (G : MulFixed.FixedBase) : GeneralFormalCircuit.WithHint Fp Input Ciphertext where
  main := main G
  Assumptions input _ := Point.OnCurve input.eaPk
  Spec input ct _ := Spec G input.eaPk input.bit ct
  ProverAssumptions input _ _ := HonestProver input.eaPk input.bit input.r
  ProverSpec input ct _ := ct = honest G input.eaPk input.bit input.r
  soundness := soundness G
  completeness := completeness G

end Encryption

/-! `checks/bits_are_encrypted.rs`: one ciphertext for each bit. -/
namespace Encryptions

open Orchard.Ecc

structure Input (F : Type) where
  eaPk : Point F
  bits : fields 8 F
  randomness : Unconstrained (fields 8) F
deriving CircuitType

instance : Inhabited (Var Input Fp) :=
  ⟨{ eaPk := { x := default, y := default }, bits := default,
     randomness := unconstrained (do return default) }⟩

def main (G : MulFixed.FixedBase) (input : Var Input Fp) :
    Circuit Fp (Var (ProvableVector Ciphertext 8) Fp) :=
  Circuit.mapFinRange 8 fun i =>
    Encryption.circuit G
      { eaPk := input.eaPk, bit := input.bits[i],
        r := unconstrained (do return (← input.randomness)[i]) }

instance elaborated (G : MulFixed.FixedBase) :
    ElaboratedCircuit Fp Input (ProvableVector Ciphertext 8) (main G) := by
  elaborate_circuit

/-- The ciphertexts an honest prover gets. -/
def honest (G : MulFixed.FixedBase) (eaPk : Point Fp) (bits randomness : Vector Fp 8) :
    Vector (Ciphertext Fp) 8 :=
  .ofFn fun i => Encryption.honest G eaPk bits[i] randomness[i]

def Spec (G : MulFixed.FixedBase) (eaPk : Point Fp) (bits : Vector Fp 8)
    (cts : Vector (Ciphertext Fp) 8) : Prop :=
  ∀ i : Fin 8, Encryption.Spec G eaPk bits[i] cts[i]

def HonestProver (eaPk : Point Fp) (bits randomness : Vector Fp 8) : Prop :=
  ∀ i : Fin 8, Encryption.HonestProver eaPk bits[i] randomness[i]

theorem soundness (G : MulFixed.FixedBase) :
    GeneralFormalCircuit.WithHint.Soundness Fp (main G) (fun input _ => Point.OnCurve input.eaPk)
      (fun input cts _ => Spec G input.eaPk input.bits cts) := by
  circuit_proof_start [main, Encryption.circuit, Spec]
  intro i
  have h := h_holds i h_assumptions
  rw [← h_input.2.1]
  clear h_holds
  have hget := getElem_eval_vector (α := Ciphertext) env
    (ElaboratedCircuit.output (main G) input_var i₀ : Var (ProvableVector Ciphertext 8) Fp)
    i.val i.isLt
  simp only [circuit_norm] at hget
  simp only [Encryption.Spec] at h ⊢
  rw [← hget]
  simpa [Vector.get, Vector.getElem_mapFinRange] using h

theorem completeness (G : MulFixed.FixedBase) :
    GeneralFormalCircuit.WithHint.Completeness Fp (main G)
      (fun input _ _ => HonestProver input.eaPk input.bits input.randomness)
      (fun input cts _ => cts = honest G input.eaPk input.bits input.randomness) := by
  circuit_proof_start [main, Encryption.circuit, HonestProver, Encryption.HonestProver, honest]
  change Vector Fp 8 at input_randomness input_bits
  have hprover (i : Fin 8) : Point.OnCurve input_eaPk ∧ ¬input_randomness[i.val] = 0 ∧
      (Expression.eval env.toEnvironment input_var.bits[i.val] = 0 ∨
        Expression.eval env.toEnvironment input_var.bits[i.val] = 1) := by
    obtain ⟨heaPk, hr, hbit⟩ := h_assumptions i
    rw [← h_input.2.1] at hbit
    exact ⟨heaPk, hr, by simpa using hbit⟩
  refine ⟨hprover, ?_⟩
  ext i hi
  have hget := getElem_eval_vector (α := Ciphertext) env.toEnvironment
    (ElaboratedCircuit.output (main G) input_var i₀ : Var (ProvableVector Ciphertext 8) Fp) i hi
  simp only [circuit_norm] at hget
  have hct := (h_env ⟨i, hi⟩ (hprover ⟨i, hi⟩)).2
  rw [← hget, ← h_input.2.1]
  simpa [Vector.get, Vector.getElem_mapFinRange] using hct

def circuit (G : MulFixed.FixedBase) :
    GeneralFormalCircuit.WithHint Fp Input (ProvableVector Ciphertext 8) where
  main := main G
  Assumptions input _ := Point.OnCurve input.eaPk
  Spec input cts _ := Spec G input.eaPk input.bits cts
  ProverAssumptions input _ _ := HonestProver input.eaPk input.bits input.randomness
  ProverSpec input cts _ := cts = honest G input.eaPk input.bits input.randomness
  soundness := soundness G
  completeness := completeness G

end Encryptions

/-! `checks/at_most_one_bit.rs`: the bits add up to 0 or 1. -/
namespace BitSum

theorem sum_eq (v : Vector Fp 8) :
    v.toList.sum = v[0] + v[1] + v[2] + v[3] + v[4] + v[5] + v[6] + v[7] := by
  have h : v = #v[v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]] := by
    ext i hi
    interval_cases i <;> rfl
  rw [h]
  simp [add_assoc]

theorem sum_bits (bits : List Bool) :
    (bits.map fun bit => if bit then (1 : Fp) else 0).sum = (bits.count true : Fp) := by
  induction bits with
  | nil => simp
  | cons bit rest ih => cases bit <;> simp [ih, add_comm]

open CompElliptic.Fields.Pasta (PALLAS_BASE_CARD) in
theorem atMostOne_of_sum (bits : Vector Bool maxOptions) (values : Vector Fp 8)
    (hvalues : ∀ i : Fin maxOptions, values[i] = if bits[i] then 1 else 0)
    (hsum : values.toList.sum.val < 2) : AtMostOne bits := by
  have hmap : values.toList = bits.toList.map fun bit => if bit then (1 : Fp) else 0 := by
    apply List.ext_getElem
    · simp [maxOptions]
    · intro i h1 h2
      have hi : i < maxOptions := by simpa using h1
      simpa using hvalues ⟨i, hi⟩
  rw [hmap, sum_bits, ZMod.val_natCast_of_lt] at hsum
  · rw [AtMostOne]
    have : bits.count true = bits.toList.count true := by simp
    omega
  · have : bits.toList.count true ≤ bits.toList.length := List.count_le_length
    have hlen : bits.toList.length = 8 := by simp [maxOptions]
    have : (8 : ℕ) < PALLAS_BASE_CARD := by decide
    omega

def main (bits : Var (fields 8) Fp) : Circuit Fp Unit := do
  let sum ← Utilities.AddChip.circuit (bits[0], bits[1])
  let sum ← Utilities.AddChip.circuit (sum, bits[2])
  let sum ← Utilities.AddChip.circuit (sum, bits[3])
  let sum ← Utilities.AddChip.circuit (sum, bits[4])
  let sum ← Utilities.AddChip.circuit (sum, bits[5])
  let sum ← Utilities.AddChip.circuit (sum, bits[6])
  let sum ← Utilities.AddChip.circuit (sum, bits[7])
  Utilities.LookupRangeCheck.shortRangeCircuit 1 (by decide) { word := sum }

def circuit : FormalAssertion Fp (fields 8) where
  main
  Spec bits := (bits.toList.sum).val < 2
  soundness := by
    circuit_proof_start [main, Utilities.AddChip.circuit, Utilities.AddChip.Spec,
      Utilities.LookupRangeCheck.shortRangeCircuit, Utilities.LookupRangeCheck.shortRangeSpec]
    obtain ⟨h1, h2, h3, h4, h5, h6, h7, hlt⟩ := h_holds
    rw [h7, h6, h5, h4, h3, h2, h1] at hlt
    rw [← h_input, sum_eq]
    simpa using hlt
  completeness := by
    circuit_proof_start [main, Utilities.AddChip.circuit, Utilities.AddChip.Spec,
      Utilities.LookupRangeCheck.shortRangeCircuit, Utilities.LookupRangeCheck.shortRangeSpec]
    obtain ⟨h1, h2, h3, h4, h5, h6, h7⟩ := h_env
    rw [h7, h6, h5, h4, h3, h2, h1]
    rw [← h_input, sum_eq] at h_spec
    simpa using h_spec

end BitSum


end Pieces

open Orchard Orchard.Ecc Orchard.Action
open CompElliptic.Curves.Pasta
open CompElliptic.Fields.Pasta (PALLAS_SCALAR_CARD)

structure Input (F : Type) where
  ak : Unconstrained Point F
  nk : Unconstrained field F
  rivk : UnconstrainedNat F
  alpha : UnconstrainedNat F
  diversifiedBase : Unconstrained Point F
  transmissionKey : Unconstrained Point F
  number : Unconstrained field F
  position : UnconstrainedNat F
  siblings : Unconstrained (fields 20) F
  eaPkPoint : Unconstrained Point F
  bits : Unconstrained (fields 8) F
  randomness : Unconstrained (fields 8) F
  root : F
  pollId : F
  nullifier : F
  rk : Point F
  eaPk : Point F
  ciphertexts : ProvableVector Ciphertext 8 F
deriving CircuitType

instance : Inhabited (Var Input Fp) :=
  ⟨{ ak := default, nk := default, rivk := default, alpha := default,
     diversifiedBase := default, transmissionKey := default, number := default,
     position := unconstrainedNat (do return 0), siblings := unconstrained (do return default),
     eaPkPoint := default, bits := unconstrained (do return default),
     randomness := unconstrained (do return default),
     root := default, pollId := default, nullifier := default,
     rk := { x := default, y := default }, eaPk := { x := default, y := default },
     ciphertexts := default }⟩

def main (P : Params) (input : Var Input Fp) : Circuit Fp (Var unit Fp) := do
  let ak ← WitnessNonIdentityPoint.circuit input.ak
  let diversifiedBase ← WitnessNonIdentityPoint.circuit input.diversifiedBase
  let transmissionKey ← WitnessNonIdentityPoint.circuit input.transmissionKey
  let eaPk ← WitnessNonIdentityPoint.circuit input.eaPkPoint
  let bits ← witnessProgram input.bits
  let nk ← witnessProgram input.nk
  let number ← witnessProgram input.number
  let _transmissionKey ← AddressIntegrity.circuit P.commitIvkGenerators P.commitIvkStart
    P.commitIvkStart_onCurve P.commitIvkBlindingBase
    { ak := ak.x, nk, rivk := input.rivk, gDOld := diversifiedBase, pkDOld := transmissionKey }
  let entry ← EntryHash.circuit { number, diversifiedBase, transmissionKey }
  let root ← TreePath.circuit { entry, siblings := input.siblings, position := input.position }
  root === input.root
  let nullifier ← NullifierHash.circuit { nk, pollId := input.pollId, number }
  nullifier === input.nullifier
  let rk ← SpendAuthority.circuit P.spendAuthBase { akP := ak, alpha := input.alpha }
  rk === input.rk
  let ciphertexts ← Encryptions.circuit P.spendAuthBase
    { eaPk, bits, randomness := input.randomness }
  BitSum.circuit bits
  eaPk === input.eaPk
  ciphertexts === input.ciphertexts
  return ()

instance elaborated (P : Params) : ElaboratedCircuit Fp Input unit (main P) := by
  elaborate_circuit

def Spec (P : Params) (input : Value Input Fp) (_ : Unit) (_ : ProverData Fp) : Prop :=
  ∃ ak nk entry bits, IsEncryptedVote P input.root input.pollId input.nullifier input.rk
    input.eaPk input.ciphertexts ak nk entry bits

theorem soundness (P : Params) :
    GeneralFormalCircuit.WithHint.Soundness Fp (main P) (fun _ _ => True) (Spec P) := by
  circuit_proof_start [WitnessNonIdentityPoint.circuit, AddressIntegrity.circuit,
    EntryHash.circuit, TreePath.circuit, NullifierHash.circuit, SpendAuthority.circuit,
    Encryptions.circuit, BitSum.circuit]
  obtain ⟨hak, hbase, hkey, heaPk, haddress, hentry, htree, hroot, hnullifier, hnullifierPublic,
    hrk, hrkPublic, hencrypted, hsum, heaPkPublic, hciphertexts⟩ := h_holds
  replace hencrypted := hencrypted heaPk
  rw [heaPkPublic] at hencrypted heaPk
  rw [hciphertexts] at hencrypted
  generalize Vector.map (Expression.eval env) _ = values at hencrypted hsum
  simp only [Encryptions.Spec, Encryption.Spec] at hencrypted
  choose bit hbit using hencrypted
  refine ⟨_, _, ⟨env.get (i₀ + 2 + 2 + 2 + 2 + 8 + 1), _, _⟩, Vector.ofFn bit,
    ⟨hak, hbase, hkey, haddress hbase, ?_, ?_, ?_⟩, heaPk, ?_, ?_⟩
  · rw [EntryIsListed, ← hentry, ← hroot]
    exact htree
  · exact hnullifierPublic.symm.trans hnullifier
  · obtain ⟨alpha, halpha⟩ := hrk (Or.inl hak)
    exact ⟨alpha, hrkPublic.symm.trans halpha⟩
  · intro i
    obtain ⟨-, r, hr, hct⟩ := hbit i
    exact ⟨r, hr, by simpa using hct⟩
  · exact BitSum.atMostOne_of_sum _ values (fun i => by simpa using (hbit i).1) hsum

structure HonestProver (P : Params) (input : ProverValue Input Fp) (data : ProverData Fp)
    (hint : ProverHint Fp) : Prop where
  ak_onCurve : Point.OnCurve input.ak
  transmissionKey_onCurve : Point.OnCurve input.transmissionKey
  alpha_canonical : (show ℕ from input.alpha) < PALLAS_SCALAR_CARD
  address_is_mine : AddressIntegrity.ProverAssumptions P.commitIvkGenerators P.commitIvkStart
    P.commitIvkBlindingBase
    { ak := input.ak.x, nk := input.nk, rivk := input.rivk, gDOld := input.diversifiedBase,
      pkDOld := input.transmissionKey } data hint
  entry_is_listed : input.root = TreePath.honestHash
    (VoterEntry.hash ⟨input.number, input.diversifiedBase, input.transmissionKey⟩)
    input.siblings input.position 20
  nullifier_is_right : input.nullifier = nullifier input.nk input.pollId input.number
  signing_key_is_mine : input.rk =
    ((show ℕ from input.alpha : ℕ) : Fq) • P.spendAuthBase + (show Point Fp from input.ak)
  eaPk_onCurve : Point.OnCurve input.eaPk
  eaPk_is_public : (show Point Fp from input.eaPkPoint) = input.eaPk
  bits_are_encrypted : Encryptions.HonestProver input.eaPk input.bits input.randomness
  at_most_one_bit : (Vector.toList (show Vector Fp 8 from input.bits)).sum.val < 2
  ciphertexts_are_right : input.ciphertexts =
    Encryptions.honest P.spendAuthBase input.eaPk input.bits input.randomness

theorem completeness (P : Params) :
    GeneralFormalCircuit.WithHint.Completeness Fp (main P) (HonestProver P)
      (fun _ _ _ => True) := by
  circuit_proof_start [WitnessNonIdentityPoint.circuit, AddressIntegrity.circuit,
    EntryHash.circuit, TreePath.circuit, NullifierHash.circuit, SpendAuthority.circuit,
    Encryptions.circuit, BitSum.circuit]
  obtain ⟨hak, hkey, halpha, haddress, hlisted, hnullifier, hrk, heaPk, heaPkPublic, hencrypted,
    hsum, hciphertexts⟩ := h_assumptions
  dsimp only at heaPk heaPkPublic hencrypted hsum hciphertexts
  obtain ⟨eak, ebase, ekey, eeaPk, ebits, enk, enumber, eaddress, eentry, etree, enullifier, erk,
    eencrypted⟩ := h_env
  have hbase : Point.OnCurve input_diversifiedBase := haddress.2.2.1
  have heaPkPoint : Point.OnCurve input_eaPkPoint := by rw [heaPkPublic]; exact heaPk
  have cak := (eak hak).2
  have cbase := (ebase hbase).2
  have ckey := (ekey hkey).2
  have ceaPk := (eeaPk heaPkPoint).2
  have cakx : Expression.eval env.toEnvironment (varFromOffset Point i₀).x = input_ak.x :=
    congrArg Point.x cak
  have hsigner : SpendAuthority.ProverAssumptions
      { akP := { x := Expression.eval env.toEnvironment (varFromOffset Point i₀).x,
                 y := Expression.eval env.toEnvironment (varFromOffset Point i₀).y },
        alpha := input_alpha } env.data env.hint :=
    ⟨by show Point.Valid _; rw [cak]; exact Or.inl hak, halpha⟩
  have hprover := hencrypted
  rw [← heaPkPublic, ← ceaPk, ← ebits] at hprover
  refine ⟨hak, hbase, hkey, heaPkPoint, ?_, ?_, ?_, hsigner, ?_, hprover, ?_, ?_, ?_⟩
  · rw [cakx, enk, cbase, ckey]
    exact haddress
  · have hroot := etree.2
    rw [eentry, enumber, cbase, ckey] at hroot
    exact hroot.trans hlisted.symm
  · rw [enk, enumber] at enullifier
    exact enullifier.trans hnullifier.symm
  · have hsigned := (erk hsigner).2
    rw [cak] at hsigned
    exact hsigned.trans hrk.symm
  · rw [ebits]
    exact hsum
  · rw [ceaPk]
    exact heaPkPublic
  · rw [(eencrypted hprover).2, ceaPk, ebits, heaPkPublic]
    exact hciphertexts.symm

def circuit (P : Params) : GeneralFormalCircuit.WithHint Fp Input unit where
  main := main P
  elaborated := elaborated P
  Spec := Spec P
  ProverAssumptions := HonestProver P
  soundness := soundness P
  completeness := completeness P

end NameVote
