import Orchard.Action.AddressIntegrity
import Orchard.Action.SpendAuthority
import Orchard.Ecc.WitnessPoint
import Orchard.Utilities
import Spec

/-!
The model of `src/name_vote/circuit.rs`, in the same order, and the two facts about it:
`soundness` (it accepts only valid votes) and `completeness` (it accepts every honest vote).

The address and signing-key checks are clean-orchard's `AddressIntegrity` and `SpendAuthority`.
The entry hash, the voter tree and the nullifier hash are modelled here.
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
  root : F
  pollId : F
  nullifier : F
  rk : Point F
deriving CircuitType

instance : Inhabited (Var Input Fp) :=
  ⟨{ ak := default, nk := default, rivk := default, alpha := default,
     diversifiedBase := default, transmissionKey := default, number := default,
     position := unconstrainedNat (do return 0), siblings := unconstrained (do return default),
     root := default, pollId := default, nullifier := default,
     rk := { x := default, y := default } }⟩

def main (P : Params) (input : Var Input Fp) : Circuit Fp (Var unit Fp) := do
  let ak ← WitnessNonIdentityPoint.circuit input.ak
  let diversifiedBase ← WitnessNonIdentityPoint.circuit input.diversifiedBase
  let transmissionKey ← WitnessNonIdentityPoint.circuit input.transmissionKey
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
  return ()

instance elaborated (P : Params) : ElaboratedCircuit Fp Input unit (main P) := by
  elaborate_circuit

def Spec (P : Params) (input : Value Input Fp) (_ : Unit) (_ : ProverData Fp) : Prop :=
  ∃ ak nk entry, IsVote P input.root input.pollId input.nullifier input.rk ak nk entry

theorem soundness (P : Params) :
    GeneralFormalCircuit.WithHint.Soundness Fp (main P) (fun _ _ => True) (Spec P) := by
  circuit_proof_start [WitnessNonIdentityPoint.circuit, AddressIntegrity.circuit,
    EntryHash.circuit, TreePath.circuit, NullifierHash.circuit, SpendAuthority.circuit]
  obtain ⟨hak, hbase, hkey, haddress, hentry, htree, hroot, hnullifier, hnullifierPublic, hrk,
    hrkPublic⟩ := h_holds
  refine ⟨_, _, ⟨env.get (i₀ + 2 + 2 + 2 + 1), _, _⟩, hak, hbase, hkey, haddress hbase, ?_, ?_, ?_⟩
  · rw [EntryIsListed, ← hentry, ← hroot]
    exact htree
  · exact hnullifierPublic.symm.trans hnullifier
  · obtain ⟨alpha, halpha⟩ := hrk (Or.inl hak)
    exact ⟨alpha, hrkPublic.symm.trans halpha⟩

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

theorem completeness (P : Params) :
    GeneralFormalCircuit.WithHint.Completeness Fp (main P) (HonestProver P)
      (fun _ _ _ => True) := by
  circuit_proof_start [WitnessNonIdentityPoint.circuit, AddressIntegrity.circuit,
    EntryHash.circuit, TreePath.circuit, NullifierHash.circuit, SpendAuthority.circuit]
  obtain ⟨hak, hkey, halpha, haddress, hlisted, hnullifier, hrk⟩ := h_assumptions
  obtain ⟨eak, ebase, ekey, enk, ename, eaddress, eentry, etree, enullifier, erk⟩ := h_env
  have hbase : Point.OnCurve input_diversifiedBase := haddress.2.2.1
  have cak := (eak hak).2
  have cbase := (ebase hbase).2
  have ckey := (ekey hkey).2
  have cakx : Expression.eval env.toEnvironment (varFromOffset Point i₀).x = input_ak.x :=
    congrArg Point.x cak
  have hsigner : SpendAuthority.ProverAssumptions
      { akP := { x := Expression.eval env.toEnvironment (varFromOffset Point i₀).x,
                 y := Expression.eval env.toEnvironment (varFromOffset Point i₀).y },
        alpha := input_alpha } env.data env.hint :=
    ⟨by show Point.Valid _; rw [cak]; exact Or.inl hak, halpha⟩
  refine ⟨hak, hbase, hkey, ?_, ?_, ?_, hsigner, ?_⟩
  · rw [cakx, enk, cbase, ckey]
    exact haddress
  · have hroot := etree.2
    rw [eentry, ename, cbase, ckey] at hroot
    exact hroot.trans hlisted.symm
  · rw [enk, ename] at enullifier
    exact enullifier.trans hnullifier.symm
  · have hsigned := (erk hsigner).2
    rw [cak] at hsigned
    exact hsigned.trans hrk.symm

def circuit (P : Params) : GeneralFormalCircuit.WithHint Fp Input unit where
  main := main P
  elaborated := elaborated P
  Spec := Spec P
  ProverAssumptions := HonestProver P
  soundness := soundness P
  completeness := completeness P

end NameVote
