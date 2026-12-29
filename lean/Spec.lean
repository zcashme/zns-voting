import Orchard.Action.AddressIntegrity
import Orchard.Poseidon.Hash
import Orchard.Specs.Pallas

/-!
What a valid vote is. Definitions only: the three `_eq` lemmas just unfold a hash.

A vote with public values `root`, `pollId`, `nullifier`, `rk` is valid (`IsVote`) when hidden
`ak`, `nk` and a voter entry exist such that the address is mine, the entry is listed, the
nullifier is right and the signing key is mine.
-/

namespace NameVote

open Orchard Orchard.Ecc Orchard.Action Orchard.Poseidon.Hash
open Orchard.Specs.Sinsemilla (Generators)

/-! ## Hashes -/

def voterEntryLabel : Fp := 0x664c5f65746f565f656d614e5f534e5a

def nullifierLabel : Fp := 0x664e5f65746f565f656d614e5f534e5a

structure VoterEntry (F : Type) where
  number : F
  diversifiedBase : Point F
  transmissionKey : Point F
deriving ProvableStruct

def VoterEntry.message (entry : VoterEntry Fp) : Vector Fp 6 :=
  #v[voterEntryLabel, entry.number, entry.diversifiedBase.x, entry.diversifiedBase.y,
    entry.transmissionKey.x, entry.transmissionKey.y]

def VoterEntry.hash (entry : VoterEntry Fp) : Fp := ConstantLength.value entry.message

def parent (left right : Fp) : Fp := ConstantLength.value #v[left, right]

def nullifierMessage (nk pollId number : Fp) : Vector Fp 4 := #v[nullifierLabel, nk, pollId, number]

def nullifier (nk pollId number : Fp) : Fp := ConstantLength.value (nullifierMessage nk pollId number)

theorem VoterEntry.hash_eq (entry : VoterEntry Fp) :
    entry.hash = ConstantLength.value entry.message := rfl

theorem parent_eq (left right : Fp) : parent left right = ConstantLength.value #v[left, right] :=
  rfl

theorem nullifier_eq (nk pollId number : Fp) :
    nullifier nk pollId number = ConstantLength.value (nullifierMessage nk pollId number) := rfl

attribute [irreducible] VoterEntry.hash parent nullifier

/-! ## The voter tree -/

section AnyHash

variable {Value : Type} (join : Value → Value → Value)

def treeRoot : (depth : ℕ) → (leaves : ℕ → Value) → Value
  | 0, leaves => leaves 0
  | depth + 1, leaves =>
    treeRoot depth fun index => join (leaves (2 * index)) (leaves (2 * index + 1))

def IsStep (current next : Value) : Prop :=
  ∃ sibling, next = join current sibling ∨ next = join sibling current

def PathTo : (depth : ℕ) → (start root : Value) → Prop
  | 0, start, root => start = root
  | depth + 1, start, root => ∃ next, IsStep join start next ∧ PathTo depth next root

end AnyHash

def voterLeaves (voters : List (VoterEntry Fp)) (index : ℕ) : Fp :=
  (voters[index]?.map VoterEntry.hash).getD 0

/-- The poll's list has each number once, and `root` is its root. The number is the entry's place in
the list, so the `voter-list` crate cannot repeat one. -/
structure IsVoterList (voters : List (VoterEntry Fp)) (root : Fp) : Prop where
  numbers_once : (voters.map (·.number)).Nodup
  root_eq : root = treeRoot parent 20 (voterLeaves voters)

/-! ## The four rules -/

structure Params where
  commitIvkGenerators : Generators
  commitIvkStart : Point Fp
  commitIvkStart_onCurve : commitIvkStart.OnCurve
  commitIvkBlindingBase : MulFixed.FixedBase
  spendAuthBase : MulFixed.FixedBase

def AddressIsMine (P : Params) (ak : Point Fp) (nk : Fp) (entry : VoterEntry Fp) : Prop :=
  AddressIntegrity.Spec P.commitIvkGenerators P.commitIvkStart P.commitIvkBlindingBase
    ak.x nk entry.diversifiedBase entry.transmissionKey

def EntryIsListed (entry : VoterEntry Fp) (root : Fp) : Prop := PathTo parent 20 entry.hash root

def SigningKeyIsMine (P : Params) (ak rk : Point Fp) : Prop :=
  ∃ alpha : Fq, rk = alpha • P.spendAuthBase + ak

structure IsVote (P : Params) (root pollId nf : Fp) (rk ak : Point Fp) (nk : Fp)
    (entry : VoterEntry Fp) : Prop where
  ak_onCurve : ak.OnCurve
  base_onCurve : entry.diversifiedBase.OnCurve
  transmissionKey_onCurve : entry.transmissionKey.OnCurve
  address_is_mine : AddressIsMine P ak nk entry
  entry_is_listed : EntryIsListed entry root
  nullifier_is_right : nf = nullifier nk pollId entry.number
  signing_key_is_mine : SigningKeyIsMine P ak rk

/-! ## The same numbers as the Rust (`tests/frozen/hashes.txt`) -/

def Conformance.alicesEntry : VoterEntry Fp where
  number := 5
  diversifiedBase :=
    { x := 15377508183678168539400438112042275664365169822152234251074096696272887294372
      y := 8359890709780433326849556195739054489534479213962992547876080013243177363739 }
  transmissionKey :=
    { x := 28425784773762104934827234655260701510198537548529174121880909263201205344718
      y := 14345017374921301824949596692967214819110805202041347367597045265047261959577 }

def Conformance.alicesNk : Fp :=
  4869936333082900342832628873405354723702310913181756301659103683697135012238

#guard parent 1 2 =
  24123908145095057026791623326467558304806014471451005010637196320467268264780
#guard parent 0 0 =
  1618998601779323952952423686159567693708961901481965191036859758705651569018
#guard Conformance.alicesEntry.hash =
  10635095240861051808362939362347369590718140412356500776235591810208770326081
#guard nullifier Conformance.alicesNk 9 5 =
  18566779814201952248699851694602268129876713705216391285555179181391886409123

def Conformance.labelToNat (label : String) : ℕ :=
  label.toUTF8.toList.foldr (fun byte rest => byte.toNat + 256 * rest) 0

#guard voterEntryLabel.val = Conformance.labelToNat "ZNS_Name_Vote_Lf"
#guard nullifierLabel.val = Conformance.labelToNat "ZNS_Name_Vote_Nf"

end NameVote
