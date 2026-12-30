import Orchard.Action.AddressIntegrity
import Orchard.Poseidon.Hash
import Orchard.Specs.Pallas

/-!
What a valid vote is. Definitions only: the three `_eq` lemmas just unfold a hash.

A vote with public values `root`, `pollId`, `nullifier`, `rk` is valid (`IsVote`) when hidden
`ak`, `nk` and a voter entry exist such that the address is mine, the entry is listed, the
nullifier is right and the signing key is mine.

An encrypted vote also has the round's key `eaPk` and one ciphertext for each option as public
values. It is valid (`IsEncryptedVote`) when it is a valid vote and hidden bits exist such that
each ciphertext encrypts its bit and at most one bit is set.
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

/-! ## The rules

Four say who may vote: the address is mine, the entry is listed, the nullifier is right and the
signing key is mine. -/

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

/-! Two say what a vote holds. A vote answers one proposal. It has one ciphertext for each option,
which encrypts a bit: set if the vote is for that option. -/

/-- The most options a proposal can have, as in vote-sdk (`MaxVoteOptions`). Every vote has this
many ciphertexts. The chain counts only the ones that are options of the proposal. -/
def maxOptions : ℕ := 8

/-- An ElGamal ciphertext, as in vote-sdk. -/
structure Ciphertext (F : Type) where
  c1 : Point F
  c2 : Point F
deriving ProvableStruct

/-- `c1 = [r] G` and `c2 = [bit] G + [r] eaPk`. -/
def encrypt (G eaPk : Point Fp) (bit : Bool) (r : Fq) : Ciphertext Fp where
  c1 := r.val • G
  c2 := (if bit then G else 0) + r.val • eaPk

/-- `ct` encrypts `bit` under `eaPk`, with randomness that is not zero. -/
def IsEncryption (P : Params) (eaPk : Point Fp) (bit : Bool) (ct : Ciphertext Fp) : Prop :=
  ∃ r : Fq, r ≠ 0 ∧ ct = encrypt P.spendAuthBase.point eaPk bit r

/-- At most one bit is set. A vote with none set skips the proposal. -/
def AtMostOne (bits : Vector Bool maxOptions) : Prop := bits.count true ≤ 1

/-- A valid vote whose ciphertexts encrypt bits, at most one of them set. -/
structure IsEncryptedVote (P : Params) (root pollId nf : Fp) (rk eaPk : Point Fp)
    (cts : Vector (Ciphertext Fp) maxOptions) (ak : Point Fp) (nk : Fp)
    (entry : VoterEntry Fp) (bits : Vector Bool maxOptions) : Prop where
  vote : IsVote P root pollId nf rk ak nk entry
  eaPk_onCurve : eaPk.OnCurve
  encrypted : ∀ i : Fin maxOptions, IsEncryption P eaPk bits[i] cts[i]
  at_most_one : AtMostOne bits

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

/-! ## The same ciphertexts as vote-sdk (`elgamal.EncryptWithRandomness`) -/

/-- Orchard's `SpendAuthG`, the `G` of vote-sdk's `elgamal.PallasGenerator`. -/
def Conformance.spendAuthG : Point Fp where
  x := 25027635063850382358429654596649554085117301901282348152423547104939793041763
  y := 12128007492603938773365931378340937928001494939630793217712875072231079427017

/-- `[13] G`. -/
def Conformance.eaPk : Point Fp where
  x := 13125154662414751793952363430763873491971265488213853913530071457856848011334
  y := 20379759608454483113004621774641797452591237994893735464147729841005005774720

#guard 13 • Conformance.spendAuthG = Conformance.eaPk
#guard (encrypt Conformance.spendAuthG Conformance.eaPk false 11).c1 =
  { x := 10106666402039864681136971992692644641479174971384049631325127358922952288788
    y := 20635774917633599995120395118692794079350064097859600914502904010326678134614 }
#guard (encrypt Conformance.spendAuthG Conformance.eaPk false 11).c2 =
  { x := 4794976344668310161592298042277973359990865415625148828855552548812455330584
    y := 27908123615116765832044524516103325588753598804065822774350139427277096179796 }
#guard (encrypt Conformance.spendAuthG Conformance.eaPk true 11).c2 =
  { x := 12477855241831474621560187362679321141458821114674885127914391956401884037690
    y := 9951966434613341643306446332163514389473459782951739765750369772308889900177 }

end NameVote
