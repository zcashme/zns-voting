import NameVote.Spec

/-!
The `voter-list` crate builds the root the spec defines.

The spec's tree has a million slots. The crate hashes only the filled ones and uses one saved
hash for each empty subtree. `builtRoot` is the crate's way, `builtRoot_eq_treeRoot` says it gives
the spec's root, and the numbers at the end are a real list from the Rust.
-/

namespace NameVote

open Orchard

def emptySubtree : ℕ → Fp
  | 0 => 0
  | level + 1 => parent (emptySubtree level) (emptySubtree level)

/-- The filled slots one level up. A slot with no right neighbour pairs with an empty subtree. -/
def parentsOf (level : ℕ) : List Fp → List Fp
  | left :: right :: rest => parent left right :: parentsOf level rest
  | [left] => [parent left (emptySubtree level)]
  | [] => []

def slot (level : ℕ) (filled : List Fp) (index : ℕ) : Fp :=
  filled[index]?.getD (emptySubtree level)

def rootFrom : (levelsAbove level : ℕ) → List Fp → Fp
  | 0, level, filled => slot level filled 0
  | levelsAbove + 1, level, filled => rootFrom levelsAbove (level + 1) (parentsOf level filled)

def builtRoot (voters : List (VoterEntry Fp)) : Fp := rootFrom 20 0 (voters.map VoterEntry.hash)

theorem slot_parentsOf (level : ℕ) : ∀ (filled : List Fp) (index : ℕ),
    slot (level + 1) (parentsOf level filled) index =
      parent (slot level filled (2 * index)) (slot level filled (2 * index + 1))
  | [], index => by simp [slot, parentsOf, emptySubtree]
  | [left], index => by
    cases index with
    | zero => simp [slot, parentsOf]
    | succ index => simp [slot, parentsOf, emptySubtree, Nat.mul_add]
  | left :: right :: rest, index => by
    cases index with
    | zero => simp [slot, parentsOf]
    | succ index =>
      have ih := slot_parentsOf level rest index
      simp only [slot, parentsOf, Nat.mul_add, Nat.mul_one, List.getElem?_cons_succ] at ih ⊢
      exact ih

theorem treeRoot_slot (levelsAbove : ℕ) : ∀ (level : ℕ) (filled : List Fp),
    treeRoot parent levelsAbove (slot level filled) = rootFrom levelsAbove level filled := by
  induction levelsAbove with
  | zero => intro level filled; rfl
  | succ levelsAbove ih =>
    intro level filled
    rw [rootFrom, ← ih (level + 1) (parentsOf level filled), treeRoot]
    congr 1
    funext index
    exact (slot_parentsOf level filled index).symm

theorem voterLeaves_eq_slot (voters : List (VoterEntry Fp)) :
    voterLeaves voters = slot 0 (voters.map VoterEntry.hash) := by
  funext index
  simp [voterLeaves, slot, emptySubtree]

/-- The root the crate builds is the root of the spec's tree. -/
theorem builtRoot_eq_treeRoot (voters : List (VoterEntry Fp)) :
    treeRoot parent 20 (voterLeaves voters) = builtRoot voters := by
  rw [voterLeaves_eq_slot]
  exact treeRoot_slot 20 0 _

-- BEGIN numbers from the Rust: `cargo test -p zns-voter-list --test lean_conformance`
def Conformance.fiveVoters : List (VoterEntry Fp) := [
  { name := 27298412151772405933142416767694360524725525133848677737336574302843456258429
    diversifiedBase := { x := 21108217303223323465178191427136657849649230636341863696729227335845378266564, y := 12492680660681348347872529573223580308609452895681787256352262057769250726702 }
    transmissionKey := { x := 20131536714210763491345954143391608505787544810724027402377670278482626046016, y := 2383325674239480313895625987345816861351134611695323763792377675830927676642 } },
  { name := 14184530828368113935830476258818138122564387505709852919541871614266613458319
    diversifiedBase := { x := 21108217303223323465178191427136657849649230636341863696729227335845378266564, y := 12492680660681348347872529573223580308609452895681787256352262057769250726702 }
    transmissionKey := { x := 20131536714210763491345954143391608505787544810724027402377670278482626046016, y := 2383325674239480313895625987345816861351134611695323763792377675830927676642 } },
  { name := 21078534410438005086066362554925918452943821579426851590013561183263506666425
    diversifiedBase := { x := 21226231354995101780096640067015317115747590993873876542614369536500608736705, y := 19561737034797313546934534235859239337072087062189657474095315899264636103548 }
    transmissionKey := { x := 18430240299640443521005825195869056749012282807804408157935085849546260932271, y := 25513629607705401852460283472579456268574921561195386679037135594975466418450 } },
  { name := 19415127535672490203337853112420187259817674994021950560532781110619803816371
    diversifiedBase := { x := 9213822910963281184547138226827736246413478153520811524845478177221209431934, y := 25156901638119337845588466120176134289819730181083876464379474833592652846733 }
    transmissionKey := { x := 13647375887853834903065028387417983629605982111353058735432376813431936309455, y := 18083298458940689738467514269728184522604891453505083859352718099170490117189 } },
  { name := 2305523135566699363337453401049375410113916464282943294625341201544841219399
    diversifiedBase := { x := 21226231354995101780096640067015317115747590993873876542614369536500608736705, y := 19561737034797313546934534235859239337072087062189657474095315899264636103548 }
    transmissionKey := { x := 18430240299640443521005825195869056749012282807804408157935085849546260932271, y := 25513629607705401852460283472579456268574921561195386679037135594975466418450 } }]

#guard builtRoot Conformance.fiveVoters =
  18153747664642076407309908582872690580143719064104387798925463468817645316884
#guard builtRoot (Conformance.fiveVoters.take 1) =
  17637611474519674693887504365395829456693776835301474128868191232754863380753
#guard builtRoot [] =
  20451382846857616552087890082374105072346444474915355926859151216044320505903
-- END numbers from the Rust

end NameVote
