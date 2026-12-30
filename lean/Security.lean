import Spec

/-!
What valid votes guarantee. Nothing here mentions the circuit.

Each result holds unless someone finds a `PoseidonCollision`, a `ZeroEntry` or a
`CommitIvkBreak`. Lean is not told these are impossible, only that breaking the vote takes one.

- `vote_is_listed`: a valid vote's number and address are an entry of the voter list.
- `same_entry_same_keys`: every vote for one entry is made with the same keys.
- `one_nullifier_per_entry`: one entry has one nullifier in a poll.
- `same_nullifier_same_number_and_poll`: different numbers or polls never share a nullifier.
- `ciphertext_hides_one_bit`: one ciphertext encrypts one bit only.
-/

namespace NameVote

open Orchard Orchard.Ecc Orchard.Action Orchard.Poseidon.Hash
open CompElliptic.Fields.Pasta (PALLAS_SCALAR_CARD PALLAS_BASE_CARD)
open Orchard.Specs.Sinsemilla (hashToPoint commitIvkChunks)

/-! ## Hashes: equal outputs mean equal inputs, or a collision -/

def PoseidonCollision : Prop :=
  ∃ (first second : (length : ℕ) × Vector Fp length),
    first ≠ second ∧ ConstantLength.value first.2 = ConstantLength.value second.2

theorem collision_or_eq {length : ℕ} {first second : Vector Fp length}
    (h : ConstantLength.value first = ConstantLength.value second) :
    PoseidonCollision ∨ first = second := by
  by_cases heq : first = second
  · exact Or.inr heq
  · exact Or.inl ⟨⟨length, first⟩, ⟨length, second⟩, by simpa using heq, h⟩

theorem VoterEntry.hash_inj {first second : VoterEntry Fp} (h : first.hash = second.hash) :
    PoseidonCollision ∨ first = second := by
  rw [VoterEntry.hash_eq, VoterEntry.hash_eq] at h
  refine (collision_or_eq h).imp_right fun hmsg => ?_
  have at_index (i : Fin 6) := congrArg (fun m : Vector Fp 6 => m[i]) hmsg
  have h1 := at_index 1
  have h2 := at_index 2
  have h3 := at_index 3
  have h4 := at_index 4
  have h5 := at_index 5
  simp only [VoterEntry.message, Fin.getElem_fin] at h1 h2 h3 h4 h5
  obtain ⟨n, ⟨gx, gy⟩, ⟨px, py⟩⟩ := first
  obtain ⟨n', ⟨gx', gy'⟩, ⟨px', py'⟩⟩ := second
  simp_all

theorem parent_inj {left right left' right' : Fp} (h : parent left right = parent left' right') :
    PoseidonCollision ∨ (left = left' ∧ right = right') := by
  rw [parent_eq, parent_eq] at h
  refine (collision_or_eq h).imp_right fun hmsg => ?_
  have h0 := congrArg (fun m : Vector Fp 2 => m[0]) hmsg
  have h1 := congrArg (fun m : Vector Fp 2 => m[1]) hmsg
  exact ⟨by simpa using h0, by simpa using h1⟩

theorem nullifier_inj {nk pollId number nk' pollId' number' : Fp}
    (h : nullifier nk pollId number = nullifier nk' pollId' number') :
    PoseidonCollision ∨ (nk = nk' ∧ pollId = pollId' ∧ number = number') := by
  rw [nullifier_eq, nullifier_eq] at h
  refine (collision_or_eq h).imp_right fun hmsg => ?_
  have h1 := congrArg (fun m : Vector Fp 4 => m[1]) hmsg
  have h2 := congrArg (fun m : Vector Fp 4 => m[2]) hmsg
  have h3 := congrArg (fun m : Vector Fp 4 => m[3]) hmsg
  exact ⟨by simpa [nullifierMessage] using h1, by simpa [nullifierMessage] using h2,
    by simpa [nullifierMessage] using h3⟩

/-! ## Only listed entries vote -/

theorem path_starts_at_a_leaf {Value : Type} (join : Value → Value → Value) {Collision : Prop}
    (join_inj : ∀ {a b c d}, join a b = join c d → Collision ∨ (a = c ∧ b = d))
    (depth : ℕ) (leaves : ℕ → Value) (start root : Value)
    (hroot : root = treeRoot join depth leaves) (h : PathTo join depth start root) :
    Collision ∨ ∃ index, leaves index = start := by
  induction depth generalizing leaves start with
  | zero => exact Or.inr ⟨0, (Eq.trans h hroot).symm⟩
  | succ depth ih =>
    obtain ⟨next, ⟨sibling, hstep⟩, hrest⟩ := h
    rcases ih _ next hroot hrest with hcollision | ⟨index, hnext⟩
    · exact Or.inl hcollision
    rcases hstep with hstep | hstep
    · exact (join_inj (hnext.trans hstep)).imp_right fun hboth => ⟨2 * index, hboth.1⟩
    · exact (join_inj (hnext.trans hstep)).imp_right fun hboth => ⟨2 * index + 1, hboth.2⟩

def ZeroEntry : Prop := ∃ entry : VoterEntry Fp, entry.hash = 0

theorem entry_is_listed (depth : ℕ) (voters : List (VoterEntry Fp)) (entry : VoterEntry Fp) (root : Fp)
    (hroot : root = treeRoot parent depth (voterLeaves voters))
    (h : PathTo parent depth entry.hash root) :
    PoseidonCollision ∨ ZeroEntry ∨ entry ∈ voters := by
  rcases path_starts_at_a_leaf parent parent_inj depth _ _ root hroot h with
    hcollision | ⟨index, hleaf⟩
  · exact Or.inl hcollision
  cases hvoter : voters[index]? with
  | none =>
    have hzero : voterLeaves voters index = 0 := by simp only [voterLeaves, hvoter, Option.map_none, Option.getD_none]
    exact Or.inr (Or.inl ⟨entry, hleaf.symm.trans hzero⟩)
  | some voter =>
    have hhash : voterLeaves voters index = voter.hash := by
      simp only [voterLeaves, hvoter, Option.map_some, Option.getD_some]
    refine (VoterEntry.hash_inj (hhash.symm.trans hleaf)).imp_right fun heq => Or.inr ?_
    exact heq ▸ List.mem_of_getElem? hvoter

/-! ## Only the owner votes -/

theorem scalars_eq_of_nsmul_eq {base : Point Fp} (hbase : base.OnCurve) {m n : ℕ}
    (hm : m < PALLAS_SCALAR_CARD) (hn : n < PALLAS_SCALAR_CARD) (h : m • base = n • base) :
    m = n := by
  have hvalid : base.Valid := .inl hbase
  rw [Point.ext_toSW_iff (Point.valid_nsmul hvalid m) (Point.valid_nsmul hvalid n),
    Point.toSW_nsmul hvalid, Point.toSW_nsmul hvalid, nsmul_eq_nsmul_iff_modEq,
    Point.addOrderOf_eq] at h
  · exact Nat.ModEq.eq_of_lt_of_lt h hm hn
  · intro hzero
    rw [← Point.toSW_zero, ← Point.ext_toSW_iff] at hzero
    rw [hzero] at hbase
    exact Point.not_onCurve_zero hbase

theorem base_field_fits_in_scalar_field : PALLAS_BASE_CARD < PALLAS_SCALAR_CARD := by decide

/-- Each address belongs to one incoming viewing key. -/
theorem viewing_key_eq_of_same_address {base : Point Fp} (hbase : base.OnCurve) {ivk ivk' : Fp}
    (h : ivk.val • base = ivk'.val • base) : ivk = ivk' := by
  have fits (key : Fp) : key.val < PALLAS_SCALAR_CARD :=
    (ZMod.val_lt key).trans base_field_fits_in_scalar_field
  exact ZMod.val_injective _ (scalars_eq_of_nsmul_eq hbase (fits ivk) (fits ivk') h)

def IsCommitIvk (P : Params) (ak nk ivk : Fp) : Prop :=
  ∃ rivk : Fq, ∀ B : Point Fp,
    hashToPoint P.commitIvkGenerators.S P.commitIvkStart (commitIvkChunks ak.val nk.val) = some B →
      ivk = (B + rivk • P.commitIvkBlindingBase).x

/-- Two different keys with one incoming viewing key. Finding this breaks Orchard too.
A Sinsemilla hash with no result counts, because then every `ivk` fits. -/
def CommitIvkBreak (P : Params) : Prop :=
  ∃ ak nk ak' nk' ivk,
    (ak ≠ ak' ∨ nk ≠ nk') ∧ IsCommitIvk P ak nk ivk ∧ IsCommitIvk P ak' nk' ivk

/-- Two votes with the same voter entry were made with the same keys. So nobody but the
address's owner can vote with it: `-ak` has the secret `-ask`. -/
theorem same_entry_same_keys (P : Params) {root root' pollId pollId' nf nf' : Fp}
    {rk rk' ak ak' : Point Fp} {nk nk' : Fp} {entry : VoterEntry Fp}
    (first : IsVote P root pollId nf rk ak nk entry)
    (second : IsVote P root' pollId' nf' rk' ak' nk' entry) :
    CommitIvkBreak P ∨ ((ak = ak' ∨ ak = -ak') ∧ nk = nk') := by
  obtain ⟨ivk, hcommit, haddress⟩ := first.address_is_mine
  obtain ⟨ivk', hcommit', haddress'⟩ := second.address_is_mine
  have hivk : ivk = ivk' :=
    viewing_key_eq_of_same_address first.base_onCurve (haddress.symm.trans haddress')
  by_cases hkeys : ak.x = ak'.x ∧ nk = nk'
  · exact Or.inr
      ⟨Point.eq_or_eq_neg_of_x_eq first.ak_onCurve second.ak_onCurve hkeys.1, hkeys.2⟩
  · exact Or.inl ⟨ak.x, nk, ak'.x, nk', ivk, not_and_or.mp hkeys, hcommit, hivk ▸ hcommit'⟩

/-! ## One vote per entry -/

def SecurityBreak (P : Params) : Prop := PoseidonCollision ∨ ZeroEntry ∨ CommitIvkBreak P

/-- A valid vote's number and address are an entry of the poll's voter list. -/
theorem vote_is_listed (P : Params) {voters : List (VoterEntry Fp)} {root pollId nf : Fp}
    {rk ak : Point Fp} {nk : Fp} {entry : VoterEntry Fp} (hlist : IsVoterList voters root)
    (vote : IsVote P root pollId nf rk ak nk entry) : SecurityBreak P ∨ entry ∈ voters := by
  rcases entry_is_listed 20 voters entry root hlist.root_eq vote.entry_is_listed with
    hbreak | hbreak | hlisted
  · exact Or.inl (Or.inl hbreak)
  · exact Or.inl (Or.inr (Or.inl hbreak))
  · exact Or.inr hlisted

/-- One entry, one poll, one nullifier. -/
theorem one_nullifier_per_entry (P : Params) {voters : List (VoterEntry Fp)}
    {root pollId nf nf' : Fp} {rk rk' ak ak' : Point Fp} {nk nk' : Fp}
    {entry entry' : VoterEntry Fp} (hlist : IsVoterList voters root)
    (first : IsVote P root pollId nf rk ak nk entry)
    (second : IsVote P root pollId nf' rk' ak' nk' entry')
    (hnumber : entry.number = entry'.number) : SecurityBreak P ∨ nf = nf' := by
  rcases vote_is_listed P hlist first with hbreak | hlisted
  · exact Or.inl hbreak
  rcases vote_is_listed P hlist second with hbreak | hlisted'
  · exact Or.inl hbreak
  obtain rfl : entry = entry' :=
    List.inj_on_of_nodup_map hlist.numbers_once hlisted hlisted' hnumber
  rcases same_entry_same_keys P first second with hbreak | hkeys
  · exact Or.inl (Or.inr (Or.inr hbreak))
  · exact Or.inr (by rw [first.nullifier_is_right, second.nullifier_is_right, hkeys.2])

/-- Votes for different numbers, or in different polls, never share a nullifier. -/
theorem same_nullifier_same_number_and_poll (P : Params) {root root' pollId pollId' nf : Fp}
    {rk rk' ak ak' : Point Fp} {nk nk' : Fp} {entry entry' : VoterEntry Fp}
    (first : IsVote P root pollId nf rk ak nk entry)
    (second : IsVote P root' pollId' nf rk' ak' nk' entry') :
    PoseidonCollision ∨ (pollId = pollId' ∧ entry.number = entry'.number) :=
  (nullifier_inj (first.nullifier_is_right.symm.trans second.nullifier_is_right)).imp_right
    fun h => ⟨h.2.1, h.2.2⟩

/-! ## One ciphertext, one bit -/

/-- A ciphertext encrypts one bit only, so it adds 0 or 1 to its option's total and nobody can
later read it the other way. This needs no assumption about hashes. -/
theorem ciphertext_hides_one_bit (P : Params) {eaPk : Point Fp} (hkey : eaPk.OnCurve)
    {bit bit' : Bool} {ct : Ciphertext Fp} (first : IsEncryption P eaPk bit ct)
    (second : IsEncryption P eaPk bit' ct) : bit = bit' := by
  obtain ⟨r, -, rfl⟩ := first
  obtain ⟨r', -, heq⟩ := second
  have hG := P.spendAuthBase.onCurve
  have hr : r.val = r'.val :=
    scalars_eq_of_nsmul_eq hG (ZMod.val_lt r) (ZMod.val_lt r') (congrArg Ciphertext.c1 heq)
  have hc2 := congrArg Ciphertext.c2 heq
  simp only [encrypt] at hc2
  rw [← hr] at hc2
  have hmask : (r.val • eaPk).Valid := Point.valid_nsmul (.inl hkey) _
  have hbit (b : Bool) : (if b then P.spendAuthBase.point else (0 : Point Fp)).Valid := by
    cases b
    · exact Point.valid_zero
    · exact .inl hG
  have hsum := (Point.ext_toSW_iff (Point.valid_add (hbit bit) hmask)
    (Point.valid_add (hbit bit') hmask)).mp hc2
  rw [Point.toSW_add (hbit bit) hmask, Point.toSW_add (hbit bit') hmask] at hsum
  have hsame := (Point.ext_toSW_iff (hbit bit) (hbit bit')).mpr (add_right_cancel hsum)
  have hne := Point.ne_zero_of_onCurve hG
  cases bit <;> cases bit' <;> simp_all

end NameVote
