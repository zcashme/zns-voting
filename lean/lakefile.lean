import Lake
open Lake DSL

package NameVote where
  leanOptions := #[
    ⟨`pp.unicode.fun, true⟩,
    ⟨`autoImplicit, false⟩,
    ⟨`relaxedAutoImplicit, false⟩]

@[default_target]
lean_lib NameVote where
  roots := #[`Spec, `Circuit, `Security, `VoterList]

-- zkSecurity's machine-checked model of the Zcash Orchard gadgets.
require CleanOrchard from git "https://github.com/zksecurity/clean-orchard.git"@"b5b93ee42a2b97ec2b997a4924c87c755663c5e8"
