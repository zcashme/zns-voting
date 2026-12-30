#!/usr/bin/env python3
"""Removes one rule or wire of the circuit at a time.

    python3 circuit/tests/mutations/circuit.py [name ...]
"""
import pathlib, sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests" / "mutations"))
from runner import cargo_test, run, tests

CIRCUIT = "src/name_vote/circuit.rs"
CONFIG = "src/name_vote/circuit_config.rs"
SHARED = "src/name_vote/shared_values.rs"
STATEMENT = "src/name_vote/statement.rs"
ADDRESS = "src/name_vote/checks/address_is_mine.rs"
LISTED = "src/name_vote/checks/entry_is_listed.rs"
NULLIFIER = "src/name_vote/checks/nullifier_is_right.rs"
SIGNING = "src/name_vote/checks/signing_key_is_mine.rs"
ENCRYPTED = "src/name_vote/checks/bits_are_encrypted.rs"
ONE_BIT = "src/name_vote/checks/at_most_one_bit.rs"

SECTIONS = {ADDRESS: "address is mine", LISTED: "voter entry", NULLIFIER: "nullifier", SIGNING: "randomized key"}
START = ") -> Result<"
UNWIRED_HELPERS = """
pub(super) fn unwired_field(
    config: &NameVoteConfig,
    layouter: impl Layouter<pallas::Base>,
    cell: &FieldCell,
) -> Result<FieldCell, plonk::Error> {
    assign_free_advice(layouter, config.advice[0], cell.value().copied())
}

pub(super) fn unwired_point(
    config: &NameVoteConfig,
    layouter: impl Layouter<pallas::Base>,
    point: &PointCells,
) -> Result<PointCells, plonk::Error> {
    NonIdentityPoint::new(config.ecc_chip(), layouter, point.inner().point())
}
"""


def unwired(file, field, use, replacement="unwired", kind="field"):
    """Gives one check its own copy of a shared value, holding the same number but not wired to it."""
    body = pathlib.Path(__file__).resolve().parents[2].joinpath(file).read_text()
    function = body[: body.index(use)].rindex("pub(in crate::name_vote) fn")
    signature = body[function : body.index("{\n", function) + 2]
    line = (f'    let unwired = crate::name_vote::shared_values::unwired_{kind}(\n'
            f'        config, layouter.namespace(|| "unwired"), &shared.{field},\n    )?;\n')
    mutable = signature.replace("    layouter: impl", "    mut layouter: impl")
    return [(SHARED, "\npub(super) fn coordinate_cells", UNWIRED_HELPERS + "\npub(super) fn coordinate_cells"),
            (file, use, replacement),
            (file, signature, mutable + line)]


def free_label(label, column, constant):
    fixed = f'''region.assign_advice_from_constant(
                        || "{label}",
                        config.advice[{column}],
                        0,
                        label_to_field({constant}),
                    )?'''
    free = f'''region.assign_advice(
                        || "{label}",
                        config.advice[{column}],
                        0,
                        || crate::backend::halo2_proofs::circuit::Value::known(label_to_field({constant})),
                    )?'''
    return [(SHARED, fixed, free)]


def not_public(row, value):
    line = f"            ({value}, public_input_row::{row}),\n"
    return [(CIRCUIT, line, ""), (CIRCUIT, "        Ok(())\n", f"        let _ = ({value}, public_input_row::{row});\n        Ok(())\n")]


UNWIRED_R = '''        let unwired = assign_free_advice(
            layouter.namespace(|| "unwired"),
            config.advice[0],
            r.value().copied(),
        )?;
        let c1 = generator
            .clone()
            .mul(layouter.namespace(|| format!("[r {index}] G")), unwired)?;'''

POLL = '''region.assign_advice_from_instance(
                        || "poll ID",
                        config.public_inputs,
                        public_input_row::POLL_ID,
                        config.advice[2],
                        0,
                    )?'''

CHANGES = {
    "address is not compared": [(ADDRESS,
        'derived_transmission_key\n        .constrain_equal(layouter.namespace(|| "pk_d"), &shared.transmission_key)',
        "let _ = derived_transmission_key;\n    Ok(())")],
    "root is not public": not_public("VOTER_LIST_ROOT", "voter_list_root"),
    "nullifier is not public": not_public("NULLIFIER", "nullifier"),
    "rk.x is not public": not_public("RANDOMIZED_KEY_X", "randomized_key_x"),
    "rk.y is not public": not_public("RANDOMIZED_KEY_Y", "randomized_key_y"),
    "poll ID is not the public one": [(SHARED, POLL, '''{
                        let public = region.instance_value(config.public_inputs, public_input_row::POLL_ID)?;
                        region.assign_advice(|| "poll ID", config.advice[2], 0, || public)?
                    }''')],
    "voter entry label is free": free_label("voter entry label", 0, "VOTER_ENTRY_LABEL"),
    "nullifier label is free": free_label("nullifier label", 1, "NULLIFIER_LABEL"),
    "ak: address has its own": unwired(ADDRESS, "spend_validating_key",
        "shared.spend_validating_key.extract_p()", "unwired.extract_p()", "point"),
    "ak: signing key has its own": unwired(SIGNING, "spend_validating_key",
        "&shared.spend_validating_key", "&unwired", "point"),
    "nk: address has its own": unwired(ADDRESS, "nullifier_deriving_key", "shared.nullifier_deriving_key.clone()"),
    "nk: nullifier has its own": unwired(NULLIFIER, "nullifier_deriving_key", "shared.nullifier_deriving_key.clone()"),
    "entry number: entry has its own": unwired(LISTED, "entry_number", "shared.entry_number.clone()"),
    "entry number: nullifier has its own": unwired(NULLIFIER, "entry_number", "shared.entry_number.clone()"),
    "poll ID: nullifier has its own": unwired(NULLIFIER, "public_poll_id", "shared.public_poll_id.clone()"),
    "g_d: address has its own": unwired(ADDRESS, "diversified_base",
        "shared\n        .diversified_base\n", "unwired\n", "point"),
    "g_d: entry has its own": unwired(LISTED, "diversified_base", "&shared.diversified_base", "&unwired", "point"),
    "pk_d: address has its own": unwired(ADDRESS, "transmission_key", "&shared.transmission_key", "&unwired", "point"),
    "pk_d: entry has its own": unwired(LISTED, "transmission_key", "&shared.transmission_key", "&unwired", "point"),
    "pk_d.y: entry has its own": unwired(LISTED, "transmission_key", "coordinate_cells(&shared.transmission_key)",
        "[shared.transmission_key.inner().x(), unwired.inner().y()]", "point"),
    "tree does not start at the entry": [
        (SHARED, "\npub(super) fn coordinate_cells", UNWIRED_HELPERS + "\npub(super) fn coordinate_cells"),
        (LISTED, "    let mut running_hash = voter_entry;\n", '''    let mut running_hash = crate::name_vote::shared_values::unwired_field(
        config, layouter.namespace(|| "unwired"), &voter_entry,
    )?;
''')],
    "tree levels are not joined": [
        (SHARED, "\npub(super) fn coordinate_cells", UNWIRED_HELPERS + "\npub(super) fn coordinate_cells"),
        (LISTED, "        running_hash = poseidon_hash(", "        let joined = poseidon_hash("),
        (LISTED, "            [left, right],\n        )?;\n", '''            [left, right],
        )?;
        running_hash = crate::name_vote::shared_values::unwired_field(
            config, layouter.namespace(|| "unwired"), &joined,
        )?;
''')],
    "identity signing key is allowed": [(STATEMENT, "if key.is_identity() {", "if false {")],
    "r can be zero": [(ENCRYPTED, """        config.nonzero.constrain_nonzero(
            layouter.namespace(|| format!("r {index} is not zero")),
            "El Gamal randomness != 0",
            &r,
        )?;
""", "")],
    "a bit can be any number": [(ENCRYPTED, """        config.range_check.copy_short_check(
            layouter.namespace(|| format!("bit {index} is 0 or 1")),
            bit.clone(),
            1,
        )?;
""", "")],
    "the bits can add up to anything": [(ONE_BIT, """    config
        .range_check
        .copy_short_check(layouter.namespace(|| "the sum is 0 or 1"), sum, 1)""", "    let _ = sum;\n    Ok(())")],
    "only the first bit is added": [(ONE_BIT, "    for (step, bit) in rest.iter().enumerate() {",
                                     "    for (step, bit) in rest.iter().take(0).enumerate() {")],
    "c2 leaves the bit out": [(ENCRYPTED, "            c2.inner().x(),\n            c2.inner().y(),",
                               "            mask.inner().x(),\n            mask.inner().y(),")],
    "ea_pk.x is not public": not_public("EA_PK_X", "shared.ea_pk.inner().x()"),
    "ea_pk.y is not public": not_public("EA_PK_Y", "shared.ea_pk.inner().y()"),
    "ciphertexts are not public": [(CIRCUIT,
        "                layouter.constrain_instance(calculated.cell(), config.public_inputs, row)?;\n            }\n        }\n",
        "                let _ = (calculated, row);\n            }\n        }\n")],
    "r: c1 has its own": [(ENCRYPTED, '''        let c1 = generator
            .clone()
            .mul(layouter.namespace(|| format!("[r {index}] G")), r.clone())?;''', UNWIRED_R)],
    "bit: the encrypted one is not the checked one": [(ENCRYPTED, """        let bit_point = generator.clone().mul(
            layouter.namespace(|| format!("[bit {index}] G")),
            bit.clone(),
        )?;""", """        let unwired = assign_free_advice(
            layouter.namespace(|| "unwired"),
            config.advice[0],
            bit.value().copied(),
        )?;
        let bit_point = generator
            .clone()
            .mul(layouter.namespace(|| format!("[bit {index}] G")), unwired)?;""")],
    "bits: the added ones are not the encrypted ones": [(ONE_BIT, """        sum = config.add_chip().add(
            layouter.namespace(|| format!("add bit {}", step + 1)),
            &sum,
            bit,
        )?;""", """        let unwired = crate::backend::composition::assign_free_advice(
            layouter.namespace(|| "unwired"),
            config.advice[0],
            bit.value().copied(),
        )?;
        sum = config.add_chip().add(
            layouter.namespace(|| format!("add bit {}", step + 1)),
            &sum,
            &unwired,
        )?;""")],
    "ea_pk: the ciphertexts have their own": unwired(ENCRYPTED, "ea_pk", "shared\n            .ea_pk\n", "unwired\n", "point"),
}
ONLY_THE_FROZEN_KEY_SEES = {
    "old unsafe multiplication": [(CONFIG, "CircuitVersion::AnchoredBase", "CircuitVersion::InsecureUnanchoredBase")],
}

FROZEN_KEY = [tests("frozen_circuit")]
run(
    "circuit",
    CHANGES | ONLY_THE_FROZEN_KEY_SEES,
    [tests("cheating_provers", "proof_encoding"), tests("missing_wires")],
    stages_for={name: FROZEN_KEY for name in ONLY_THE_FROZEN_KEY_SEES},
)
