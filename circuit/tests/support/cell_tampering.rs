use std::{any::Any, cell::RefCell, collections::HashMap};

use zns_voting_circuit::backend::halo2_proofs::{
    circuit::{floor_planner, Layouter, Value},
    dev::{MockProver, VerifyFailure},
    plonk::{
        self, Advice, Assigned, Assignment, Circuit, Column, ConstraintSystem, Fixed, FloorPlanner,
        Instance, Selector,
    },
};
use zns_voting_circuit::backend::pasta_curves::{group::ff::Field, pallas};
use zns_voting_circuit::name_vote::{
    NameVoteCircuit, NameVoteConfig, CIRCUIT_SIZE_LOG2, PUBLIC_INPUT_COUNT,
};

type CellPosition = (Column<Advice>, usize);

#[derive(Clone, Debug)]
pub struct RecordedCell {
    pub position: CellPosition,
    pub value: pallas::Base,
    pub section: String,
    pub region: usize,
    pub description: String,
}

#[derive(Default)]
struct Interception {
    replacements: HashMap<CellPosition, pallas::Base>,
    recorded: Vec<RecordedCell>,
}

thread_local! {
    static INTERCEPTION: RefCell<Interception> = RefCell::default();
}

pub fn record_cells(
    circuit: &NameVoteCircuit,
    public_inputs: [pallas::Base; PUBLIC_INPUT_COUNT],
) -> Vec<RecordedCell> {
    INTERCEPTION.set(Interception::default());
    run(circuit, public_inputs);
    INTERCEPTION.take().recorded
}

pub fn accepts_with_replacements(
    circuit: &NameVoteCircuit,
    public_inputs: [pallas::Base; PUBLIC_INPUT_COUNT],
    replacements: HashMap<CellPosition, pallas::Base>,
) -> bool {
    verify_with_replacements(circuit, public_inputs, replacements).is_ok()
}

pub fn broken_rules_with_replacements(
    circuit: &NameVoteCircuit,
    public_inputs: [pallas::Base; PUBLIC_INPUT_COUNT],
    replacements: HashMap<CellPosition, pallas::Base>,
) -> Vec<String> {
    let failures = verify_with_replacements(circuit, public_inputs, replacements)
        .err()
        .unwrap_or_default();
    failures.iter().map(ToString::to_string).collect()
}

fn verify_with_replacements(
    circuit: &NameVoteCircuit,
    public_inputs: [pallas::Base; PUBLIC_INPUT_COUNT],
    replacements: HashMap<CellPosition, pallas::Base>,
) -> Result<(), Vec<VerifyFailure>> {
    INTERCEPTION.set(Interception {
        replacements,
        recorded: Vec::new(),
    });
    let result = run(circuit, public_inputs).verify();
    INTERCEPTION.take();
    result
}

fn run(
    circuit: &NameVoteCircuit,
    public_inputs: [pallas::Base; PUBLIC_INPUT_COUNT],
) -> MockProver<pallas::Base> {
    let circuit = InterceptedCircuit(circuit.clone());
    MockProver::run(CIRCUIT_SIZE_LOG2, &circuit, vec![public_inputs.to_vec()]).unwrap()
}

struct InterceptedCircuit(NameVoteCircuit);

impl Circuit<pallas::Base> for InterceptedCircuit {
    type Config = NameVoteConfig;
    type FloorPlanner = InterceptingFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self(self.0.without_witnesses())
    }

    fn configure(meta: &mut ConstraintSystem<pallas::Base>) -> NameVoteConfig {
        NameVoteCircuit::configure(meta)
    }

    fn synthesize(
        &self,
        config: NameVoteConfig,
        layouter: impl Layouter<pallas::Base>,
    ) -> Result<(), plonk::Error> {
        self.0.synthesize(config, layouter)
    }
}

struct InterceptingFloorPlanner;

impl FloorPlanner for InterceptingFloorPlanner {
    fn synthesize<F: Field, CS: Assignment<F>, C: Circuit<F>>(
        assignment: &mut CS,
        circuit: &C,
        config: C::Config,
        constants: Vec<Column<Fixed>>,
    ) -> Result<(), plonk::Error> {
        let mut intercepting = InterceptingAssignment {
            inner: assignment,
            namespaces: Vec::new(),
            region_name: String::new(),
            region_count: 0,
        };
        floor_planner::V1::synthesize(&mut intercepting, circuit, config, constants)
    }
}

struct InterceptingAssignment<'a, CS> {
    inner: &'a mut CS,
    namespaces: Vec<String>,
    region_name: String,
    region_count: usize,
}

fn to_pallas<F: Field>(value: F) -> pallas::Base {
    *(&value as &dyn Any).downcast_ref().unwrap()
}

fn from_pallas<F: Field>(value: pallas::Base) -> F {
    *(&value as &dyn Any).downcast_ref().unwrap()
}

impl<F: Field, CS: Assignment<F>> Assignment<F> for InterceptingAssignment<'_, CS> {
    fn assign_advice<V, VR, A, AR>(
        &mut self,
        annotation: A,
        column: Column<Advice>,
        row: usize,
        to: V,
    ) -> Result<(), plonk::Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let annotation: String = annotation().into();
        let section = self.namespaces.first().unwrap_or(&self.region_name).clone();
        let description = format!(
            "{} / {} / {annotation}",
            self.namespaces.join(" / "),
            self.region_name
        );
        let region = self.region_count;
        let value = to().map(|assigned| {
            let honest_value = to_pallas(assigned.into().evaluate());
            INTERCEPTION.with_borrow_mut(|interception| {
                let position = (column, row);
                interception.recorded.push(RecordedCell {
                    position,
                    value: honest_value,
                    section,
                    region,
                    description,
                });
                from_pallas::<F>(
                    *interception
                        .replacements
                        .get(&position)
                        .unwrap_or(&honest_value),
                )
            })
        });
        self.inner
            .assign_advice(|| annotation, column, row, || value)
    }

    fn enter_region<NR: Into<String>, N: FnOnce() -> NR>(&mut self, name: N) {
        self.region_name = name().into();
        let region_name = self.region_name.clone();
        self.inner.enter_region(|| region_name);
    }

    fn exit_region(&mut self) {
        self.region_count += 1;
        self.inner.exit_region();
    }

    fn push_namespace<NR: Into<String>, N: FnOnce() -> NR>(&mut self, name: N) {
        self.namespaces.push(name().into());
    }

    fn pop_namespace(&mut self, _: Option<String>) {
        self.namespaces.pop();
    }

    fn enable_selector<A, AR>(
        &mut self,
        annotation: A,
        selector: &Selector,
        row: usize,
    ) -> Result<(), plonk::Error>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.inner.enable_selector(annotation, selector, row)
    }

    fn query_instance(
        &self,
        column: Column<Instance>,
        row: usize,
    ) -> Result<Value<F>, plonk::Error> {
        self.inner.query_instance(column, row)
    }

    fn assign_fixed<V, VR, A, AR>(
        &mut self,
        annotation: A,
        column: Column<Fixed>,
        row: usize,
        to: V,
    ) -> Result<(), plonk::Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        self.inner.assign_fixed(annotation, column, row, to)
    }

    fn copy(
        &mut self,
        left_column: Column<plonk::Any>,
        left_row: usize,
        right_column: Column<plonk::Any>,
        right_row: usize,
    ) -> Result<(), plonk::Error> {
        self.inner
            .copy(left_column, left_row, right_column, right_row)
    }

    fn fill_from_row(
        &mut self,
        column: Column<Fixed>,
        row: usize,
        to: Value<Assigned<F>>,
    ) -> Result<(), plonk::Error> {
        self.inner.fill_from_row(column, row, to)
    }
}
