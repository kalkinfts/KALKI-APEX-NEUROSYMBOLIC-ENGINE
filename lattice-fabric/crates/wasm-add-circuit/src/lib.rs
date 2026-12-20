//! Minimal Halo2 proof-of-relation for one bounded Wasm i32.add step.
//! This proves field addition for the supplied witnesses only. It is NOT a
//! Wasm interpreter proof, trace proof, Merkle proof, or TEE attestation proof.

use halo2_proofs::{
    circuit::{Layouter, SimpleFloorPlanner, Value},
    plonk::{Advice, Circuit, Column, ConstraintSystem, Error, Instance, Selector},
    poly::Rotation,
};
use pasta_curves::Fp;

#[derive(Clone, Debug)]
pub struct AddConfig {
    advice: Column<Advice>,
    instance: Column<Instance>,
    selector: Selector,
}

#[derive(Clone, Default)]
pub struct WasmI32AddCircuit {
    pub lhs: Option<u64>,
    pub rhs: Option<u64>,
}

impl Circuit<Fp> for WasmI32AddCircuit {
    type Config = AddConfig;
    type FloorPlanner = SimpleFloorPlanner;

    fn without_witnesses(&self) -> Self {
        Self {
            lhs: None,
            rhs: None,
        }
    }

    fn configure(meta: &mut ConstraintSystem<Fp>) -> Self::Config {
        let advice = meta.advice_column();
        let instance = meta.instance_column();
        let selector = meta.selector();
        meta.enable_equality(advice);
        meta.enable_equality(instance);
        meta.create_gate("single i32.add relation", |meta| {
            let s = meta.query_selector(selector);
            let lhs = meta.query_advice(advice, Rotation::cur());
            let rhs = meta.query_advice(advice, Rotation::next());
            let out = meta.query_advice(advice, Rotation(2));
            vec![s * (lhs + rhs - out)]
        });
        AddConfig {
            advice,
            instance,
            selector,
        }
    }

    fn synthesize(
        &self,
        config: Self::Config,
        mut layouter: impl Layouter<Fp>,
    ) -> Result<(), Error> {
        let (out_cell, _out_value) = layouter.assign_region(
            || "one Wasm i32.add step",
            |mut region| {
                config.selector.enable(&mut region, 0)?;
                let lhs = self.lhs.map(|v| Fp::from(v & 0xffff_ffff));
                let rhs = self.rhs.map(|v| Fp::from(v & 0xffff_ffff));
                let out = match (self.lhs, self.rhs) {
                    (Some(a), Some(b)) => Some(Fp::from(a.wrapping_add(b) & 0xffff_ffff)),
                    _ => None,
                };
                region.assign_advice(
                    || "lhs",
                    config.advice,
                    0,
                    || lhs.map(Value::known).unwrap_or(Value::unknown()),
                )?;
                region.assign_advice(
                    || "rhs",
                    config.advice,
                    1,
                    || rhs.map(Value::known).unwrap_or(Value::unknown()),
                )?;
                let cell = region.assign_advice(
                    || "out",
                    config.advice,
                    2,
                    || out.map(Value::known).unwrap_or(Value::unknown()),
                )?;
                Ok((cell, out))
            },
        )?;
        layouter.constrain_instance(out_cell.cell(), config.instance, 0)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_proofs::dev::MockProver;

    #[test]
    fn proves_one_add_relation() {
        let circuit = WasmI32AddCircuit {
            lhs: Some(7),
            rhs: Some(9),
        };
        let public = vec![Fp::from(16)];
        let prover = MockProver::run(4, &circuit, vec![public]).unwrap();
        prover.assert_satisfied();
    }

    #[test]
    fn rejects_wrong_public_output() {
        let circuit = WasmI32AddCircuit {
            lhs: Some(7),
            rhs: Some(9),
        };
        let public = vec![Fp::from(17)];
        let prover = MockProver::run(4, &circuit, vec![public]).unwrap();
        assert!(prover.verify().is_err());
    }
}
