use blake3::Hasher;
use thiserror::Error;
use wasmtime::{Config, Engine, Linker, Module, Store};

const RESULT_DOMAIN: &[u8] = b"KALKI-LATTICE-WASM-RESULT-V1";
const RECEIPT_DOMAIN: &[u8] = b"KALKI-LATTICE-WASM-RECEIPT-V1";

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RunnerError {
    #[error("invalid Wasm module: {0}")]
    Module(String),
    #[error("module imports are not permitted in the prototype profile")]
    ImportsDenied,
    #[error("execution failed: {0}")]
    Execution(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionReceipt {
    pub job_id: [u8; 32],
    pub module_hash: [u8; 32],
    pub prev_state_root: [u8; 32],
    pub input_i32: i32,
    pub output_i32: i32,
    pub fuel_consumed: u64,
    pub result_commitment: [u8; 32],
    pub digest: [u8; 32],
}

impl ExecutionReceipt {
    fn compute_result_commitment(&self) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher.update(RESULT_DOMAIN);
        hasher.update(&self.job_id);
        hasher.update(&self.module_hash);
        hasher.update(&self.prev_state_root);
        hasher.update(&self.input_i32.to_le_bytes());
        hasher.update(&self.output_i32.to_le_bytes());
        hasher.update(&self.fuel_consumed.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = Hasher::new();
        hasher.update(RECEIPT_DOMAIN);
        hasher.update(&self.job_id);
        hasher.update(&self.module_hash);
        hasher.update(&self.prev_state_root);
        hasher.update(&self.input_i32.to_le_bytes());
        hasher.update(&self.output_i32.to_le_bytes());
        hasher.update(&self.fuel_consumed.to_le_bytes());
        hasher.update(&self.result_commitment);
        *hasher.finalize().as_bytes()
    }

    /// Checks the receipt's internal commitments. This is not a zk proof and
    /// does not authenticate the worker or prove external hardware state.
    pub fn verify(&self) -> bool {
        self.result_commitment == self.compute_result_commitment()
            && self.digest == self.compute_digest()
    }
}

pub struct WasmRunner {
    engine: Engine,
    fuel_limit: u64,
}

impl WasmRunner {
    pub fn new(fuel_limit: u64) -> Result<Self, RunnerError> {
        if fuel_limit == 0 {
            return Err(RunnerError::Execution("fuel limit must be nonzero".into()));
        }
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).map_err(|e| RunnerError::Module(e.to_string()))?;
        Ok(Self { engine, fuel_limit })
    }

    fn execute_i32(
        &self,
        wasm: &[u8],
        input: i32,
    ) -> Result<(i32, u64, [u8; 32]), RunnerError> {
        let module =
            Module::new(&self.engine, wasm).map_err(|e| RunnerError::Module(e.to_string()))?;
        if module.imports().next().is_some() {
            return Err(RunnerError::ImportsDenied);
        }

        let module_hash = *blake3::hash(wasm).as_bytes();
        let mut store = Store::new(&self.engine, ());
        store
            .set_fuel(self.fuel_limit)
            .map_err(|e| RunnerError::Execution(e.to_string()))?;
        let linker = Linker::new(&self.engine);
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| RunnerError::Execution(e.to_string()))?;
        let run = instance
            .get_typed_func::<i32, i32>(&mut store, "run")
            .map_err(|e| RunnerError::Execution(e.to_string()))?;
        let output = run
            .call(&mut store, input)
            .map_err(|e| RunnerError::Execution(e.to_string()))?;
        let remaining_fuel = store
            .get_fuel()
            .map_err(|e| RunnerError::Execution(e.to_string()))?;
        let fuel_consumed = self
            .fuel_limit
            .checked_sub(remaining_fuel)
            .ok_or_else(|| RunnerError::Execution("runtime fuel accounting underflow".into()))?;

        Ok((output, fuel_consumed, module_hash))
    }

    /// Executes a no-import Wasm module exposing run(i32) -> i32.
    /// Wasmtime fuel is measured from the runtime. Fuel is not FLOPs,
    /// elapsed time, an SLA, or proof of physical hardware execution.
    pub fn run_i32(&self, wasm: &[u8], input: i32) -> Result<i32, RunnerError> {
        self.execute_i32(wasm, input).map(|(output, _, _)| output)
    }

    /// Executes a module and emits a domain-separated, self-checking receipt.
    /// The result commitment binds the job, module bytes, prior state root,
    /// input, output, and measured Wasmtime fuel. It is not a zk proof.
    pub fn run_i32_with_receipt(
        &self,
        job_id: [u8; 32],
        prev_state_root: [u8; 32],
        wasm: &[u8],
        input: i32,
    ) -> Result<ExecutionReceipt, RunnerError> {
        let (output_i32, fuel_consumed, module_hash) = self.execute_i32(wasm, input)?;
        let mut receipt = ExecutionReceipt {
            job_id,
            module_hash,
            prev_state_root,
            input_i32: input,
            output_i32,
            fuel_consumed,
            result_commitment: [0; 32],
            digest: [0; 32],
        };
        receipt.result_commitment = receipt.compute_result_commitment();
        receipt.digest = receipt.compute_digest();
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add_one_module() -> Vec<u8> {
        wat::parse_str(
            r#"(module
                (func (export "run") (param i32) (result i32)
                    local.get 0
                    i32.const 1
                    i32.add))"#,
        )
        .unwrap()
    }

    #[test]
    fn executes_bounded_integer_wasm_export() {
        let runner = WasmRunner::new(10_000).unwrap();
        assert_eq!(runner.run_i32(&add_one_module(), 41), Ok(42));
    }

    #[test]
    fn receipt_uses_runtime_fuel_and_verifies() {
        let runner = WasmRunner::new(10_000).unwrap();
        let receipt = runner
            .run_i32_with_receipt([7; 32], [8; 32], &add_one_module(), 41)
            .unwrap();

        assert_eq!(receipt.output_i32, 42);
        assert!(receipt.fuel_consumed > 0);
        assert!(receipt.verify());
    }

    #[test]
    fn receipt_changes_when_job_or_input_changes() {
        let runner = WasmRunner::new(10_000).unwrap();
        let wasm = add_one_module();
        let first = runner
            .run_i32_with_receipt([7; 32], [8; 32], &wasm, 41)
            .unwrap();
        let second = runner
            .run_i32_with_receipt([9; 32], [8; 32], &wasm, 41)
            .unwrap();
        let third = runner
            .run_i32_with_receipt([7; 32], [8; 32], &wasm, 42)
            .unwrap();

        assert_ne!(first.digest, second.digest);
        assert_ne!(first.digest, third.digest);
    }

    #[test]
    fn rejects_tampered_receipt() {
        let runner = WasmRunner::new(10_000).unwrap();
        let mut receipt = runner
            .run_i32_with_receipt([7; 32], [8; 32], &add_one_module(), 41)
            .unwrap();
        receipt.output_i32 = 99;
        assert!(!receipt.verify());
    }

    #[test]
    fn rejects_modules_with_host_imports() {
        let runner = WasmRunner::new(10_000).unwrap();
        let wasm = wat::parse_str(
            r#"(module
                (import "env" "host" (func))
                (func (export "run") (param i32) (result i32) local.get 0))"#,
        )
        .unwrap();
        assert!(matches!(
            runner.run_i32(&wasm, 1),
            Err(RunnerError::ImportsDenied)
        ));
    }

    #[test]
    fn rejects_zero_fuel_budget() {
        assert!(WasmRunner::new(0).is_err());
    }
}
