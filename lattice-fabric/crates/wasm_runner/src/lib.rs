use thiserror::Error;
use wasmtime::{Config, Engine, Linker, Module, Store};

#[derive(Debug, Error)]
pub enum RunnerError {
    #[error("invalid Wasm module: {0}")]
    Module(String),
    #[error("module imports are not permitted in the prototype profile")]
    ImportsDenied,
    #[error("execution failed: {0}")]
    Execution(String),
}

pub struct WasmRunner {
    engine: Engine,
    fuel_limit: u64,
}

impl WasmRunner {
    pub fn new(fuel_limit: u64) -> Result<Self, RunnerError> {
        if fuel_limit == 0 {
            return Err(RunnerError::Execution(
                "fuel limit must be nonzero".into(),
            ));
        }
        let mut config = Config::new();
        config.consume_fuel(true);
        let engine = Engine::new(&config).map_err(|e| RunnerError::Module(e.to_string()))?;
        Ok(Self { engine, fuel_limit })
    }

    /// Runs a module exposing a run function with i32 input and output. No host imports are allowed.
    /// Fuel bounds interpreter work; it is not a FLOP meter or wall-clock SLA.
    pub fn run_i32(&self, wasm: &[u8], input: i32) -> Result<i32, RunnerError> {
        let module =
            Module::new(&self.engine, wasm).map_err(|e| RunnerError::Module(e.to_string()))?;
        if module.imports().next().is_some() {
            return Err(RunnerError::ImportsDenied);
        }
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
        run.call(&mut store, input)
            .map_err(|e| RunnerError::Execution(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_bounded_integer_wasm_export() {
        let runner = WasmRunner::new(10_000).unwrap();
        let wasm = wat::parse_str(
            r#"(module
            (func (export "run") (param i32) (result i32)
                local.get 0
                i32.const 1
                i32.add))"#,
        )
        .unwrap();
        assert_eq!(runner.run_i32(&wasm, 41), Ok(42));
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
