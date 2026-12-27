//! Fuel-metered WebAssembly policy/action module.
//! No WASI or ambient filesystem/network imports are linked. The only host
//! capability is a bounded, authorization-gated action request.
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

pub const DEFAULT_FUEL: u64 = 1_000_000;
pub const MAX_MEMORY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_WASM_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_ACTION_REQUESTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmExecutionReceipt {
    pub module_sha256: String,
    pub fuel_limit: u64,
    pub return_code: i32,
    pub requested_actions: Vec<String>,
}
#[derive(Debug, Error)]
pub enum WasmExecutionError {
    #[error("Wasm module exceeds the configured byte limit")] ModuleTooLarge,
    #[error("Wasm module compilation or validation failed: {0}")] InvalidModule(String),
    #[error("Wasm execution exhausted its fuel budget or trapped: {0}")] Trap(String),
    #[error("Wasm attempted an action without an admitted authorization fact")] UnauthorizedAction,
    #[error("Wasm module is missing the required run(i32) -> i32 export")] MissingEntryPoint,
    #[error("Wasm module returned a non-zero failure code: {0}")] NonZeroExit(i32),
    #[error("Wasm execution configuration is invalid: {0}")] Configuration(String),
}

struct HostState {
    limits: StoreLimits,
    authorized_actions: BTreeMap<i32, String>,
    requested_actions: Vec<String>,
    denied_action: bool,
}

/// Executes a module with explicit limits. The caller supplies only action IDs
/// backed by already-admitted authorization facts. The host records approved
/// requests; actual deployment side effects require a separate audited adapter.
pub fn execute_authorized_wasm(
    wasm_bytes: &[u8],
    action_names: &BTreeMap<i32, String>,
    admitted_authorized_actions: &BTreeSet<String>,
    fuel: u64,
) -> Result<WasmExecutionReceipt, WasmExecutionError> {
    if wasm_bytes.len() > MAX_WASM_BYTES { return Err(WasmExecutionError::ModuleTooLarge); }
    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config).map_err(|e| WasmExecutionError::Configuration(e.to_string()))?;
    let module = Module::new(&engine, wasm_bytes).map_err(|e| WasmExecutionError::InvalidModule(e.to_string()))?;

    let authorized_actions = action_names.iter()
        .filter(|(_, name)| admitted_authorized_actions.contains(*name))
        .map(|(id, name)| (*id, name.clone()))
        .collect();
    let limits = StoreLimitsBuilder::new()
        .memory_size(MAX_MEMORY_BYTES)
        .instances(1)
        .tables(4)
        .memories(1)
        .build();
    let state = HostState { limits, authorized_actions, requested_actions: Vec::new(), denied_action: false };
    let mut store = Store::new(&engine, state);
    store.limiter(|state| &mut state.limits);
    store.set_fuel(fuel).map_err(|e| WasmExecutionError::Configuration(e.to_string()))?;

    let mut linker = Linker::new(&engine);
    linker.func_wrap("fabric", "request_action", |mut caller: Caller<'_, HostState>, action_id: i32| -> i32 {
        if caller.data().requested_actions.len() >= MAX_ACTION_REQUESTS {
            caller.data_mut().denied_action = true;
            return 0;
        }
        let Some(name) = caller.data().authorized_actions.get(&action_id).cloned() else {
            caller.data_mut().denied_action = true;
            return 0;
        };
        caller.data_mut().requested_actions.push(name);
        1
    }).map_err(|e| WasmExecutionError::Configuration(e.to_string()))?;

    let instance = linker.instantiate(&mut store, &module)
        .map_err(|e| WasmExecutionError::InvalidModule(e.to_string()))?;
    let run = instance.get_typed_func::<i32, i32>(&mut store, "run")
        .map_err(|_| WasmExecutionError::MissingEntryPoint)?;
    let return_code = run.call(&mut store, 0)
        .map_err(|e| WasmExecutionError::Trap(e.to_string()))?;
    if return_code != 0 { return Err(WasmExecutionError::NonZeroExit(return_code)); }
    if store.data().denied_action { return Err(WasmExecutionError::UnauthorizedAction); }

    let requested_actions = store.data().requested_actions.clone();
    let module_sha256 = hex::encode(sha2::Sha256::digest(wasm_bytes));
    Ok(WasmExecutionReceipt { module_sha256, fuel_limit: fuel, return_code, requested_actions })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_only_actions_backed_by_admitted_authorization_facts() {
        let wasm = wat::parse_str(r#"(module
            (import "fabric" "request_action" (func $request (param i32) (result i32)))
            (func (export "run") (param i32) (result i32)
                i32.const 7 call $request drop i32.const 0))"#).unwrap();
        let actions = BTreeMap::from([(7, "deploy_authorized:staging".into())]);
        let admitted = BTreeSet::from(["deploy_authorized:staging".into()]);
        let receipt = execute_authorized_wasm(&wasm, &actions, &admitted, DEFAULT_FUEL).unwrap();
        assert_eq!(receipt.requested_actions, vec!["deploy_authorized:staging"]);
    }

    #[test]
    fn rejects_module_attempt_to_request_unapproved_action() {
        let wasm = wat::parse_str(r#"(module
            (import "fabric" "request_action" (func $request (param i32) (result i32)))
            (func (export "run") (param i32) (result i32)
                i32.const 99 call $request drop i32.const 0))"#).unwrap();
        let actions = BTreeMap::from([(7, "deploy_authorized:staging".into())]);
        let admitted = BTreeSet::from(["deploy_authorized:staging".into()]);
        assert!(matches!(execute_authorized_wasm(&wasm, &actions, &admitted, DEFAULT_FUEL), Err(WasmExecutionError::UnauthorizedAction)));
    }

    #[test]
    fn enforces_fuel_limit_on_infinite_loop() {
        let wasm = wat::parse_str(r#"(module (func (export "run") (param i32) (result i32)
            (loop $forever br $forever) i32.const 0))"#).unwrap();
        assert!(matches!(execute_authorized_wasm(&wasm, &BTreeMap::new(), &BTreeSet::new(), 100), Err(WasmExecutionError::Trap(_))));
    }

    #[test]
    fn rejects_oversized_module_before_compilation() {
        assert!(matches!(execute_authorized_wasm(&vec![0; MAX_WASM_BYTES + 1], &BTreeMap::new(), &BTreeSet::new(), DEFAULT_FUEL), Err(WasmExecutionError::ModuleTooLarge)));
    }
}
