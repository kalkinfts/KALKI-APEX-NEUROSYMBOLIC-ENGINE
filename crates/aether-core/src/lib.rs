#![allow(unsafe_code)]
// PyO3 0.22 proc-macros expand to unsafe operations in generated unsafe functions.
#![allow(unsafe_op_in_unsafe_fn)]
// PyO3 0.22 generated argument converters trigger this Clippy false positive.
#![allow(clippy::useless_conversion)]
//! Fuel-metered, capability-free Wasmtime execution for Aether-Forge.
//! No WASI, clocks, random sources, filesystem, or network imports are linked.
//! Determinism is scoped to this runtime/configuration and guest instruction set.
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::slice;
use wasmtime::{Config, Engine, Linker, Store, StoreLimits, StoreLimitsBuilder};
pub mod dcd;
pub mod policy;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::sync::Mutex;

const MAX_MODULE_BYTES: usize = 16 * 1024 * 1024;
const MAX_MEMORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_TABLE_ELEMENTS: usize = 100_000;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AetherGoldenState {
    pub state_hash: [u8; 32],
    pub fuel_consumed: u64,
    pub exit_code: i32,
    pub memory_bytes: u64,
}

struct HostState {
    limits: StoreLimits,
}

fn execute_inner(
    wasm_bytes: &[u8],
    fuel_limit: u64,
    memory_limit_bytes: usize,
) -> Result<AetherGoldenState, i32> {
    if wasm_bytes.is_empty() || wasm_bytes.len() > MAX_MODULE_BYTES {
        return Err(-1);
    }
    if memory_limit_bytes == 0 || memory_limit_bytes > MAX_MEMORY_BYTES {
        return Err(-2);
    }
    if fuel_limit == 0 {
        return Err(-3);
    }
    let mut config = Config::new();
    config.consume_fuel(true);
    config.wasm_threads(false);
    config.cranelift_nan_canonicalization(true);
    config.wasm_simd(false);
    config.wasm_relaxed_simd(false);
    let engine = Engine::new(&config).map_err(|_| -4)?;
    let module = policy::compile_and_validate(&engine, wasm_bytes).map_err(|_| -11)?;
    let limits = StoreLimitsBuilder::new()
        .memory_size(memory_limit_bytes)
        .memories(1)
        .tables(4)
        .table_elements(MAX_TABLE_ELEMENTS)
        .instances(1)
        .build();
    let mut store = Store::new(&engine, HostState { limits });
    store.limiter(|state| &mut state.limits);
    store.set_fuel(fuel_limit).map_err(|_| -6)?;
    let linker = Linker::new(&engine);
    let instance = linker.instantiate(&mut store, &module).map_err(|_| -7)?;
    let converge = instance
        .get_typed_func::<(), i32>(&mut store, "converge")
        .map_err(|_| -8)?;
    let exit_code = converge.call(&mut store, ()).map_err(|_| -9)?;
    let remaining_fuel = store.get_fuel().unwrap_or(0);
    let fuel_consumed = fuel_limit.saturating_sub(remaining_fuel);
    let memory = instance.get_memory(&mut store, "memory").ok_or(-10)?;
    let bytes = memory.data(&store);
    let mut state_hash = [0_u8; 32];
    state_hash.copy_from_slice(blake3::hash(bytes).as_bytes());
    Ok(AetherGoldenState {
        state_hash,
        fuel_consumed,
        exit_code,
        memory_bytes: bytes.len() as u64,
    })
}

/// Execute a Wasm module and hash its exported linear memory.
///
/// # Safety
/// wasm_bytes must reference wasm_len readable bytes for this call. out_state
/// must be a valid, aligned, writable pointer to one AetherGoldenState. The
/// pointers must not alias mutable memory used by the caller during this call.
/// Invalid non-null pointers cannot be made safe by this API.
#[no_mangle]
pub unsafe extern "C" fn aether_execute_and_converge(
    wasm_bytes: *const u8,
    wasm_len: usize,
    fuel_limit: u64,
    memory_limit_bytes: usize,
    out_state: *mut AetherGoldenState,
) -> i32 {
    if wasm_bytes.is_null() || out_state.is_null() || wasm_len > MAX_MODULE_BYTES {
        return -1;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: Caller guarantees a readable buffer of wasm_len bytes.
        let input = unsafe { slice::from_raw_parts(wasm_bytes, wasm_len) };
        execute_inner(input, fuel_limit, memory_limit_bytes)
    }));
    match result {
        Ok(Ok(state)) => {
            // SAFETY: Caller guarantees a valid writable output pointer.
            unsafe { out_state.write(state) };
            0
        }
        Ok(Err(code)) => code,
        Err(_) => -127,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const GUEST: &str = include_str!("../../../examples/wasm/ast_merge_guest.wat");
    const CONFLICT_GUEST: &str = include_str!("../../../examples/wasm/ast_conflict_guest.wat");

    #[test]
    fn executes_guest_deterministically_and_hashes_memory() {
        let wasm = wat::parse_str(GUEST).expect("valid WAT");
        let mut first = AetherGoldenState::default();
        let mut second = AetherGoldenState::default();
        // SAFETY: Input slice and output structs are valid for both calls.
        let a = unsafe {
            aether_execute_and_converge(wasm.as_ptr(), wasm.len(), 100_000, 65_536, &mut first)
        };
        // SAFETY: Same valid input/output contract.
        let b = unsafe {
            aether_execute_and_converge(wasm.as_ptr(), wasm.len(), 100_000, 65_536, &mut second)
        };
        assert_eq!(a, 0);
        assert_eq!(b, 0);
        assert_eq!(first.exit_code, 0);
        assert_eq!(first, second);
        assert!(first.fuel_consumed > 0);
        assert_eq!(first.memory_bytes, 65_536);
    }

    #[test]
    fn guest_reports_unresolved_concurrent_ast_edit() {
        let wasm = wat::parse_str(CONFLICT_GUEST).expect("valid WAT");
        let mut output = AetherGoldenState::default();
        // SAFETY: Input slice and output struct are valid for this call.
        let status = unsafe {
            aether_execute_and_converge(wasm.as_ptr(), wasm.len(), 100_000, 65_536, &mut output)
        };
        assert_eq!(status, 0);
        assert_eq!(output.exit_code, 1);
    }

    #[test]
    fn rejects_invalid_module_and_memory_limit() {
        let mut output = AetherGoldenState::default();
        let invalid = b"not wasm";
        // SAFETY: Input and output pointers refer to valid allocations.
        let bad_module = unsafe {
            aether_execute_and_converge(invalid.as_ptr(), invalid.len(), 1000, 65_536, &mut output)
        };
        // SAFETY: Input and output pointers refer to valid allocations.
        let bad_limit = unsafe {
            aether_execute_and_converge(invalid.as_ptr(), invalid.len(), 1000, 0, &mut output)
        };
        assert_eq!(bad_module, -11);
        assert_eq!(bad_limit, -2);
    }

    #[test]
    fn enforces_linear_memory_growth_limit() {
        let wasm = wat::parse_str(
            r#"(module
                (memory (export "memory") 1)
                (func (export "converge") (result i32)
                    (i32.eq (memory.grow (i32.const 1)) (i32.const -1))))"#,
        )
        .expect("valid WAT");
        let mut output = AetherGoldenState::default();
        // SAFETY: Input slice and output struct are valid for this call.
        let status = unsafe {
            aether_execute_and_converge(wasm.as_ptr(), wasm.len(), 100_000, 65_536, &mut output)
        };
        assert_eq!(status, 0);
        assert_eq!(
            output.exit_code, 1,
            "memory.grow must fail at the configured cap"
        );
        assert_eq!(output.memory_bytes, 65_536);
    }

    #[test]
    fn rejects_guest_that_exhausts_fuel() {
        let wasm = wat::parse_str(
            r#"(module (memory (export "memory") 1)
                (func (export "converge") (result i32)
                    (loop $again (br $again)) (i32.const 0)))"#,
        )
        .expect("valid WAT");
        let mut output = AetherGoldenState::default();
        // SAFETY: Input and output pointers refer to valid allocations.
        let status = unsafe {
            aether_execute_and_converge(wasm.as_ptr(), wasm.len(), 100, 65_536, &mut output)
        };
        assert_eq!(status, -9);
    }
}

fn py_error(error: impl std::fmt::Debug) -> PyErr {
    PyValueError::new_err(format!("Aether policy or execution failure: {error:?}"))
}

#[pyfunction]
#[pyo3(signature = (wasm_bytes, fuel_limit=1_000_000, memory_limit_bytes=67_108_864))]
fn execute_wasm(
    py: Python<'_>,
    wasm_bytes: &[u8],
    fuel_limit: u64,
    memory_limit_bytes: usize,
) -> PyResult<Py<PyDict>> {
    let state = execute_inner(wasm_bytes, fuel_limit, memory_limit_bytes).map_err(|code| {
        PyValueError::new_err(format!("Aether policy or execution failure ({code})"))
    })?;
    let hash = state
        .state_hash
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let result = PyDict::new_bound(py);
    result.set_item("state_hash", hash)?;
    result.set_item("fuel_consumed", state.fuel_consumed)?;
    result.set_item("exit_code", state.exit_code)?;
    result.set_item("memory_bytes", state.memory_bytes)?;
    Ok(result.into())
}

#[pyclass(name = "DcdExtentPool")]
struct PyDcdExtentPool {
    inner: Mutex<dcd::ExtentPool>,
}

#[pymethods]
impl PyDcdExtentPool {
    #[new]
    fn new(total_bytes: u64, extent_bytes: u64) -> PyResult<Self> {
        let inner = dcd::ExtentPool::new(total_bytes, extent_bytes).map_err(py_error)?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    fn allocate(&self, host_id: &str, count: usize) -> PyResult<Vec<(u64, String, u64)>> {
        let mut pool = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("DCD allocator lock poisoned"))?;
        let leases = pool.allocate(host_id, count).map_err(py_error)?;
        Ok(leases
            .into_iter()
            .map(|lease| (lease.extent_id, lease.host_id, lease.generation))
            .collect())
    }

    fn transfer(
        &self,
        extent_id: u64,
        host_id: &str,
        generation: u64,
        new_host: &str,
    ) -> PyResult<(u64, String, u64)> {
        let mut pool = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("DCD allocator lock poisoned"))?;
        let lease = dcd::ExtentLease {
            extent_id,
            host_id: host_id.to_owned(),
            generation,
        };
        let moved = pool.transfer(&lease, new_host).map_err(py_error)?;
        Ok((moved.extent_id, moved.host_id, moved.generation))
    }

    fn release(&self, extent_id: u64, host_id: &str, generation: u64) -> PyResult<()> {
        let mut pool = self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("DCD allocator lock poisoned"))?;
        let lease = dcd::ExtentLease {
            extent_id,
            host_id: host_id.to_owned(),
            generation,
        };
        pool.release(&lease).map_err(py_error)
    }

    #[getter]
    fn allocated_extents(&self) -> PyResult<usize> {
        Ok(self
            .inner
            .lock()
            .map_err(|_| PyValueError::new_err("DCD allocator lock poisoned"))?
            .allocated_extents())
    }
}

#[pymodule]
fn aether_core(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(execute_wasm, module)?)?;
    module.add_class::<PyDcdExtentPool>()?;
    Ok(())
}
