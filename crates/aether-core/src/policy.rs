//! Fail-closed policy gate for the deterministic Wasm execution profile.
//!
//! This is a Wasm import/export policy check, not a source-language AST
//! verifier, enclave, proof of semantic equivalence, or eBPF LSM program.
use wasmtime::{Engine, Module};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    EmptyModule,
    ModuleTooLarge,
    CompileRejected,
    HostImportDenied(String),
    MissingConvergeExport,
    MissingMemoryExport,
}

/// Accept only modules with no host imports and the expected entrypoint and
/// exported linear memory. Wasmtime executes the accepted module with fuel and
/// resource limits in lib.rs.
pub fn validate_wasm_module(engine: &Engine, bytes: &[u8]) -> Result<(), PolicyError> {
    if bytes.is_empty() { return Err(PolicyError::EmptyModule); }
    if bytes.len() > 16 * 1024 * 1024 { return Err(PolicyError::ModuleTooLarge); }
    let module = Module::from_binary(engine, bytes).map_err(|_| PolicyError::CompileRejected)?;
    if let Some(import) = module.imports().next() {
        return Err(PolicyError::HostImportDenied(
            format!("{}::{}", import.module(), import.name())
        ));
    }
    let mut has_converge = false;
    let mut has_memory = false;
    for export in module.exports() {
        match export.name() {
            "converge" if matches!(export.ty(), wasmtime::ExternType::Func(_)) => has_converge = true,
            "memory" if matches!(export.ty(), wasmtime::ExternType::Memory(_)) => has_memory = true,
            _ => {}
        }
    }
    if !has_converge { return Err(PolicyError::MissingConvergeExport); }
    if !has_memory { return Err(PolicyError::MissingMemoryExport); }
    Ok(())
}
