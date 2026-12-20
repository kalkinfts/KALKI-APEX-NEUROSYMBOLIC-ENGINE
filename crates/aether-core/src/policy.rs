//! Fail-closed policy gate for the deterministic Wasm execution profile.
//!
//! This checks the binary module boundary. It is not a source AST verifier,
//! enclave, semantic-equivalence proof, or eBPF LSM program.
use wasmtime::{Engine, ExternType, Module};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyError {
    EmptyModule,
    ModuleTooLarge,
    CompileRejected,
    HostImportDenied(String),
    MissingConvergeExport,
    MissingMemoryExport,
}

pub fn compile_and_validate(engine: &Engine, bytes: &[u8]) -> Result<Module, PolicyError> {
    if bytes.is_empty() {
        return Err(PolicyError::EmptyModule);
    }
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(PolicyError::ModuleTooLarge);
    }
    let module = Module::from_binary(engine, bytes).map_err(|_| PolicyError::CompileRejected)?;
    if let Some(import) = module.imports().next() {
        return Err(PolicyError::HostImportDenied(format!(
            "{}::{}",
            import.module(),
            import.name()
        )));
    }
    let mut has_converge = false;
    let mut has_memory = false;
    for export in module.exports() {
        match (export.name(), export.ty()) {
            ("converge", ExternType::Func(_)) => has_converge = true,
            ("memory", ExternType::Memory(_)) => has_memory = true,
            _ => {}
        }
    }
    if !has_converge {
        return Err(PolicyError::MissingConvergeExport);
    }
    if !has_memory {
        return Err(PolicyError::MissingMemoryExport);
    }
    Ok(module)
}
