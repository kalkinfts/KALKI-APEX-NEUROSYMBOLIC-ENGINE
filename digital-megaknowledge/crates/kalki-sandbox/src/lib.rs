use anyhow::{bail, ensure, Result};
use url::Url;
use wasmtime::{Config, Engine, Instance, Module, Store, StoreLimits, StoreLimitsBuilder};

pub struct CapabilityPolicy { origin: String, path_prefix: String }

impl CapabilityPolicy {
    pub fn new(allowed_base: &str) -> Result<Self> {
        let url = Url::parse(allowed_base)?;
        ensure!(url.scheme() == "https", "only HTTPS capabilities are allowed");
        ensure!(url.username().is_empty() && url.password().is_none(), "userinfo is forbidden");
        ensure!(url.host_str().is_some(), "capability URL must include a host");
        let origin = format!("{}://{}{}", url.scheme(), url.host_str().unwrap(),
            url.port().map(|p| format!(":{p}")).unwrap_or_default());
        let path_prefix = if url.path().ends_with('/') { url.path().to_owned() }
            else { format!("{}/", url.path()) };
        Ok(Self { origin, path_prefix })
    }

    pub fn authorize(&self, candidate: &str) -> Result<()> {
        let url = Url::parse(candidate)?;
        ensure!(url.scheme() == "https", "only HTTPS requests are permitted");
        ensure!(url.username().is_empty() && url.password().is_none(), "userinfo is forbidden");
        let normalized_path = url.path().to_ascii_lowercase();
        ensure!(!normalized_path.contains("%2f") && !normalized_path.contains("%5c")
            && !normalized_path.contains("%2e"), "encoded path separators and dot segments are forbidden");
        let origin = format!("{}://{}{}", url.scheme(), url.host_str().unwrap_or_default(),
            url.port().map(|p| format!(":{p}")).unwrap_or_default());
        if origin != self.origin || !(url.path() == self.path_prefix.trim_end_matches('/')
            || url.path().starts_with(&self.path_prefix)) {
            bail!("CAPABILITY_VIOLATION: URI is outside the declared origin/path capability");
        }
        Ok(())
    }
}

struct State { limits: StoreLimits }

pub fn execute_bounded_wasm(wasm: &[u8], max_memory_bytes: usize, max_fuel: u64) -> Result<i32> {
    ensure!(max_memory_bytes >= 65_536, "memory cap must permit at least one Wasm page");
    let mut config = Config::new();
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
    let module = Module::new(&engine, wasm)?;
    let state = State { limits: StoreLimitsBuilder::new().memory_size(max_memory_bytes)
        .table_elements(100_000).instances(1).memories(1).tables(1).build() };
    let mut store = Store::new(&engine, state);
    store.limiter(|s| &mut s.limits);
    store.set_fuel(max_fuel)?;
    let instance = Instance::new(&mut store, &module, &[])?;
    let run = instance.get_typed_func::<(), i32>(&mut store, "verify")?;
    run.call(&mut store, ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_scheme_host_and_path_escape() {
        let p = CapabilityPolicy::new("https://api.example.test/v1").unwrap();
        assert!(p.authorize("https://api.example.test/v1/items").is_ok());
        assert!(p.authorize("https://api.example.test/v10/items").is_err());
        assert!(p.authorize("https://evil.example.test/v1").is_err());
        assert!(p.authorize("http://api.example.test/v1").is_err());
        assert!(p.authorize("https://api.example.test/v1%2f..%2fadmin").is_err());
    }

    #[test]
    fn executes_core_wasm_with_fuel_and_memory_limits() {
        let wasm = wat::parse_str(r#"(module (func (export "verify") (result i32) i32.const 42))"#).unwrap();
        assert_eq!(execute_bounded_wasm(&wasm, 1024 * 1024, 10_000).unwrap(), 42);
    }

    #[test]
    fn rejects_module_whose_initial_memory_exceeds_limit() {
        let wasm = wat::parse_str(r#"(module (memory (export "memory") 2) (func (export "verify") (result i32) i32.const 1))"#).unwrap();
        assert!(execute_bounded_wasm(&wasm, 65_536, 10_000).is_err());
    }

    // Wasmtime's Windows fiber trap path currently aborts the test process instead of
    // unwinding a normal Result. Keep this regression test active on Unix CI.
    #[cfg(not(windows))]
    #[test]
    fn fuel_exhaustion_stops_non_terminating_module() {
        let wasm = wat::parse_str(r#"(module (func (export "verify") (result i32) (loop $again br $again) i32.const 0))"#).unwrap();
        assert!(execute_bounded_wasm(&wasm, 1024 * 1024, 100).is_err());
    }

    #[test]
    fn rejects_too_small_memory_limit() {
        assert!(execute_bounded_wasm(&[], 1024, 100).is_err());
    }
}
