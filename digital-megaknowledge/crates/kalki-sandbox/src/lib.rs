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


use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeSet;
use sha2::{Digest, Sha256};

const CAPABILITY_DOMAIN: &[u8] = b"KALKI-WASM-CAPABILITY-V1\\0";
const MAX_CAPABILITY_TTL_SECONDS: u64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionPolicy {
    pub audience: String,
    pub max_memory_bytes: usize,
    pub max_fuel: u64,
    pub allowed_syscalls: BTreeSet<String>,
    pub allowed_egress_hosts: BTreeSet<String>,
}

impl ExecutionPolicy {
    pub fn validate(&self) -> Result<()> {
        ensure!(!self.audience.is_empty(), "empty execution audience");
        ensure!(self.max_memory_bytes >= 65_536 && self.max_fuel > 0,
            "invalid execution policy resource bounds");
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityGrant {
    pub subject: String,
    pub audience: String,
    pub artifact_digest: [u8; 32],
    pub issued_at_unix: u64,
    pub expires_at_unix: u64,
    pub allowed_syscalls: BTreeSet<String>,
    pub egress_hosts: BTreeSet<String>,
    pub max_memory_bytes: usize,
    pub max_fuel: u64,
}

impl CapabilityGrant {
    /// Canonical, length-prefixed binary representation. BTreeSet ordering
    /// makes signatures stable across platforms and serialization libraries.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>> {
        ensure!(!self.subject.is_empty() && !self.audience.is_empty(), "empty capability subject/audience");
        ensure!(self.expires_at_unix > self.issued_at_unix, "invalid capability lifetime");
        ensure!(self.max_memory_bytes >= 65_536 && self.max_fuel > 0, "invalid resource limits");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(CAPABILITY_DOMAIN);
        append_string(&mut bytes, &self.subject)?;
        append_string(&mut bytes, &self.audience)?;
        bytes.extend_from_slice(&self.artifact_digest);
        bytes.extend_from_slice(&self.issued_at_unix.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at_unix.to_be_bytes());
        append_set(&mut bytes, &self.allowed_syscalls)?;
        append_set(&mut bytes, &self.egress_hosts)?;
        bytes.extend_from_slice(&(self.max_memory_bytes as u64).to_be_bytes());
        bytes.extend_from_slice(&self.max_fuel.to_be_bytes());
        Ok(bytes)
    }

    pub fn sign(&self, key: &SigningKey) -> Result<[u8; 64]> {
        Ok(key.sign(&self.canonical_bytes()?).to_bytes())
    }

    pub fn verify(
        &self,
        signature: &[u8; 64],
        trusted_issuer: &VerifyingKey,
        expected_subject: &str,
        now_unix: u64,
        policy: &ExecutionPolicy,
    ) -> Result<VerifiedCapability> {
        policy.validate()?;
        ensure!(self.subject == expected_subject, "capability subject mismatch");
        ensure!(self.audience == policy.audience, "capability audience mismatch");
        ensure!(now_unix >= self.issued_at_unix, "capability not yet valid");
        ensure!(now_unix < self.expires_at_unix, "capability expired");
        ensure!(self.expires_at_unix - self.issued_at_unix <= MAX_CAPABILITY_TTL_SECONDS,
            "capability lifetime exceeds policy");
        ensure!(self.max_memory_bytes <= policy.max_memory_bytes,
            "capability memory budget exceeds policy");
        ensure!(self.max_fuel <= policy.max_fuel,
            "capability fuel budget exceeds policy");
        ensure!(self.allowed_syscalls.is_subset(&policy.allowed_syscalls),
            "capability syscall set exceeds policy");
        ensure!(self.egress_hosts.is_subset(&policy.allowed_egress_hosts),
            "capability egress set exceeds policy");
        let payload = self.canonical_bytes()?;
        trusted_issuer.verify(&payload, &Signature::from_bytes(signature))?;
        ensure!(self.allowed_syscalls.iter().all(|name|
            !name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')),
            "invalid syscall capability identifier");
        ensure!(self.egress_hosts.iter().all(|host|
            !host.is_empty() && *host == host.to_ascii_lowercase()
                && !host.contains("..") && !host.contains('/') && !host.contains(':')),
            "invalid egress host capability");
        Ok(VerifiedCapability {
            grant: self.clone(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedCapability {
    grant: CapabilityGrant,
}

impl VerifiedCapability {
    pub fn authorize_syscall(&self, syscall: &str) -> Result<()> {
        ensure!(self.grant.allowed_syscalls.contains(syscall),
            "CAPABILITY_VIOLATION: syscall is not declared");
        Ok(())
    }

    pub fn authorize_egress_host(&self, host: &str) -> Result<()> {
        ensure!(host == host.to_ascii_lowercase() && self.grant.egress_hosts.contains(host),
            "CAPABILITY_VIOLATION: egress host is not declared");
        Ok(())
    }

    pub fn artifact_digest(&self) -> &[u8; 32] { &self.grant.artifact_digest }
    pub fn max_memory_bytes(&self) -> usize { self.grant.max_memory_bytes }
    pub fn max_fuel(&self) -> u64 { self.grant.max_fuel }
    pub fn audience(&self) -> &str { &self.grant.audience }
}

fn append_string(bytes: &mut Vec<u8>, value: &str) -> Result<()> {
    let len = u32::try_from(value.len())?;
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

fn append_set(bytes: &mut Vec<u8>, values: &BTreeSet<String>) -> Result<()> {
    let len = u32::try_from(values.len())?;
    bytes.extend_from_slice(&len.to_be_bytes());
    for value in values { append_string(bytes, value)?; }
    Ok(())
}

/// Verifies a short-lived, signed grant and binds execution limits to the
/// exact Wasm artifact. Wasmtime receives no imports, so undeclared host calls
/// are rejected at instantiation rather than emulated inside guest code.
pub fn execute_authorized_wasm(
    wasm: &[u8],
    grant: &CapabilityGrant,
    signature: &[u8; 64],
    issuer: &VerifyingKey,
    expected_subject: &str,
    now_unix: u64,
    policy: &ExecutionPolicy,
) -> Result<i32> {
    let verified = grant.verify(signature, issuer, expected_subject, now_unix, policy)?;
    let digest: [u8; 32] = Sha256::digest(wasm).into();
    ensure!(&digest == verified.artifact_digest(), "CAPABILITY_VIOLATION: artifact digest mismatch");
    execute_bounded_wasm(wasm, verified.max_memory_bytes(), verified.max_fuel())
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
    #[test]
    fn signed_short_lived_capability_binds_artifact_and_limits() {
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeSet;
        let issuer = SigningKey::from_bytes(&[11; 32]);
        let wasm = wat::parse_str(r#"(module (func (export "verify") (result i32) i32.const 42))"#).unwrap();
        let grant = CapabilityGrant {
            subject: "kalki.test-module".into(),
            audience: "kalki-wasm-runtime".into(),
            artifact_digest: Sha256::digest(&wasm).into(),
            issued_at_unix: 100,
            expires_at_unix: 200,
            allowed_syscalls: BTreeSet::from(["clock_gettime".into()]),
            egress_hosts: BTreeSet::from(["mesh.internal".into()]),
            max_memory_bytes: 1024 * 1024,
            max_fuel: 10_000,
        };
        let signature = grant.sign(&issuer).unwrap();
        let policy = ExecutionPolicy {
            audience: "kalki-wasm-runtime".into(),
            max_memory_bytes: 2 * 1024 * 1024,
            max_fuel: 20_000,
            allowed_syscalls: BTreeSet::from(["clock_gettime".into()]),
            allowed_egress_hosts: BTreeSet::from(["mesh.internal".into()]),
        };
        let verified = grant.verify(&signature, &issuer.verifying_key(), "kalki.test-module", 150, &policy).unwrap();
        assert!(verified.authorize_syscall("clock_gettime").is_ok());
        assert!(verified.authorize_syscall("execve").is_err());
        assert!(verified.authorize_egress_host("mesh.internal").is_ok());
        assert!(verified.authorize_egress_host("evil.example").is_err());
        assert_eq!(execute_authorized_wasm(
            &wasm, &grant, &signature, &issuer.verifying_key(), "kalki.test-module", 150, &policy,
        ).unwrap(), 42);
    }

    #[test]
    fn capability_rejects_expiry_subject_and_artifact_substitution() {
        use ed25519_dalek::SigningKey;
        use std::collections::BTreeSet;
        let issuer = SigningKey::from_bytes(&[12; 32]);
        let wasm = wat::parse_str(r#"(module (func (export "verify") (result i32) i32.const 1))"#).unwrap();
        let grant = CapabilityGrant {
            subject: "module-a".into(), audience: "wasm".into(),
            artifact_digest: Sha256::digest(&wasm).into(),
            issued_at_unix: 10, expires_at_unix: 20,
            allowed_syscalls: BTreeSet::new(), egress_hosts: BTreeSet::new(),
            max_memory_bytes: 65_536, max_fuel: 100,
        };
        let signature = grant.sign(&issuer).unwrap();
        let policy = ExecutionPolicy {
            audience: "wasm".into(), max_memory_bytes: 65_536, max_fuel: 100,
            allowed_syscalls: BTreeSet::new(), allowed_egress_hosts: BTreeSet::new(),
        };
        assert!(grant.verify(&signature, &issuer.verifying_key(), "module-a", 20, &policy).is_err());
        assert!(grant.verify(&signature, &issuer.verifying_key(), "module-b", 15, &policy).is_err());
        let substituted = wasm.iter().copied().chain([0]).collect::<Vec<_>>();
        assert!(execute_authorized_wasm(
            &substituted, &grant, &signature, &issuer.verifying_key(), "module-a", 15, &policy,
        ).is_err());
    }

    #[test]
    fn capability_canonical_bytes_ignore_set_insertion_order() {
        use std::collections::BTreeSet;
        let base = CapabilityGrant {
            subject: "module".into(), audience: "wasm".into(), artifact_digest: [1; 32],
            issued_at_unix: 1, expires_at_unix: 2,
            allowed_syscalls: BTreeSet::from(["read".into(), "write".into()]),
            egress_hosts: BTreeSet::from(["a.internal".into(), "b.internal".into()]),
            max_memory_bytes: 65_536, max_fuel: 1,
        };
        let reordered = CapabilityGrant {
            allowed_syscalls: ["write".into(), "read".into()].into_iter().collect(),
            egress_hosts: ["b.internal".into(), "a.internal".into()].into_iter().collect(),
            ..base.clone()
        };
        assert_eq!(base.canonical_bytes().unwrap(), reordered.canonical_bytes().unwrap());
    }

}
