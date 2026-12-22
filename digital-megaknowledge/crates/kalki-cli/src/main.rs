use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use kalki_ast_wit::{parse_markdown_to_nodes, synthesize_wit};
use kalki_merkle_db::{DagArtifact, MerkleGraphStore};
use kalki_pchs::{ApalacheRunner, BoolExpr, FieldMapping, IntExpr, MemoryLens, SsaObligation, VerificationPipeline, Z3Runner};
use std::{fs, io::Read, path::{Path, PathBuf}};

const MAX_MARKDOWN_BYTES: usize = 16 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 32 * 1024 * 1024;

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    let mut bytes = Vec::with_capacity(64 * 1024);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= limit, "input exceeds configured {limit}-byte limit");
    Ok(bytes)
}

#[derive(Parser)]
#[command(name = "kalki", version, about = "KALKI Digital Megaknowledge content-addressed knowledge engine")]
struct Args { #[command(subcommand)] command: Command }

#[derive(Subcommand)]
enum Command {
    Ingest { markdown: PathBuf, #[arg(long, default_value = "kalki.redb")] db: PathBuf },
    Verify { hash: String, #[arg(long, default_value = "kalki.redb")] db: PathBuf,
        #[arg(long, default_value_t = 16 * 1024 * 1024)] max_memory: usize,
        #[arg(long, default_value_t = 1_000_000)] fuel: u64 },
    GraphSync { #[command(subcommand)] action: SyncAction },
    PchsDemoVerify { #[arg(long, default_value = "z3")] z3: PathBuf, #[arg(long, default_value = "apalache-mc")] apalache: PathBuf, #[arg(long, default_value_t = 10)] z3_timeout_secs: u64, #[arg(long, default_value_t = 120)] apalache_timeout_secs: u64, #[arg(long, default_value_t = 12)] model_length: u32 },
}
#[derive(Subcommand)]
enum SyncAction {
    Export { hash: String, output: PathBuf, #[arg(long, default_value = "kalki.redb")] db: PathBuf },
    Import { input: PathBuf, #[arg(long, default_value = "kalki.redb")] db: PathBuf },
}

fn parse_hash(s: &str) -> Result<[u8; 32]> {
    anyhow::ensure!(s.len() == 64 && s.is_ascii() && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "hash must be 64 ASCII hexadecimal characters");
    let bytes = (0..64).step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(bytes.try_into().map_err(|_| anyhow::anyhow!("invalid hash length"))?)
}
fn main() -> Result<()> {
    match Args::parse().command {
        Command::Ingest { markdown, db } => {
            let source_bytes = read_bounded(&markdown, MAX_MARKDOWN_BYTES)?;
            let source = String::from_utf8(source_bytes).context("Markdown input is not UTF-8")?;
            let nodes = parse_markdown_to_nodes(&source)?;
            let store = MerkleGraphStore::open(db)?;
            for node in nodes {
                let artifact = DagArtifact { wit_spec: synthesize_wit(&node),
                    source_reference: markdown.display().to_string(), source_code: node.source_code,
                    wasm_bytes: Vec::new(), dependencies: Vec::new() };
                let hash = store.insert_artifact(&artifact)?;
                println!("{}  {} ({})", hex(&hash), node.title, node.language);
            }
        }
        Command::Verify { hash, db, max_memory, fuel } => {
            let key = parse_hash(&hash)?;
            let store = MerkleGraphStore::open(db)?;
            let found = store.resolve_zero_copy(&key, |raw| {
                let artifact: DagArtifact = bincode::deserialize(raw)?;
                if artifact.wasm_bytes.is_empty() {
                    anyhow::bail!("artifact contains source/WIT only; compile and attach a Wasm module before execution");
                }
                let code = kalki_sandbox::execute_bounded_wasm(&artifact.wasm_bytes, max_memory, fuel)?;
                Ok(code)
            })?;
            match found { Some(code) => println!("verified; module returned {code}"),
                None => anyhow::bail!("artifact hash not found") }
        }
        Command::PchsDemoVerify { z3, apalache, z3_timeout_secs, apalache_timeout_secs, model_length } => {
            let balance = IntExpr::Var("balance".into());
            let amount = IntExpr::Var("amount".into());
            let obligation = SsaObligation::new(vec!["balance".into(), "amount".into()],
                vec![BoolExpr::Ge(balance.clone(), amount.clone()), BoolExpr::Gt(amount.clone(), IntExpr::Const(0))],
                BoolExpr::Ge(IntExpr::Sub(Box::new(balance), Box::new(amount)), IntExpr::Const(0)))?;
            let lens = MemoryLens::new(8, 8, vec![FieldMapping { source_offset: 0, target_offset: 0, length: 8 }])?;
            let pipeline = VerificationPipeline::new(
                Z3Runner::new(z3, std::time::Duration::from_secs(z3_timeout_secs)),
                ApalacheRunner::new(apalache, std::time::Duration::from_secs(apalache_timeout_secs), model_length)?);
            let evidence = pipeline.verify(b"kalki-demo-old", b"kalki-demo-new", &obligation, &lens)?;
            println!("PCHS demo checks passed; new artifact hash: {}", hex(&evidence.new_hash()));
            println!("This verifies the demo integer obligation and abstract rollout model, not arbitrary Rust MIR.");
        }
        Command::GraphSync { action } => match action {
            SyncAction::Export { hash, output, db } => {
                let key = parse_hash(&hash)?;
                let store = MerkleGraphStore::open(db)?;
                let bytes = store.resolve_zero_copy(&key, |raw| Ok(raw.to_vec()))?
                    .ok_or_else(|| anyhow::anyhow!("artifact hash not found"))?;
                fs::write(&output, bytes)?;
                println!("exported verified artifact bundle to {}", output.display());
            }
            SyncAction::Import { input, db } => {
                let bytes = read_bounded(&input, MAX_BUNDLE_BYTES)?;
                let artifact: DagArtifact = bincode::deserialize(&bytes)?;
                let store = MerkleGraphStore::open(db)?;
                let hash = store.insert_artifact(&artifact)?;
                println!("imported {}", hex(&hash));
            }
        }
    }
    Ok(())
}
fn hex(bytes: &[u8; 32]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_reader_rejects_oversized_input() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.bin");
        fs::write(&path, vec![0u8; 32]).unwrap();
        assert!(read_bounded(&path, 16).is_err());
        assert_eq!(read_bounded(&path, 32).unwrap().len(), 32);
    }

    #[test]
    fn hash_parser_rejects_wrong_length() { assert!(parse_hash("abcd").is_err()); assert!(parse_hash("a".repeat(63).as_str()).is_err()); }
    #[test]
    fn hash_parser_round_trips() {
        let original = [0xabu8; 32];
        let parsed = parse_hash(&hex(&original)).unwrap();
        assert_eq!(parsed, original);
    }
}
