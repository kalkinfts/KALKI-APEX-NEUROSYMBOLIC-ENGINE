use kalki_mesh::SovereignLedger;
use std::{env, process::ExitCode};

fn usage() {
    eprintln!("KALKI Sovereign Node\n\nUSAGE:\n  kalki-sovereign-node init <ledger.redb>\n  kalki-sovereign-node verify <ledger.redb>\n  kalki-sovereign-node head <ledger.redb>");
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(|| "missing command".to_string())?;
    let path = args.next().ok_or_else(|| "missing ledger path".to_string())?;
    if args.next().is_some() {
        return Err("unexpected extra argument".into());
    }
    let ledger = SovereignLedger::open(&path).map_err(|e| format!("ledger open failed: {e:?}"))?;
    match command.as_str() {
        "init" => {
            let head = ledger.head().map_err(|e| format!("ledger head failed: {e:?}"))?;
            println!("INITIALIZED sequence={} root={}", head.sequence, hex::encode(head.root));
        }
        "verify" => {
            let head = ledger.verify_chain().map_err(|e| format!("chain verification failed: {e:?}"))?;
            println!("VERIFIED sequence={} root={}", head.sequence, hex::encode(head.root));
        }
        "head" => {
            let head = ledger.head().map_err(|e| format!("ledger head failed: {e:?}"))?;
            println!("sequence={} root={}", head.sequence, hex::encode(head.root));
        }
        _ => return Err(format!("unknown command: {command}")),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            usage();
            eprintln!("ERROR: {error}");
            ExitCode::FAILURE
        }
    }
}
