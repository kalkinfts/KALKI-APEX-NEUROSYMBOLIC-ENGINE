use kalki_mesh::SovereignLedger;
use kalki_observer::InvariantSpec;
use kalki_pcas_runtime::{ObservationInput, PcasRuntime, RuntimeOutcome};
use std::{env, process::ExitCode};

const DEFAULT_EPOCH: u32 = 1_101_983;

fn usage() {
    eprintln!("KALKI Sovereign Node

USAGE:
  kalki-sovereign-node init <ledger.redb>
  kalki-sovereign-node verify <ledger.redb>
  kalki-sovereign-node head <ledger.redb>
  kalki-sovereign-node pcas-init <pcas.redb> [epoch]
  kalki-sovereign-node pcas-verify <pcas.redb> [epoch]
  kalki-sovereign-node pcas-head <pcas.redb> [epoch]
  kalki-sovereign-node pcas-ingest <pcas.redb> <actor> <timestamp_ns> <stream_id> <idempotency_hex_16> <flow_hex_16> <delta_i128> <closes_flow:true|false> [epoch]

PCAS defaults:
  window=60s, max_events=1024, max_abs_delta=1000000000000,
  closed-flow conservation enabled, retained events=4096");
}

fn parse_epoch(value: Option<&String>) -> Result<u32, String> {
    match value {
        Some(raw) => raw.parse().map_err(|_| format!("invalid epoch: {raw}")),
        None => Ok(DEFAULT_EPOCH),
    }
}

fn runtime_spec() -> InvariantSpec {
    InvariantSpec {
        window_ns: 60_000_000_000,
        max_events_per_window: 1_024,
        max_abs_delta: 1_000_000_000_000,
        require_closed_flow_conservation: true,
        max_retained_events: 4_096,
    }
}

fn parse_id(value: &str, label: &str) -> Result<[u8; 16], String> {
    let bytes = hex::decode(value).map_err(|_| format!("{label} must be 32 hexadecimal characters"))?;
    bytes.try_into().map_err(|_| format!("{label} must decode to exactly 16 bytes"))
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().ok_or_else(|| "missing command".to_string())?;
    let path = args.next().ok_or_else(|| "missing ledger path".to_string())?;

    match command.as_str() {
        "init" | "verify" | "head" => {
            if args.next().is_some() { return Err("unexpected extra argument".into()); }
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
                _ => unreachable!(),
            }
        }
        "pcas-init" | "pcas-verify" | "pcas-head" => {
            let epoch = parse_epoch(args.next().as_ref())?;
            if args.next().is_some() { return Err("unexpected extra argument".into()); }
            let runtime = PcasRuntime::open(&path, epoch, runtime_spec())
                .map_err(|e| format!("PCAS runtime open/recovery failed: {e:#}"))?;
            let head = runtime.verify().map_err(|e| format!("PCAS ledger verification failed: {e:#}"))?;
            match command.as_str() {
                "pcas-init" => println!("PCAS_INITIALIZED epoch={} sequence={} root={}", epoch, head.sequence, hex::encode(head.hash)),
                "pcas-verify" => println!("PCAS_VERIFIED epoch={} sequence={} root={}", epoch, head.sequence, hex::encode(head.hash)),
                "pcas-head" => println!("PCAS_HEAD epoch={} sequence={} root={}", epoch, head.sequence, hex::encode(head.hash)),
                _ => unreachable!(),
            }
        }
        "pcas-ingest" => {
            let actor = args.next().ok_or_else(|| "missing actor".to_string())?;
            let timestamp_ns = args.next().ok_or_else(|| "missing timestamp_ns".to_string())?
                .parse::<u64>().map_err(|_| "timestamp_ns must be an unsigned integer".to_string())?;
            let stream_id = args.next().ok_or_else(|| "missing stream_id".to_string())?;
            let idempotency_key = parse_id(&args.next().ok_or_else(|| "missing idempotency key".to_string())?, "idempotency key")?;
            let flow_id = parse_id(&args.next().ok_or_else(|| "missing flow id".to_string())?, "flow id")?;
            let delta = args.next().ok_or_else(|| "missing delta".to_string())?
                .parse::<i128>().map_err(|_| "delta must be a signed 128-bit integer".to_string())?;
            let closes_flow = match args.next().as_deref() {
                Some("true") => true,
                Some("false") => false,
                _ => return Err("closes_flow must be true or false".into()),
            };
            let epoch = parse_epoch(args.next().as_ref())?;
            if args.next().is_some() { return Err("unexpected extra argument".into()); }
            let runtime = PcasRuntime::open(&path, epoch, runtime_spec())
                .map_err(|e| format!("PCAS runtime open/recovery failed: {e:#}"))?;
            let input = ObservationInput {
                timestamp_ns, stream_id, idempotency_key, flow_id, delta, closes_flow,
            };
            let outcome = runtime.ingest(&actor, input)
                .map_err(|e| format!("PCAS durable ingestion failed: {e:#}"))?;
            match outcome {
                RuntimeOutcome::Admitted { input_frame_sequence, report } =>
                    println!("ADMITTED input_sequence={} observer_sequence={} violations=0", input_frame_sequence, report.sequence),
                RuntimeOutcome::Denied { input_frame_sequence, report } =>
                    println!("DENIED input_sequence={} observer_sequence={} violations={}", input_frame_sequence, report.sequence, report.violations.len()),
                RuntimeOutcome::Invalid { input_frame_sequence, error } =>
                    println!("INVALID input_sequence={} reason={}", input_frame_sequence, error),
            }
            let head = runtime.verify().map_err(|e| format!("post-ingest ledger verification failed: {e:#}"))?;
            println!("LEDGER sequence={} root={}", head.sequence, hex::encode(head.hash));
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
