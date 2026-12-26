use fabric_01101983::mesh::{parse_peer_targets, retry_backoff};
use std::time::Duration;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.as_slice() != ["--self-test"] {
        eprintln!("usage: verify-01101983 --self-test");
        std::process::exit(2);
    }
    let peers = parse_peer_targets(&format!(
        "127.0.0.1:9443|ci-peer|{}",
        "11".repeat(32)
    ))?;
    assert_eq!(peers.len(), 1, "pinned peer parser fault check");
    assert_eq!(
        retry_backoff(20, Duration::from_secs(1), Duration::from_secs(32)),
        Duration::from_secs(32),
        "retry backoff must remain capped under repeated failures"
    );
    assert!(parse_peer_targets("127.0.0.1:9443|ci-peer|abcd").is_err(),
        "peer without a full SHA-256 pin must be rejected");
    println!("01101983 deterministic self-checks: PASS");
    Ok(())
}