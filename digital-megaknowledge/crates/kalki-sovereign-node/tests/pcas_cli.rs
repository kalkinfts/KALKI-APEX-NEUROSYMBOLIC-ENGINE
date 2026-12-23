use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_kalki-sovereign-node"))
        .args(args)
        .output()
        .expect("spawn sovereign-node CLI")
}

fn text(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn pcas_cli_persists_replays_and_verifies_across_processes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pcas.redb");
    let path = path.to_str().unwrap();

    let init = run(&["pcas-init", path]);
    assert!(init.status.success(), "{}", String::from_utf8_lossy(&init.stderr));
    assert!(text(&init).contains("PCAS_INITIALIZED"));

    let first = run(&[
        "pcas-ingest", path, "edge-mu", "100", "payments",
        "00000000000000000000000000000001",
        "00000000000000000000000000000007", "50", "false",
    ]);
    assert!(first.status.success(), "{}", String::from_utf8_lossy(&first.stderr));
    assert!(text(&first).contains("ADMITTED"));

    let close = run(&[
        "pcas-ingest", path, "edge-mu", "101", "payments",
        "00000000000000000000000000000002",
        "00000000000000000000000000000007", "-50", "true",
    ]);
    assert!(close.status.success(), "{}", String::from_utf8_lossy(&close.stderr));
    assert!(text(&close).contains("ADMITTED"));

    let duplicate = run(&[
        "pcas-ingest", path, "edge-mu", "102", "payments",
        "00000000000000000000000000000001",
        "00000000000000000000000000000007", "0", "false",
    ]);
    assert!(duplicate.status.success(), "{}", String::from_utf8_lossy(&duplicate.stderr));
    assert!(text(&duplicate).contains("DENIED"));

    let regression = run(&[
        "pcas-ingest", path, "edge-mu", "99", "payments",
        "00000000000000000000000000000004",
        "00000000000000000000000000000007", "0", "false",
    ]);
    assert!(regression.status.success(), "{}", String::from_utf8_lossy(&regression.stderr));
    assert!(text(&regression).contains("INVALID"));

    let verify = run(&["pcas-verify", path]);
    assert!(verify.status.success(), "{}", String::from_utf8_lossy(&verify.stderr));
    assert!(text(&verify).contains("PCAS_VERIFIED"));
}
