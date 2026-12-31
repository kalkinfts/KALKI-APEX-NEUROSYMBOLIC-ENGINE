use kalki_event_ledger::segmented_wal::{SegmentedWal, WalError};
use std::io::ErrorKind;
use tempfile::tempdir;

#[test]
fn only_one_process_can_open_a_partition_for_writing() {
    let directory = tempdir().unwrap();
    let first = SegmentedWal::open(directory.path()).unwrap();

    let second = SegmentedWal::open(directory.path());
    assert!(matches!(
        second,
        Err(WalError::Io(ref error)) if error.kind() == ErrorKind::WouldBlock
    ));

    drop(first);
    let reopened = SegmentedWal::open(directory.path()).unwrap();
    assert_eq!(reopened.head().0, 0);
}
