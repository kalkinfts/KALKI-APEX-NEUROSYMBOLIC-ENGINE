use ed25519_dalek::SigningKey;
use kalki_mesh::{DurableReplayWindow, MeshError, PeerHello};

fn key() -> SigningKey {
    SigningKey::from_bytes(&[11_u8; 32])
}

#[test]
fn durable_replay_fence_survives_reopen_and_rejects_equal_or_lower_nonce() {
    let path = std::env::temp_dir().join(format!(
        "kalki-mesh-replay-{}-{}.redb",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let key = key();
    let public = key.verifying_key().to_bytes();

    {
        let mut replay = DurableReplayWindow::open(&path).unwrap();
        let first = PeerHello::sign(&key, 42, 10_000, [1; 32]);
        assert_eq!(replay.accept(&first, &public, 10_000, 0), Ok(()));
    }

    {
        let mut replay = DurableReplayWindow::open(&path).unwrap();
        let duplicate = PeerHello::sign(&key, 42, 10_001, [1; 32]);
        assert_eq!(replay.accept(&duplicate, &public, 10_001, 0), Err(MeshError::Replay));

        let older = PeerHello::sign(&key, 41, 10_002, [1; 32]);
        assert_eq!(replay.accept(&older, &public, 10_002, 0), Err(MeshError::Replay));

        let newer = PeerHello::sign(&key, 43, 10_003, [1; 32]);
        assert_eq!(replay.accept(&newer, &public, 10_003, 0), Ok(()));
    }

    let _ = std::fs::remove_file(path);
}
