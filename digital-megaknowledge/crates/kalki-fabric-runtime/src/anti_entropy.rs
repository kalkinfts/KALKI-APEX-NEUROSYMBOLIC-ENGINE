//! Authenticated contiguous MMR range transfer for the 01101983 fabric.
//! Transport the resulting canonical bytes inside an already authenticated
//! SignedFrame/QUIC stream; this module verifies range completeness and proofs.
use anyhow::{ensure, Context, Result};
use kalki_merkle_db::mmr::{MerkleMountainRange, MmrProof};
use serde::{Deserialize, Serialize};

pub const MAX_RANGE_ENTRIES: usize = 1_024;
pub const RANGE_DOMAIN: &[u8] = b"KALKI-01101983-MMR-RANGE-V1\0";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticatedRangeEntry {
    pub index: u64,
    pub value: Vec<u8>,
    pub proof: MmrProof,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthenticatedMerkleRange {
    pub protocol: u64,
    pub root: [u8; 32],
    pub total_leaves: u64,
    pub start: u64,
    pub end_exclusive: u64,
    pub entries: Vec<AuthenticatedRangeEntry>,
}

impl AuthenticatedMerkleRange {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.protocol == crate::PROTOCOL_ID, "Merkle range protocol mismatch");
        ensure!(self.entries.len() <= MAX_RANGE_ENTRIES, "Merkle range exceeds entry budget");
        ensure!(self.start < self.end_exclusive, "Merkle range must be non-empty");
        ensure!(self.end_exclusive <= self.total_leaves, "Merkle range exceeds committed MMR length");
        ensure!(self.end_exclusive - self.start == self.entries.len() as u64,
            "Merkle range is not a complete contiguous interval");
        for (offset, entry) in self.entries.iter().enumerate() {
            let expected = self.start.checked_add(offset as u64).context("range index overflow")?;
            ensure!(entry.index == expected, "Merkle range contains a gap, duplicate, or reordered entry");
            ensure!(entry.proof.leaf_index == entry.index, "MMR proof index does not match range entry");
            ensure!(peak_leaf_count(&entry.proof)? == self.total_leaves,
                "MMR proof commits a different total leaf count");
            ensure!(entry.proof.verify_value(&entry.value, &self.root),
                "MMR inclusion proof rejected");
        }
        Ok(())
    }

    pub fn encode_canonical(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let encoded = postcard::to_allocvec(&(RANGE_DOMAIN, self)).context("encode authenticated Merkle range")?;
        ensure!(encoded.len() <= crate::transport::MAX_SYNC_FRAME_BYTES,
            "authenticated Merkle range exceeds transport frame bound");
        Ok(encoded)
    }

    pub fn decode_canonical(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= crate::transport::MAX_SYNC_FRAME_BYTES,
            "authenticated Merkle range exceeds transport frame bound");
        let (domain, range): (Vec<u8>, Self) = postcard::from_bytes(bytes).context("decode authenticated Merkle range")?;
        ensure!(domain.as_slice() == RANGE_DOMAIN, "Merkle range domain anchor mismatch");
        let canonical = postcard::to_allocvec(&(RANGE_DOMAIN, &range))?;
        ensure!(canonical.as_slice() == bytes, "non-canonical Merkle range encoding");
        range.validate()?;
        Ok(range)
    }
}

/// Send a validated range on a QUIC unidirectional stream. Call only after
/// TLS 1.3 mutual authentication and Ed25519 certificate-binding validation.
pub async fn send_authenticated_range(
    connection: &quinn::Connection,
    range: &AuthenticatedMerkleRange,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let bytes = range.encode_canonical()?;
    let len = u32::try_from(bytes.len()).context("Merkle range frame length overflow")?;
    let mut stream = connection.open_uni().await.context("open Merkle range QUIC stream")?;
    stream.write_all(&len.to_be_bytes()).await.context("write Merkle range length")?;
    stream.write_all(&bytes).await.context("write authenticated Merkle range")?;
    stream.finish().context("finish Merkle range stream")?;
    Ok(())
}

/// Receive a bounded range over an already authenticated QUIC connection.
pub async fn receive_authenticated_range(
    connection: &quinn::Connection,
) -> Result<AuthenticatedMerkleRange> {
    use tokio::io::AsyncReadExt;
    let mut stream = connection.accept_uni().await.context("accept Merkle range QUIC stream")?;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await.context("read Merkle range length")?;
    let len = u32::from_be_bytes(header) as usize;
    ensure!(len > 0 && len <= crate::transport::MAX_SYNC_FRAME_BYTES,
        "Merkle range stream exceeds configured frame bound");
    let mut bytes = vec![0u8; len];
    stream.read_exact(&mut bytes).await.context("read Merkle range payload")?;
    ensure!(stream.read_to_end(1).await?.is_empty(), "Merkle range stream has trailing bytes");
    AuthenticatedMerkleRange::decode_canonical(&bytes)
}

/// Append a verified contiguous range to a local MMR. The local MMR must end
/// exactly at range.start. Each append is durable; after interruption the
/// receiver resumes from its new MMR length using a newly requested suffix.
pub fn append_authenticated_range(
    mmr: &MerkleMountainRange,
    range: &AuthenticatedMerkleRange,
) -> Result<[u8; 32]> {
    range.validate()?;
    ensure!(mmr.len()? == range.start, "local MMR length does not match range start");
    for entry in &range.entries {
        let (root, index) = mmr.append(&entry.value)?;
        ensure!(index == entry.index, "local MMR append index diverged from authenticated range");
        if entry.index + 1 == range.total_leaves {
            ensure!(root == range.root, "reconstructed MMR root differs from authenticated remote root");
        }
    }
    if range.end_exclusive == range.total_leaves {
        ensure!(mmr.root()? == range.root, "completed anti-entropy range did not reconstruct remote root");
    }
    Ok(mmr.root()?)
}

/// Build a bounded contiguous range. Values are fetched from the caller's
/// durable event store because the MMR intentionally stores hashes, not payloads.
pub fn build_authenticated_range<F>(
    mmr: &MerkleMountainRange,
    start: u64,
    end_exclusive: u64,
    mut fetch_value: F,
) -> Result<AuthenticatedMerkleRange>
where
    F: FnMut(u64) -> Result<Vec<u8>>,
{
    let total_leaves = mmr.len()?;
    ensure!(start < end_exclusive, "Merkle range must be non-empty");
    ensure!(end_exclusive <= total_leaves, "requested range exceeds MMR length");
    ensure!(end_exclusive - start <= MAX_RANGE_ENTRIES as u64, "requested range exceeds entry budget");
    let root = mmr.root()?;
    let mut entries = Vec::with_capacity((end_exclusive - start) as usize);
    for index in start..end_exclusive {
        let value = fetch_value(index).with_context(|| format!("fetch durable event at MMR index {index}"))?;
        let proof = mmr.prove(index)?;
        ensure!(proof.verify_value(&value, &root), "durable event does not match MMR leaf at index {index}");
        entries.push(AuthenticatedRangeEntry { index, value, proof });
    }
    let range = AuthenticatedMerkleRange {
        protocol: crate::PROTOCOL_ID, root, total_leaves, start, end_exclusive, entries,
    };
    range.validate()?;
    Ok(range)
}

fn peak_leaf_count(proof: &MmrProof) -> Result<u64> {
    proof.peaks.iter().try_fold(0u64, |sum, peak| {
        let width = 1u64.checked_shl(peak.height as u32).context("MMR peak height overflow")?;
        sum.checked_add(width).context("MMR peak leaf count overflow")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_range_round_trips_and_verifies_contiguous_membership() {
        let dir = tempfile::tempdir().unwrap();
        let mmr = MerkleMountainRange::open(dir.path().join("range.redb")).unwrap();
        let values: Vec<Vec<u8>> = (0..17).map(|i| format!("event-{i}").into_bytes()).collect();
        for value in &values { mmr.append(value).unwrap(); }
        let range = build_authenticated_range(&mmr, 4, 11, |index| Ok(values[index as usize].clone())).unwrap();
        let bytes = range.encode_canonical().unwrap();
        let decoded = AuthenticatedMerkleRange::decode_canonical(&bytes).unwrap();
        assert_eq!(decoded, range);
        assert_eq!(decoded.entries.len(), 7);
    }

    #[test]
    fn rejects_tampering_gaps_reordering_and_wrong_roots() {
        let dir = tempfile::tempdir().unwrap();
        let mmr = MerkleMountainRange::open(dir.path().join("range.redb")).unwrap();
        let values: Vec<Vec<u8>> = (0..8).map(|i| vec![i]).collect();
        for value in &values { mmr.append(value).unwrap(); }
        let valid = build_authenticated_range(&mmr, 1, 5, |i| Ok(values[i as usize].clone())).unwrap();

        let mut tampered = valid.clone();
        tampered.entries[0].value[0] ^= 0xff;
        assert!(tampered.validate().is_err());

        let mut gap = valid.clone();
        gap.entries[1].index = 3;
        assert!(gap.validate().is_err());

        let mut reordered = valid.clone();
        reordered.entries.swap(0, 1);
        assert!(reordered.validate().is_err());

        let mut wrong_root = valid;
        wrong_root.root = [0xA5; 32];
        assert!(wrong_root.validate().is_err());
    }

    #[tokio::test]
    async fn authenticated_quic_peer_transfers_and_reconstructs_merkle_range() {
        use crate::identity::{CertificateBinding, PeerKeyring};
        use crate::transport::{accept_authenticated_peer_any, client_endpoint, connect_authenticated_peer, server_endpoint};
        use ed25519_dalek::SigningKey;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::time::Duration;

        let source_dir = tempfile::tempdir().unwrap();
        let source = MerkleMountainRange::open(source_dir.path().join("source.redb")).unwrap();
        let values: Vec<Vec<u8>> = (0..12).map(|i| format!("quic-event-{i}").into_bytes()).collect();
        for value in &values { source.append(value).unwrap(); }
        let range = build_authenticated_range(&source, 0, 12, |i| Ok(values[i as usize].clone())).unwrap();
        let expected_root = source.root().unwrap();

        let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let client_cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let server_der: CertificateDer<'static> = server_cert.cert.der().clone();
        let client_der: CertificateDer<'static> = client_cert.cert.der().clone();
        let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key_pair.serialize_der()));
        let client_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_cert.key_pair.serialize_der()));
        let server_ep = server_endpoint(
            "127.0.0.1:0".parse().unwrap(), vec![server_der.clone()], server_key, client_der.clone(),
        ).unwrap();
        let client_ep = client_endpoint(
            "127.0.0.1:0".parse().unwrap(), server_der.clone(), vec![client_der.clone()], client_key,
        ).unwrap();
        let server_addr = server_ep.local_addr().unwrap();
        let server_signing = SigningKey::from_bytes(&[0x31; 32]);
        let client_signing = SigningKey::from_bytes(&[0x32; 32]);
        let server_binding = CertificateBinding::sign(11, 1, server_der.as_ref(), &server_signing);
        let client_binding = CertificateBinding::sign(22, 1, client_der.as_ref(), &client_signing);
        let mut server_keyring = PeerKeyring::default();
        server_keyring.register_peer(22, 1, client_signing.verifying_key()).unwrap();
        let mut client_keyring = PeerKeyring::default();
        client_keyring.register_peer(11, 1, server_signing.verifying_key()).unwrap();

        let server_task = tokio::spawn(async move {
            let (connection, peer_id, epoch) =
                accept_authenticated_peer_any(&server_ep, &server_binding, &mut server_keyring).await?;
            anyhow::ensure!((peer_id, epoch) == (22, 1), "unexpected anti-entropy peer");
            let received = receive_authenticated_range(&connection).await?;
            let target_dir = tempfile::tempdir()?;
            let target = MerkleMountainRange::open(target_dir.path().join("target.redb"))?;
            let root = append_authenticated_range(&target, &received)?;
            Ok::<_, anyhow::Error>(root)
        });

        let connection = connect_authenticated_peer(
            &client_ep, server_addr, "localhost", &client_binding, 11, 1, &mut client_keyring,
        ).await.unwrap();
        send_authenticated_range(&connection, &range).await.unwrap();
        // A QUIC CONNECTION_CLOSE aborts outstanding streams, including a
        // unidirectional stream whose FIN has been sent but not yet consumed.
        // Keep the authenticated connection alive until the receiver has
        // accepted and verified the complete range.
        let reconstructed = tokio::time::timeout(Duration::from_secs(10), server_task)
            .await.unwrap().unwrap().unwrap();
        assert_eq!(reconstructed, expected_root);
        connection.close(0_u32.into(), b"test complete");
    }

    #[test]
    fn receiver_reconstructs_remote_root_and_resumes_after_partial_range() {
        let source_dir = tempfile::tempdir().unwrap();
        let target_dir = tempfile::tempdir().unwrap();
        let source = MerkleMountainRange::open(source_dir.path().join("source.redb")).unwrap();
        let target = MerkleMountainRange::open(target_dir.path().join("target.redb")).unwrap();
        let values: Vec<Vec<u8>> = (0..23).map(|i| format!("durable-event-{i}").into_bytes()).collect();
        for value in &values { source.append(value).unwrap(); }

        let first = build_authenticated_range(&source, 0, 9, |i| Ok(values[i as usize].clone())).unwrap();
        append_authenticated_range(&target, &first).unwrap();
        assert_eq!(target.len().unwrap(), 9);

        let suffix = build_authenticated_range(&source, 9, 23, |i| Ok(values[i as usize].clone())).unwrap();
        let reconstructed = append_authenticated_range(&target, &suffix).unwrap();
        assert_eq!(reconstructed, source.root().unwrap());
        assert_eq!(target.root().unwrap(), source.root().unwrap());
    }

    #[test]
    fn builder_rejects_source_store_mismatch_and_oversized_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let mmr = MerkleMountainRange::open(dir.path().join("range.redb")).unwrap();
        mmr.append(b"committed").unwrap();
        assert!(build_authenticated_range(&mmr, 0, 1, |_| Ok(b"forged".to_vec())).is_err());
        assert!(build_authenticated_range(&mmr, 0, 2, |_| Ok(b"missing".to_vec())).is_err());
    }
}
