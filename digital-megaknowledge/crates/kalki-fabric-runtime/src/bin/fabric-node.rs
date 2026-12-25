//! Minimal executable KALKI fabric peer: one authenticated QUIC ingress per run.
//! Provision private keys and certificate authorities out-of-band. Key files
//! contain 32-byte Ed25519 seeds encoded as 64 hexadecimal characters.
use anyhow::{bail, Context, Result};
use clap::{Parser, ValueEnum};
use ed25519_dalek::{SigningKey, VerifyingKey};
use kalki_fabric_runtime::{
    identity::{peer_node_id, CertificateBinding, FrameBody, HlcTimestamp, PeerKeyring, SignedFrame},
    transport::{
        accept_authenticated_peer_any, client_endpoint, connect_authenticated_peer,
        receive_and_commit, send_signed_frame, server_endpoint, ReplicationBudget,
    },
    wal::FileWal,
    PROTOCOL_ID,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::{fs, io::BufReader, net::SocketAddr, path::PathBuf, time::{SystemTime, UNIX_EPOCH}};

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode { Serve, Send }

#[derive(Debug, Parser)]
#[command(name = "fabric-node", about = "Authenticated KALKI 01101983 QUIC fabric peer")]
struct Args {
    #[arg(long, value_enum)]
    mode: Mode,
    #[arg(long, default_value = "127.0.0.1:7000")]
    bind: SocketAddr,
    #[arg(long)]
    peer: Option<SocketAddr>,
    #[arg(long, default_value = "localhost")]
    server_name: String,
    #[arg(long)]
    local_peer_id: u64,
    #[arg(long, default_value_t = 1)]
    local_epoch: u64,
    #[arg(long)]
    local_key_hex_file: PathBuf,
    #[arg(long)]
    remote_peer_id: u64,
    #[arg(long, default_value_t = 1)]
    remote_epoch: u64,
    #[arg(long)]
    remote_public_key_hex_file: PathBuf,
    #[arg(long)]
    certificate_pem: PathBuf,
    #[arg(long)]
    private_key_pem: PathBuf,
    #[arg(long)]
    pinned_ca_pem: PathBuf,
    #[arg(long, default_value = "fabric-ingress.wal")]
    wal: PathBuf,
    #[arg(long, default_value = "hello from KALKI fabric")]
    payload: String,
    #[arg(long, default_value_t = 1)]
    nonce: u64,
    #[arg(long, default_value_t = 1)]
    frames: u32,
}

fn read_hex32(path: &PathBuf) -> Result<[u8; 32]> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    let bytes = hex::decode(text.trim()).with_context(|| format!("decode hex key {}", path.display()))?;
    bytes.try_into().map_err(|v: Vec<u8>| anyhow::anyhow!(
        "{} must contain exactly 32 decoded bytes, got {}", path.display(), v.len()))
}

fn read_certificates(path: &PathBuf) -> Result<Vec<CertificateDer<'static>>> {
    let file = fs::File::open(path).with_context(|| format!("open certificate {}", path.display()))?;
    let certs = rustls_pemfile::certs(&mut BufReader::new(file))
        .collect::<std::io::Result<Vec<_>>>()
        .context("parse PEM certificates")?;
    if certs.is_empty() { bail!("certificate file contains no certificates"); }
    Ok(certs)
}

fn read_private_key(path: &PathBuf) -> Result<PrivateKeyDer<'static>> {
    let file = fs::File::open(path).with_context(|| format!("open private key {}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))
        .context("parse PEM private key")?
        .context("private key PEM contains no supported key")
}

fn peer_keyring(peer_id: u64, epoch: u64, public_key: [u8; 32]) -> Result<PeerKeyring> {
    let mut keyring = PeerKeyring::default();
    keyring.register_peer(peer_id, epoch, VerifyingKey::from_bytes(&public_key)?)
        .context("register provisioned remote peer key")?;
    Ok(keyring)
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    anyhow::ensure!(args.local_epoch > 0 && args.remote_epoch > 0, "peer epochs must be non-zero");
    anyhow::ensure!(args.nonce > 0, "frame nonce must be non-zero");
    anyhow::ensure!(args.frames > 0 && args.frames <= 4_096, "frame count must be between 1 and 4096");
    args.nonce.checked_add(args.frames as u64 - 1).context("frame nonce range overflow")?;
    let local_seed = read_hex32(&args.local_key_hex_file)?;
    let remote_public = read_hex32(&args.remote_public_key_hex_file)?;
    let signing_key = SigningKey::from_bytes(&local_seed);
    let certificates = read_certificates(&args.certificate_pem)?;
    let leaf = certificates.first().context("local leaf certificate missing")?.clone();
    let private_key = read_private_key(&args.private_key_pem)?;
    let ca = read_certificates(&args.pinned_ca_pem)?.into_iter().next()
        .context("pinned CA certificate missing")?;
    let local_binding = CertificateBinding::sign(
        args.local_peer_id, args.local_epoch, leaf.as_ref(), &signing_key,
    );

    match args.mode {
        Mode::Serve => {
            let mut keyring = peer_keyring(args.remote_peer_id, args.remote_epoch, remote_public)?;
            let (mut wal, recovered) = FileWal::open_and_recover(&args.wal, &mut keyring)
                .context("open and authenticate ingress WAL")?;
            eprintln!("recovered {} authenticated ingress frames", recovered.len());
            let endpoint = server_endpoint(args.bind, certificates, private_key, ca)
                .context("start TLS 1.3 mutual-auth QUIC server")?;
            let (connection, peer_id, epoch) =
                accept_authenticated_peer_any(&endpoint, &local_binding, &mut keyring).await?;
            anyhow::ensure!(peer_id == args.remote_peer_id && epoch == args.remote_epoch,
                "authenticated peer does not match configured peer identity/epoch");
            let mut budget = ReplicationBudget::default();
            loop {
                match receive_and_commit(&connection, &mut keyring, &mut budget, &mut wal).await {
                    Ok((offset, committed)) => println!(
                        "committed peer={} epoch={} nonce={} wal_offset={} digest={}",
                        committed.peer_id, committed.key_epoch, committed.nonce, offset, hex::encode(committed.digest)),
                    Err(error) => {
                        eprintln!("peer session ended or frame rejected: {error:#}");
                        break;
                    }
                }
            }
            connection.close(0_u32.into(), b"peer session complete");
            endpoint.close(0_u32.into(), b"server session complete");
        }
        Mode::Send => {
            let remote = args.peer.context("--peer is required in send mode")?;
            let mut keyring = peer_keyring(args.remote_peer_id, args.remote_epoch, remote_public)?;
            let endpoint = client_endpoint(args.bind, ca, certificates, private_key)
                .context("start TLS 1.3 mutual-auth QUIC client")?;
            let connection = connect_authenticated_peer(
                &endpoint, remote, &args.server_name, &local_binding,
                args.remote_peer_id, args.remote_epoch, &mut keyring,
            ).await.context("connect and authenticate remote peer")?;
            let now_ms = SystemTime::now().duration_since(UNIX_EPOCH)
                .context("system clock precedes Unix epoch")?.as_millis()
                .try_into().context("system timestamp exceeds u64")?;
            let mut budget = ReplicationBudget::default();
            let mut previous_digest = [0u8; 32];
            for index in 0..args.frames {
                let nonce = args.nonce + index as u64;
                let frame = SignedFrame::sign(FrameBody {
                    protocol: PROTOCOL_ID,
                    peer_id: args.local_peer_id,
                    key_epoch: args.local_epoch,
                    nonce,
                    timestamp: HlcTimestamp {
                        wall_time_ms: now_ms,
                        logical_counter: index,
                        node_id: peer_node_id(args.local_peer_id),
                    },
                    previous_digest,
                    payload: args.payload.as_bytes().to_vec(),
                }, &signing_key).context("sign outbound application frame")?;
                previous_digest = frame.digest().context("compute signed frame predecessor digest")?;
                send_signed_frame(&connection, &frame, &mut budget).await
                    .context("send signed frame over authenticated QUIC")?;
                println!("sent peer={} epoch={} nonce={}", args.local_peer_id, args.local_epoch, nonce);
            }
            connection.close(0_u32.into(), b"frames sent");
            endpoint.close(0_u32.into(), b"client session complete");
        }
    }
    Ok(())
}
