use crate::{DurableState,SignedEnvelope,StateMachine,MAX_FRAME_BYTES,PROTOCOL_ID};
use std::{fs::{self,File,OpenOptions},io::{self,Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};
use thiserror::Error;
const WAL_MAGIC:&[u8;4]=b"F11W";const SNAP_MAGIC:&[u8;4]=b"F11S";
const WAL_HEADER:usize=4+4+4+32;const SNAP_HEADER:usize=4+4+32;
#[derive(Debug,Error)]pub enum StorageError{
 #[error("I/O: {0}")]Io(#[from]io::Error),#[error("frame exceeds limit: {0}")]TooLarge(usize),
 #[error("corrupt WAL at byte {0}")]Corrupt(u64),#[error("snapshot checksum or format invalid")]Snapshot,
 #[error("serialization: {0}")]Codec(String),#[error("replay rejected: {0}")]Replay(String),
}
pub struct DurableWal{file:File,path:PathBuf,valid_len:u64}
impl DurableWal{
 pub fn open(path:impl AsRef<Path>)->Result<(Self,Vec<SignedEnvelope>),StorageError>{
  let path=path.as_ref().to_path_buf();if let Some(p)=path.parent().filter(|p|!p.as_os_str().is_empty()){fs::create_dir_all(p)?;}
  let mut file=OpenOptions::new().create(true).read(true).write(true).open(&path)?;
  let len=file.metadata()?.len();let mut offset=0u64;let mut records=Vec::new();
  while offset<len{
   let remain=len-offset;if remain<WAL_HEADER as u64{file.set_len(offset)?;file.sync_all()?;break;}
   file.seek(SeekFrom::Start(offset))?;let mut h=[0u8;WAL_HEADER];file.read_exact(&mut h)?;
   if &h[..4]!=WAL_MAGIC{return Err(StorageError::Corrupt(offset));}
   let size=u32::from_be_bytes(h[4..8].try_into().unwrap())as usize;if size>MAX_FRAME_BYTES{return Err(StorageError::TooLarge(size));}
   if remain<(WAL_HEADER+size)as u64{file.set_len(offset)?;file.sync_all()?;break;}
   let mut payload=vec![0u8;size];file.read_exact(&mut payload)?;
   let crc=u32::from_be_bytes(h[8..12].try_into().unwrap());let digest:[u8;32]=h[12..44].try_into().unwrap();
   if crc32fast::hash(&payload)!=crc||*blake3::hash(&payload).as_bytes()!=digest{return Err(StorageError::Corrupt(offset));}
   let env:SignedEnvelope=bincode::deserialize(&payload).map_err(|e|StorageError::Codec(e.to_string()))?;
   if env.payload.protocol!=PROTOCOL_ID{return Err(StorageError::Corrupt(offset));}
   records.push(env);offset+=(WAL_HEADER+size)as u64;
  }
  file.seek(SeekFrom::End(0))?;Ok((Self{file,path,valid_len:offset},records))
 }
 pub fn append(&mut self,env:&SignedEnvelope)->Result<(),StorageError>{
  let payload=bincode::serialize(env).map_err(|e|StorageError::Codec(e.to_string()))?;
  if payload.len()>MAX_FRAME_BYTES{return Err(StorageError::TooLarge(payload.len()));}
  let mut frame=Vec::with_capacity(WAL_HEADER+payload.len());frame.extend(WAL_MAGIC);frame.extend((payload.len()as u32).to_be_bytes());
  frame.extend(crc32fast::hash(&payload).to_be_bytes());frame.extend(blake3::hash(&payload).as_bytes());frame.extend(payload);
  let start=self.valid_len;self.file.seek(SeekFrom::Start(start))?;
  if let Err(err)=self.file.write_all(&frame).and_then(|_|self.file.sync_data()){
   self.file.set_len(start)?;self.file.sync_all()?;self.file.seek(SeekFrom::End(0))?;return Err(StorageError::Io(err));
  }
  self.valid_len+=frame.len()as u64;Ok(())
 }
 pub fn valid_len(&self)->u64{self.valid_len}
 pub fn compact(&mut self,state:&DurableState)->Result<(),StorageError>{
  let payload=bincode::serialize(state).map_err(|e|StorageError::Codec(e.to_string()))?;
  if payload.len()>MAX_FRAME_BYTES*16{return Err(StorageError::TooLarge(payload.len()));}
  let mut b=Vec::with_capacity(SNAP_HEADER+payload.len());b.extend(SNAP_MAGIC);b.extend((payload.len()as u32).to_be_bytes());b.extend(blake3::hash(&payload).as_bytes());b.extend(payload);
  let tmp=self.path.with_extension("snapshot.tmp");{let mut f=OpenOptions::new().create(true).truncate(true).write(true).open(&tmp)?;f.write_all(&b)?;f.sync_all()?;}
  fs::rename(&tmp,self.path.with_extension("snapshot"))?;if let Some(p)=self.path.parent().filter(|p|!p.as_os_str().is_empty()){File::open(p)?.sync_all()?;}
  // Snapshot rename is durable before WAL truncation. Stale WAL replay is sequence-idempotent.
  self.file.set_len(0)?;self.file.sync_all()?;self.file.seek(SeekFrom::Start(0))?;self.valid_len=0;Ok(())
 }
}
pub fn load_snapshot(wal_path:impl AsRef<Path>)->Result<Option<DurableState>,StorageError>{
 let p=wal_path.as_ref().with_extension("snapshot");if !p.exists(){return Ok(None);}
 let mut f=File::open(p)?;let len=f.metadata()?.len()as usize;if len<SNAP_HEADER||len>MAX_FRAME_BYTES*16+SNAP_HEADER{return Err(StorageError::Snapshot);}
 let mut b=Vec::with_capacity(len);f.read_to_end(&mut b)?;if &b[..4]!=SNAP_MAGIC{return Err(StorageError::Snapshot);}
 let n=u32::from_be_bytes(b[4..8].try_into().unwrap())as usize;if n>MAX_FRAME_BYTES*16||b.len()!=SNAP_HEADER+n{return Err(StorageError::Snapshot);}
 let expected:[u8;32]=b[8..40].try_into().unwrap();if *blake3::hash(&b[SNAP_HEADER..]).as_bytes()!=expected{return Err(StorageError::Snapshot);}
 bincode::deserialize(&b[SNAP_HEADER..]).map(Some).map_err(|_|StorageError::Snapshot)
}
pub fn recover(path:impl AsRef<Path>,machine:&mut StateMachine)->Result<DurableWal,StorageError>{
 if let Some(snapshot)=load_snapshot(path.as_ref())?{
  let bootstrap_trust=machine.durable.trusted_attestations.clone();
  machine.durable=snapshot;machine.durable.trusted_attestations.extend(bootstrap_trust);
 }
 let(wal,mut records)=DurableWal::open(path)?;
 records.sort_by_key(|e|(e.payload.sender,e.payload.sequence));
 for env in records{
  let last=machine.durable.sequences.get(&env.payload.sender).copied().unwrap_or(0);
  if env.payload.sequence<=last {
   let id=env.id().map_err(|e|StorageError::Replay(e.to_string()))?;
   if !machine.durable.envelopes.contains_key(&id){return Err(StorageError::Replay("checkpoint/WAL sequence conflict".into()));}
   continue;
  }
  machine.admit(env).map_err(|e|StorageError::Replay(e.to_string()))?;
 }
 Ok(wal)
}
#[cfg(test)]mod tests{
 use super::*;use crate::{EnvelopePayload,PeerId,ProofNode,Sig64};use ed25519_dalek::{Signer,SigningKey};use std::collections::BTreeSet;
 fn envelope(sk:&SigningKey,seq:u64)->SignedEnvelope{
  let fact=crate::Fact{predicate:"observation".into(),args:vec![]};let node=ProofNode::AttestedObservation{fact,attestation_id:[5;32]};
  let payload=EnvelopePayload{protocol:PROTOCOL_ID,epoch:1,sender:sk.verifying_key().to_bytes(),sequence:seq,proof_dag:vec![node.clone()],target_digest:node.digest()};
  SignedEnvelope{signature:Sig64(sk.sign(&payload.signing_bytes().unwrap()).to_bytes()),payload}
 }
 #[test]fn torn_tail_is_truncated_and_interior_crc_corruption_is_rejected(){
  let d=tempfile::tempdir().unwrap();let p=d.path().join("state.wal");let sk=SigningKey::from_bytes(&[3;32]);let a=envelope(&sk,1);let b=envelope(&sk,2);
  {let(mut w,_)=DurableWal::open(&p).unwrap();w.append(&a).unwrap();w.append(&b).unwrap();}
  let len=fs::metadata(&p).unwrap().len();OpenOptions::new().write(true).open(&p).unwrap().set_len(len-7).unwrap();
  let(mut w,records)=DurableWal::open(&p).unwrap();assert_eq!(records,vec![a.clone()]);w.append(&b).unwrap();drop(w);
  let mut f=OpenOptions::new().write(true).open(&p).unwrap();f.seek(SeekFrom::Start(WAL_HEADER as u64+2)).unwrap();f.write_all(&[0xff]).unwrap();
  assert!(matches!(DurableWal::open(&p),Err(StorageError::Corrupt(0))));
 }
 #[test]fn checkpoint_is_atomic_and_recovery_skips_already_snapshotted_records(){
  let d=tempfile::tempdir().unwrap();let p=d.path().join("state.wal");let sk=SigningKey::from_bytes(&[4;32]);let peer:PeerId=sk.verifying_key().to_bytes();
  let mut peers=BTreeSet::new();peers.insert(peer);let mut state=StateMachine::new(peers);state.trust_attestation([5;32]);
  let e=envelope(&sk,1);state.admit(e.clone()).unwrap();
  let(mut wal,_)=DurableWal::open(&p).unwrap();wal.append(&e).unwrap();wal.compact(&state.durable).unwrap();assert_eq!(wal.valid_len(),0);
  let loaded=load_snapshot(&p).unwrap().unwrap();assert_eq!(loaded.sequences.get(&peer),Some(&1));
  // Simulate crash after snapshot rename but before WAL truncation by restoring stale WAL.
  let stale=d.path().join("stale.wal");let(mut old,_)=DurableWal::open(&stale).unwrap();old.append(&e).unwrap();drop(old);
  let snap=p.with_extension("snapshot");fs::copy(&snap,stale.with_extension("snapshot")).unwrap();
  let mut recovered=StateMachine::new(BTreeSet::from([peer]));recovered.trust_attestation([5;32]);
  let _=recover(&stale,&mut recovered).unwrap();assert_eq!(recovered.durable.sequences.get(&peer),Some(&1));
 }
}
