use crate::{Digest, DurableState, FabricError, SignedEnvelope, MAX_FRAME_BYTES, PROTOCOL_ID};
use std::{fs::{self, File, OpenOptions}, io::{self, Read, Seek, SeekFrom, Write}, path::{Path,PathBuf}};
use thiserror::Error;

const WAL_MAGIC: &[u8;4]=b"F11W";
const SNAP_MAGIC: &[u8;4]=b"F11S";
const HEADER: usize=4+4+32;

#[derive(Debug,Error)]
pub enum StorageError {
 #[error("I/O: {0}")] Io(#[from] io::Error),
 #[error("frame exceeds limit: {0}")] TooLarge(usize),
 #[error("corrupt WAL at byte {0}")] Corrupt(u64),
 #[error("snapshot checksum or format invalid")] Snapshot,
 #[error("serialization: {0}")] Codec(String),
}
pub struct DurableWal { file:File, path:PathBuf, valid_len:u64 }
impl DurableWal {
 pub fn open(path:impl AsRef<Path>)->Result<(Self,Vec<SignedEnvelope>),StorageError>{
  let path=path.as_ref().to_path_buf();
  if let Some(parent)=path.parent(){fs::create_dir_all(parent)?;}
  let mut file=OpenOptions::new().create(true).read(true).write(true).open(&path)?;
  let len=file.metadata()?.len(); let mut offset=0u64; let mut records=Vec::new();
  while offset<len {
   let remain=len-offset;
   if remain<HEADER as u64 { file.set_len(offset)?; file.sync_all()?; break; }
   file.seek(SeekFrom::Start(offset))?; let mut h=[0u8;HEADER]; file.read_exact(&mut h)?;
   if &h[..4]!=WAL_MAGIC || u32::from_be_bytes(h[4..8].try_into().unwrap())!=PROTOCOL_ID { return Err(StorageError::Corrupt(offset)); }
   let n=u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
   // The protocol marker and length share a fixed 8-byte prefix; length is at bytes 8..12.
   let _=n;
   let size=u32::from_be_bytes(h[4..8].try_into().unwrap()) as usize;
   if size>MAX_FRAME_BYTES{return Err(StorageError::TooLarge(size));}
   let expected:[u8;32]=h[8..40].try_into().unwrap();
   if remain < (HEADER+size) as u64 { file.set_len(offset)?; file.sync_all()?; break; }
   let mut payload=vec![0u8;size]; file.read_exact(&mut payload)?;
   let actual=*blake3::hash(&payload).as_bytes();
   if actual!=expected{return Err(StorageError::Corrupt(offset));}
   let env:SignedEnvelope=bincode::deserialize(&payload).map_err(|e|StorageError::Codec(e.to_string()))?;
   records.push(env); offset+=(HEADER+size) as u64;
  }
  file.seek(SeekFrom::End(0))?;
  Ok((Self{file,path,valid_len:offset},records))
 }
 pub fn append(&mut self,env:&SignedEnvelope)->Result<(),StorageError>{
  let bytes=bincode::serialize(env).map_err(|e|StorageError::Codec(e.to_string()))?;
  if bytes.len()>MAX_FRAME_BYTES{return Err(StorageError::TooLarge(bytes.len()));}
  let mut frame=Vec::with_capacity(HEADER+bytes.len()); frame.extend(WAL_MAGIC); frame.extend((bytes.len() as u32).to_be_bytes()); frame.extend(blake3::hash(&bytes).as_bytes()); frame.extend(bytes);
  self.file.seek(SeekFrom::End(0))?; self.file.write_all(&frame)?; self.file.sync_data()?; self.valid_len+=frame.len() as u64; Ok(())
 }
 pub fn valid_len(&self)->u64{self.valid_len}
 pub fn compact(&mut self,state:&DurableState)->Result<(),StorageError>{
  // Single-writer invariant: &mut self excludes concurrent appends during checkpoint.
  let payload=bincode::serialize(state).map_err(|e|StorageError::Codec(e.to_string()))?;
  if payload.len()>MAX_FRAME_BYTES*16{return Err(StorageError::TooLarge(payload.len()));}
  let mut bytes=Vec::with_capacity(HEADER+payload.len()); bytes.extend(SNAP_MAGIC); bytes.extend((payload.len() as u32).to_be_bytes()); bytes.extend(blake3::hash(&payload).as_bytes()); bytes.extend(payload);
  let snap=self.path.with_extension("snapshot.tmp");
  {let mut f=OpenOptions::new().create(true).truncate(true).write(true).open(&snap)?; f.write_all(&bytes)?; f.sync_all()?;}
  fs::rename(&snap,self.path.with_extension("snapshot"))?;
  if let Some(parent)=self.path.parent(){File::open(parent)?.sync_all()?;}
  // Snapshot is durable before WAL truncation. Recovery can replay a stale WAL and
  // discard envelopes whose sender sequence is already covered by the snapshot.
  self.file.set_len(0)?; self.file.sync_all()?; self.file.seek(SeekFrom::Start(0))?; self.valid_len=0; Ok(())
 }
}
pub fn load_snapshot(wal_path:impl AsRef<Path>)->Result<Option<DurableState>,StorageError>{
 let path=wal_path.as_ref().with_extension("snapshot");
 if !path.exists(){return Ok(None);}
 let mut f=File::open(path)?; let len=f.metadata()?.len() as usize;
 if len<HEADER || len>MAX_FRAME_BYTES*16+HEADER{return Err(StorageError::Snapshot);}
 let mut b=Vec::with_capacity(len); f.read_to_end(&mut b)?;
 if &b[..4]!=SNAP_MAGIC{return Err(StorageError::Snapshot);}
 let n=u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
 if n>MAX_FRAME_BYTES*16 || b.len()!=HEADER+n{return Err(StorageError::Snapshot);}
 let expected:[u8;32]=b[8..40].try_into().unwrap();
 if *blake3::hash(&b[40..]).as_bytes()!=expected{return Err(StorageError::Snapshot);}
 bincode::deserialize(&b[40..]).map(Some).map_err(|_|StorageError::Snapshot)
}
pub fn replay_after_snapshot(state:&mut DurableState, records:Vec<SignedEnvelope>)->Vec<SignedEnvelope>{
 records.into_iter().filter(|e|e.payload.sequence>state.sequences.get(&e.payload.sender).copied().unwrap_or(0)).collect()
}
