//! Segmented, append-only partition WAL with hash-chain validation.
//! Only an incomplete final frame is truncated. Complete corruption fails closed.
use blake3::Hasher;
use fs2::FileExt;
use std::{fs::{self,File,OpenOptions},io::{self,Read,Seek,SeekFrom,Write},path::{Path,PathBuf}};

const MAGIC:&[u8;8]=b"KALWAL01";
const FOOTER:&[u8;8]=b"KALWEND1";
const VERSION:u16=1;
const DOMAIN:&[u8]=b"KALKI-01101983-PARTITION-WAL-V1\0";
const HEADER_LEN:u64=50;
const FRAME_FIXED:u64=4+8+32+4+32+8;
const DEFAULT_SEGMENT_BYTES:u64=16*1024*1024;
const MAX_FRAME_BYTES:usize=1024*1024;

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct WalEntry { pub sequence:u64, pub payload:Vec<u8>, pub hash:[u8;32] }
#[derive(Debug)]
pub enum WalError { Io(io::Error), InvalidData(&'static str), FrameTooLarge, SequenceExhausted, Poisoned }
impl From<io::Error> for WalError { fn from(e:io::Error)->Self { Self::Io(e) } }

pub struct SegmentedWal {
    directory:PathBuf, file:File, _writer_lock:File, segment_index:u64, offset:u64,
    segment_bytes:u64, max_frame_bytes:usize, next_sequence:u64, last_hash:[u8;32],
    entries:Vec<WalEntry>, poisoned:bool,
}
impl SegmentedWal {
    pub fn open(path:impl AsRef<Path>)->Result<Self,WalError> {
        Self::open_with_limits(path,DEFAULT_SEGMENT_BYTES,MAX_FRAME_BYTES)
    }
    pub fn open_with_limits(path:impl AsRef<Path>,segment_bytes:u64,max_frame_bytes:usize)->Result<Self,WalError> {
        if segment_bytes < HEADER_LEN+FRAME_FIXED+1 || max_frame_bytes==0 || max_frame_bytes>MAX_FRAME_BYTES
            || segment_bytes < HEADER_LEN+FRAME_FIXED+max_frame_bytes as u64 {
            return Err(WalError::InvalidData("invalid WAL size limits"));
        }
        let directory=path.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;
        // Hold an OS advisory lock for the full writer lifetime. The lock file is
        // intentionally persistent: deleting it could let a second opener lock a
        // different inode while the first process still owns the original inode.
        let writer_lock=OpenOptions::new().create(true).read(true).write(true)
            .truncate(false).open(directory.join(".writer.lock"))?;
        FileExt::try_lock_exclusive(&writer_lock)?;
        let mut indexes=Vec::new();
        for entry in fs::read_dir(&directory)? {
            let entry=entry?; let name=entry.file_name(); let name=name.to_string_lossy();
            if let Some(number)=name.strip_prefix("segment-").and_then(|s|s.strip_suffix(".wal")) {
                if number.len()==20 && number.bytes().all(|b|b.is_ascii_digit()) {
                    indexes.push(number.parse::<u64>().map_err(|_|WalError::InvalidData("invalid segment index"))?);
                }
            }
        }
        indexes.sort_unstable();
        if indexes.is_empty() { create_segment(&directory,0,[0;32])?; indexes.push(0); }
        for (position,index) in indexes.iter().enumerate() {
            if *index != position as u64 { return Err(WalError::InvalidData("segment sequence has a gap")); }
        }
        let mut all=Vec::new(); let mut expected_seq=1u64; let mut previous_segment=[0;32];
        let last_position=indexes.len()-1;
        let mut current_file=None; let mut current_offset=HEADER_LEN;
        for (position,index) in indexes.iter().enumerate() {
            let path=segment_path(&directory,*index);
            let mut file=OpenOptions::new().read(true).write(true).open(&path)?;
            let (header_index,header_previous)=read_segment_header(&mut file)?;
            if header_index!=*index || header_previous!=previous_segment {
                return Err(WalError::InvalidData("segment header chain mismatch"));
            }
            let is_last=position==last_position;
            let file_len=file.metadata()?.len();
            let mut offset=HEADER_LEN;
            let mut segment_last=previous_segment;
            while offset<file_len {
                let remaining=file_len-offset;
                if remaining<4 {
                    if is_last { file.set_len(offset)?; file.sync_all()?; break; }
                    return Err(WalError::InvalidData("incomplete frame length in non-final segment"));
                }
                file.seek(SeekFrom::Start(offset))?;
                let mut len_bytes=[0;4]; file.read_exact(&mut len_bytes)?;
                let payload_len=u32::from_be_bytes(len_bytes) as usize;
                if payload_len==0 || payload_len>max_frame_bytes {
                    return Err(WalError::InvalidData("invalid WAL payload length"));
                }
                let frame_len=FRAME_FIXED.checked_add(payload_len as u64).ok_or(WalError::InvalidData("frame size overflow"))?;
                if remaining<frame_len {
                    if is_last { file.set_len(offset)?; file.sync_all()?; break; }
                    return Err(WalError::InvalidData("incomplete frame in non-final segment"));
                }
                let mut seq_bytes=[0;8]; file.read_exact(&mut seq_bytes)?;
                let sequence=u64::from_be_bytes(seq_bytes);
                let mut prev=[0;32]; file.read_exact(&mut prev)?;
                let mut crc_bytes=[0;4]; file.read_exact(&mut crc_bytes)?;
                let expected_crc=u32::from_be_bytes(crc_bytes);
                let mut payload=vec![0;payload_len]; file.read_exact(&mut payload)?;
                let mut hash=[0;32]; file.read_exact(&mut hash)?;
                let mut footer=[0;8]; file.read_exact(&mut footer)?;
                if footer!=*FOOTER { return Err(WalError::InvalidData("WAL frame footer mismatch")); }
                if sequence!=expected_seq || prev!=segment_last { return Err(WalError::InvalidData("WAL sequence or hash-chain mismatch")); }
                if crc32c::crc32c(&payload)!=expected_crc { return Err(WalError::InvalidData("WAL CRC32C mismatch")); }
                let calculated=frame_hash(sequence,&prev,&payload);
                if calculated!=hash { return Err(WalError::InvalidData("WAL BLAKE3 digest mismatch")); }
                all.push(WalEntry{sequence,payload,hash});
                segment_last=hash;
                expected_seq=expected_seq.checked_add(1).ok_or(WalError::SequenceExhausted)?;
                offset+=frame_len;
            }
            previous_segment=segment_last;
            if is_last { current_offset=offset; current_file=Some(file); }
        }
        let segment_index=*indexes.last().ok_or(WalError::InvalidData("missing WAL segment"))?;
        let mut file=current_file.ok_or(WalError::InvalidData("missing active WAL file"))?;
        file.seek(SeekFrom::Start(current_offset))?;
        Ok(Self { directory,file,_writer_lock:writer_lock,segment_index,offset:current_offset,segment_bytes,max_frame_bytes,next_sequence:expected_seq,
            last_hash:previous_segment,entries:all,poisoned:false })
    }

    pub fn append(&mut self,payload:&[u8])->Result<WalEntry,WalError> {
        if self.poisoned { return Err(WalError::Poisoned); }
        if payload.is_empty() || payload.len()>self.max_frame_bytes { return Err(WalError::FrameTooLarge); }
        let frame_len=FRAME_FIXED+payload.len() as u64;
        if HEADER_LEN+frame_len>self.segment_bytes { return Err(WalError::FrameTooLarge); }
        if self.offset.checked_add(frame_len).ok_or(WalError::InvalidData("WAL offset overflow"))?>self.segment_bytes {
            let next=self.segment_index.checked_add(1).ok_or(WalError::SequenceExhausted)?;
            create_segment(&self.directory,next,self.last_hash)?;
            let mut next_file=OpenOptions::new().read(true).write(true).open(segment_path(&self.directory,next))?;
            next_file.seek(SeekFrom::Start(HEADER_LEN))?;
            self.file=next_file; self.segment_index=next; self.offset=HEADER_LEN;
        }
        let sequence=self.next_sequence;
        let hash=frame_hash(sequence,&self.last_hash,payload);
        let mut frame=Vec::with_capacity(frame_len as usize);
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(&sequence.to_be_bytes());
        frame.extend_from_slice(&self.last_hash);
        frame.extend_from_slice(&crc32c::crc32c(payload).to_be_bytes());
        frame.extend_from_slice(payload); frame.extend_from_slice(&hash); frame.extend_from_slice(FOOTER);
        if let Err(error)=self.file.write_all(&frame).and_then(|_|self.file.sync_data()) {
            self.poisoned=true; return Err(WalError::Io(error));
        }
        let entry=WalEntry{sequence,payload:payload.to_vec(),hash};
        self.offset+=frame_len; self.next_sequence=self.next_sequence.checked_add(1).ok_or(WalError::SequenceExhausted)?;
        self.last_hash=hash; self.entries.push(entry.clone()); Ok(entry)
    }
    pub fn entries(&self)->&[WalEntry] { &self.entries }
    pub fn head(&self)->(u64,[u8;32]) { (self.next_sequence-1,self.last_hash) }
    pub fn active_segment(&self)->u64 { self.segment_index }
}
fn segment_path(directory:&Path,index:u64)->PathBuf { directory.join(format!("segment-{index:020}.wal")) }
fn create_segment(directory:&Path,index:u64,previous:[u8;32])->Result<(),WalError> {
    let path=segment_path(directory,index);
    let mut file=OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(MAGIC)?; file.write_all(&VERSION.to_be_bytes())?;
    file.write_all(&index.to_be_bytes())?; file.write_all(&previous)?; file.sync_all()?;
    sync_directory(directory)?;
    Ok(())
}
fn sync_directory(directory:&Path)->Result<(),WalError> {
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = directory;
    Ok(())
}
fn read_segment_header(file:&mut File)->Result<(u64,[u8;32]),WalError> {
    file.seek(SeekFrom::Start(0))?;
    let mut magic=[0;8]; file.read_exact(&mut magic)?;
    if &magic!=MAGIC { return Err(WalError::InvalidData("WAL segment magic mismatch")); }
    let mut version=[0;2]; file.read_exact(&mut version)?;
    if u16::from_be_bytes(version)!=VERSION { return Err(WalError::InvalidData("unsupported WAL segment version")); }
    let mut index=[0;8]; file.read_exact(&mut index)?;
    let mut previous=[0;32]; file.read_exact(&mut previous)?;
    Ok((u64::from_be_bytes(index),previous))
}
fn frame_hash(sequence:u64,previous:&[u8;32],payload:&[u8])->[u8;32] {
    let mut h=Hasher::new(); h.update(DOMAIN); h.update(&sequence.to_be_bytes()); h.update(previous);
    h.update(&(payload.len() as u64).to_be_bytes()); h.update(payload); *h.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    #[test]
    fn reopens_and_rotates_segments_in_sequence() {
        let dir=tempdir().unwrap(); let mut wal=SegmentedWal::open_with_limits(dir.path(),220,64).unwrap();
        for i in 0..8 { wal.append(format!("entry-{i}").as_bytes()).unwrap(); }
        assert!(wal.active_segment()>0); let expected=wal.head(); drop(wal);
        let reopened=SegmentedWal::open_with_limits(dir.path(),220,64).unwrap();
        assert_eq!(reopened.entries().len(),8); assert_eq!(reopened.head(),expected);
    }
    #[test]
    fn truncates_only_incomplete_final_frame() {
        let dir=tempdir().unwrap(); let mut wal=SegmentedWal::open(dir.path()).unwrap();
        wal.append(b"durable").unwrap(); let active=segment_path(dir.path(),0); drop(wal);
        OpenOptions::new().append(true).open(&active).unwrap().write_all(&[0,0,0,20,1,2]).unwrap();
        let recovered=SegmentedWal::open(dir.path()).unwrap();
        assert_eq!(recovered.entries().len(),1);
        assert_eq!(recovered.entries()[0].payload,b"durable");
    }
    #[test]
    fn complete_corruption_fails_closed() {
        let dir=tempdir().unwrap(); let mut wal=SegmentedWal::open(dir.path()).unwrap();
        wal.append(b"integrity").unwrap(); let active=segment_path(dir.path(),0); drop(wal);
        let mut bytes=fs::read(&active).unwrap(); let last=bytes.len()-9; bytes[last]^=1; fs::write(&active,bytes).unwrap();
        assert!(SegmentedWal::open(dir.path()).is_err());
    }
}
