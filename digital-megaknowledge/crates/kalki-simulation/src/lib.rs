//! Deterministic, seeded network-fault simulation over the real WAL,
//! Datalog evaluator, signed frame codec and durable replay window.
use rand::{Rng,SeedableRng};
use rand_chacha::ChaCha20Rng;

#[derive(Debug,Clone,Copy)]
pub struct FaultConfig { pub drop_rate:f64, pub replay_rate:f64 }
impl FaultConfig {
    pub fn validate(self)->Result<Self,&'static str> {
        if !self.drop_rate.is_finite() || !(0.0..=1.0).contains(&self.drop_rate) { return Err("drop_rate must be in [0,1]"); }
        if !self.replay_rate.is_finite() || !(0.0..=1.0).contains(&self.replay_rate) { return Err("replay_rate must be in [0,1]"); }
        Ok(self)
    }
}
pub struct DeterministicHarness {
    rng:ChaCha20Rng,
    captured_frames:Vec<Vec<u8>>,
    virtual_time_ms:u64,
    max_captured:usize,
}
impl DeterministicHarness {
    pub fn new(seed:u64)->Self {
        Self{rng:ChaCha20Rng::seed_from_u64(seed),captured_frames:Vec::new(),virtual_time_ms:0,max_captured:4096}
    }
    pub fn intercept_outbound(&mut self,frame:Vec<u8>,config:FaultConfig)->Result<Vec<Vec<u8>>,&'static str> {
        let config=config.validate()?;
        if self.captured_frames.len()<self.max_captured { self.captured_frames.push(frame.clone()); }
        if self.rng.gen_bool(config.drop_rate) { return Ok(Vec::new()); }
        let mut delivered=vec![frame];
        if !self.captured_frames.is_empty() && self.rng.gen_bool(config.replay_rate) {
            let index=self.rng.gen_range(0..self.captured_frames.len());
            delivered.push(self.captured_frames[index].clone());
        }
        Ok(delivered)
    }
    pub fn advance_clock(&mut self,delta_ms:u64) { self.virtual_time_ms=self.virtual_time_ms.saturating_add(delta_ms); }
    pub fn virtual_time_ms(&self)->u64 { self.virtual_time_ms }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use kalki_datalog::{Atom,DatalogEngine,Fact,Literal,PatternTerm,Rule,Term};
    use kalki_event_ledger::segmented_wal::SegmentedWal;
    use kalki_transport::{DurableEpochReplay,SignedFrame};
    use std::{collections::BTreeMap,fs};

    fn variable(id:u32)->PatternTerm { PatternTerm::Var(id) }
    fn atom(predicate:u64,terms:Vec<PatternTerm>)->Atom { Atom{predicate,terms} }
    fn base_facts()->Vec<Fact> {
        vec![
            Fact{predicate:1,terms:vec![Term::Symbol(10),Term::Symbol(20)]},
            Fact{predicate:1,terms:vec![Term::Symbol(20),Term::Symbol(30)]},
        ]
    }
    fn add_rules(db:&mut DatalogEngine) {
        db.add_rule(Rule{id:1,head:atom(2,vec![variable(0),variable(1)]),
            body:vec![Literal::Positive(atom(1,vec![variable(0),variable(1)]))]}).unwrap();
        db.add_rule(Rule{id:2,head:atom(2,vec![variable(0),variable(2)]),
            body:vec![Literal::Positive(atom(2,vec![variable(0),variable(1)])),
                      Literal::Positive(atom(1,vec![variable(1),variable(2)]))]}).unwrap();
    }
    fn encode_fact(f:&Fact)->Vec<u8> {
        let mut out=Vec::new(); out.extend_from_slice(&f.predicate.to_be_bytes());
        out.extend_from_slice(&(f.terms.len() as u32).to_be_bytes());
        for term in &f.terms { match term {
            Term::Int(v)=>{out.push(0);out.extend_from_slice(&v.to_be_bytes());}
            Term::Bytes(v)=>{out.push(1);out.extend_from_slice(&(v.len() as u32).to_be_bytes());out.extend_from_slice(v);}
            Term::Symbol(v)=>{out.push(2);out.extend_from_slice(&v.to_be_bytes());}
        }}
        out
    }
    fn decode_fact(bytes:&[u8])->Result<Fact,&'static str> {
        let mut cursor=0usize;
        fn take<'a>(b:&'a[u8],c:&mut usize,n:usize)->Result<&'a[u8],&'static str>{
            let end=c.checked_add(n).ok_or("offset overflow")?;
            if end>b.len(){return Err("truncated fact encoding");}
            let slice=&b[*c..end];*c=end;Ok(slice)
        }
        let predicate=u64::from_be_bytes(take(bytes,&mut cursor,8)?.try_into().map_err(|_|"predicate")?);
        let count=u32::from_be_bytes(take(bytes,&mut cursor,4)?.try_into().map_err(|_|"term count")?) as usize;
        if count>1024{return Err("too many terms");}
        let mut terms=Vec::with_capacity(count);
        for _ in 0..count { let tag=take(bytes,&mut cursor,1)?[0]; terms.push(match tag {
            0=>Term::Int(i64::from_be_bytes(take(bytes,&mut cursor,8)?.try_into().map_err(|_|"integer")?)),
            1=>{let n=u32::from_be_bytes(take(bytes,&mut cursor,4)?.try_into().map_err(|_|"byte length")?) as usize;
                Term::Bytes(take(bytes,&mut cursor,n)?.to_vec())},
            2=>Term::Symbol(u64::from_be_bytes(take(bytes,&mut cursor,8)?.try_into().map_err(|_|"symbol")?)),
            _=>return Err("unknown term tag"),
        });}
        if cursor!=bytes.len(){return Err("trailing fact bytes");}
        Ok(Fact{predicate,terms})
    }

    #[test]
    fn partition_heals_replays_are_rejected_and_datalog_state_converges() {
        let dir=tempfile::tempdir().unwrap();
        let mut source_wal=SegmentedWal::open(dir.path().join("source")).unwrap();
        let mut target_wal=SegmentedWal::open(dir.path().join("target")).unwrap();
        let signing=SigningKey::from_bytes(&[41;32]);
        let trust=BTreeMap::from([(77,signing.verifying_key())]);
        let replay=DurableEpochReplay::open(dir.path().join("replay.redb"),9,trust.clone()).unwrap();

        let mut source=DatalogEngine::new(); add_rules(&mut source);
        let base=base_facts();
        for fact in &base { source.insert_base_fact(fact.clone()); }
        source.run_fixpoint(64).unwrap();
        let expected_root=source.state_root();

        let mut harness=DeterministicHarness::new(0x01101983);
        let partition=FaultConfig{drop_rate:1.0,replay_rate:0.0};
        let mut source_frames=Vec::new();
        for (index,fact) in base.iter().enumerate() {
            let frame=SignedFrame::sign(77,9,index as u64+1,encode_fact(fact),&signing).unwrap();
            let encoded=frame.encode().unwrap();
            source_wal.append(&encoded).unwrap();
            source_frames.push(encoded.clone());
            assert!(harness.intercept_outbound(encoded,partition).unwrap().is_empty());
        }
        assert_eq!(target_wal.entries().len(),0);

        let heal=FaultConfig{drop_rate:0.0,replay_rate:0.0};
        let mut target=DatalogEngine::new(); add_rules(&mut target);
        for bytes in &source_frames {
            for delivered in harness.intercept_outbound(bytes.clone(),heal).unwrap() {
                let frame=SignedFrame::decode(&delivered).unwrap();
                replay.accept_with(&frame, || {
                    target_wal.append(&delivered).map(|_| ())
                        .map_err(|error| std::io::Error::other(format!("{error:?}")))
                }).unwrap();
                target.insert_base_fact(decode_fact(frame.payload()).unwrap());
            }
        }
        target.run_fixpoint(64).unwrap();
        assert_eq!(target.state_root(),expected_root);
        assert_eq!(target_wal.entries().len(),2);

        let attack=FaultConfig{drop_rate:0.0,replay_rate:1.0};
        for bytes in source_frames.iter().take(1) {
            let injected=harness.intercept_outbound(bytes.clone(),attack).unwrap();
            assert_eq!(injected.len(),2);
            for duplicate in injected {
                let frame=SignedFrame::decode(&duplicate).unwrap();
                assert!(replay.accept(&frame).is_err());
            }
        }
        drop(replay); drop(source_wal); drop(target_wal);
        let reopened=SegmentedWal::open(dir.path().join("target")).unwrap();
        assert_eq!(reopened.entries().len(),2);
        let replay=DurableEpochReplay::open(dir.path().join("replay.redb"),9,trust).unwrap();
        let duplicate=SignedFrame::decode(&source_frames[0]).unwrap();
        assert!(replay.accept(&duplicate).is_err());
        assert_eq!(fs::read_dir(dir.path().join("target")).unwrap().count(),1);
    }

    #[test]
    fn wal_append_survives_crash_before_replay_watermark_commit() {
        let dir=tempfile::tempdir().unwrap();
        let wal_dir=dir.path().join("partition");
        let replay_path=dir.path().join("replay.redb");
        let signing=SigningKey::from_bytes(&[63;32]);
        let trust=BTreeMap::from([(63,signing.verifying_key())]);
        let frame=SignedFrame::sign(63,9,1,b"crash-boundary".to_vec(),&signing).unwrap();
        let encoded=frame.encode().unwrap();
        let mut wal=SegmentedWal::open(&wal_dir).unwrap();
        let replay=DurableEpochReplay::open(&replay_path,9,trust.clone()).unwrap();

        // Simulate process death after fsync append but before replay DB commit.
        let failed=replay.accept_with(&frame, || {
            wal.append(&encoded).map(|_| ())
                .map_err(|error| std::io::Error::other(format!("{error:?}")))?;
            Err(std::io::Error::other("simulated crash before replay commit"))
        });
        assert!(failed.is_err());
        drop(replay);
        drop(wal);

        // Restart: WAL recovery preserves the event; replay admission can rebuild
        // the watermark from that durable record without losing the event.
        let recovered=SegmentedWal::open(&wal_dir).unwrap();
        assert_eq!(recovered.entries().len(),1);
        assert_eq!(recovered.entries()[0].payload,encoded);
        let replay=DurableEpochReplay::open(&replay_path,9,trust).unwrap();
        replay.accept(&SignedFrame::decode(&recovered.entries()[0].payload).unwrap()).unwrap();
        assert!(replay.accept(&frame).is_err());
    }

    #[test]
    fn rejects_invalid_fault_probabilities_and_clock_overflow_saturates() {
        let mut harness=DeterministicHarness::new(1);
        assert!(harness.intercept_outbound(vec![1],FaultConfig{drop_rate:f64::NAN,replay_rate:0.0}).is_err());
        harness.advance_clock(u64::MAX); harness.advance_clock(1);
        assert_eq!(harness.virtual_time_ms(),u64::MAX);
    }
}


#[cfg(test)]
mod knowledge_partition_fault_tests {
    use super::*;
    use kalki_datalog::{Atom, Fact, Literal, PatternTerm, Rule, Term};
    use kalki_partitioned_ledger::KnowledgePartition;

    fn rules() -> Vec<Rule> {
        let x = PatternTerm::Var(0);
        let y = PatternTerm::Var(1);
        let z = PatternTerm::Var(2);
        vec![
            Rule {
                id: 1,
                head: Atom { predicate: 2, terms: vec![x.clone(), y.clone()] },
                body: vec![Literal::Positive(Atom { predicate: 1, terms: vec![x.clone(), y.clone()] })],
            },
            Rule {
                id: 2,
                head: Atom { predicate: 2, terms: vec![x.clone(), z.clone()] },
                body: vec![
                    Literal::Positive(Atom { predicate: 2, terms: vec![x.clone(), y.clone()] }),
                    Literal::Positive(Atom { predicate: 1, terms: vec![y, z] }),
                ],
            },
        ]
    }

    fn edge(from: u64, to: u64) -> Fact {
        Fact { predicate: 1, terms: vec![Term::Symbol(from), Term::Symbol(to)] }
    }

    #[test]
    fn seeded_loss_replay_and_partition_heal_converge_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let source_path = dir.path().join("source.redb");
        let target_path = dir.path().join("target.redb");
        let mut source = KnowledgePartition::open(&source_path, 41, "node-a", rules(), 128).unwrap();
        for n in 1..=24 {
            source.append_fact(edge(n, n + 1)).unwrap();
        }
        let source_head = source.head().unwrap();
        let source_events = source.read_range(1, source_head.sequence).unwrap();

        let mut target = KnowledgePartition::open(&target_path, 41, "node-a", rules(), 128).unwrap();
        let mut network = DeterministicHarness::new(0x4b414c4b49);
        let faults = FaultConfig { drop_rate: 0.35, replay_rate: 0.55 };
        for event in &source_events {
            let encoded = bincode::serialize(event).unwrap();
            for delivered in network.intercept_outbound(encoded, faults).unwrap() {
                if let Ok(remote) = bincode::deserialize(&delivered) {
                    let _ = target.apply_remote(&remote);
                }
            }
        }

        // Simulate a process restart while the partition is still divergent.
        drop(target);
        let mut target = KnowledgePartition::open(&target_path, 41, "node-a", rules(), 128).unwrap();
        let next = target.head().unwrap().sequence + 1;
        if next <= source_head.sequence {
            for event in source.read_range(next, source_head.sequence).unwrap() {
                target.apply_remote(&event).unwrap();
            }
        }

        assert_eq!(target.head().unwrap(), source_head);
        assert_eq!(target.state_root(), source.state_root());
        assert_eq!(target.verify_durable_history().unwrap(), source.verify_durable_history().unwrap());
        assert!(target.contains(&Fact {
            predicate: 2,
            terms: vec![Term::Symbol(1), Term::Symbol(25)],
        }));

        // A full retransmission is idempotent after recovery.
        for event in source_events {
            assert!(target.apply_remote(&event).is_ok());
        }
        assert_eq!(target.state_root(), source.state_root());
    }

    #[test]
    fn tampered_remote_event_cannot_advance_partition_state() {
        let dir = tempfile::tempdir().unwrap();
        let mut source = KnowledgePartition::open(dir.path().join("source.redb"), 42, "node-a", rules(), 128).unwrap();
        let mut target = KnowledgePartition::open(dir.path().join("target.redb"), 42, "node-a", rules(), 128).unwrap();
        source.append_fact(edge(7, 8)).unwrap();
        let mut event = source.read_range(1, 1).unwrap().remove(0);
        event.payload[0] ^= 0x80;

        let before_head = target.head().unwrap();
        let before_root = target.state_root();
        assert!(target.apply_remote(&event).is_err());
        assert_eq!(target.head().unwrap(), before_head);
        assert_eq!(target.state_root(), before_root);
    }
}
