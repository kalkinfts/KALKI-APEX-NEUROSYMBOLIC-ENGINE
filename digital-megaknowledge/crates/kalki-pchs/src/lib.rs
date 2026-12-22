//! Proof-gated hot-swap primitives. The SSA checker below models mathematical
//! integers only; arbitrary Rust MIR, ownership, aliasing and machine overflow
//! are explicitly outside this first verified subset.

use anyhow::{bail, ensure, Context, Result};
use std::{
    fs,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, ExitStatus, Stdio},
    sync::{atomic::{AtomicU64, Ordering}, Arc, RwLock},
    thread,
    time::{Duration, Instant},
};

static TEMP_ID: AtomicU64 = AtomicU64::new(0);
pub const MAX_MIGRATION_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldMapping { pub source_offset: usize, pub target_offset: usize, pub length: usize }

#[derive(Clone, Debug)]
pub struct MemoryLens { source_len: usize, target_len: usize, mappings: Vec<FieldMapping>, plan_hash: [u8; 32] }

#[derive(Clone, Debug)]
pub struct MigrationReceipt { source_snapshot: Vec<u8>, source_hash: [u8; 32], target_hash: [u8; 32], plan_hash: [u8; 32] }

impl MemoryLens {
    pub fn new(source_len: usize, target_len: usize, mappings: Vec<FieldMapping>) -> Result<Self> {
        ensure!(source_len > 0 && target_len > 0, "memory layouts must be non-empty");
        ensure!(source_len <= MAX_MIGRATION_BYTES && target_len <= MAX_MIGRATION_BYTES,
            "migration layouts exceed the 16 MiB per-buffer safety limit");
        let mut src = Vec::new();
        let mut dst = Vec::new();
        for m in &mappings {
            ensure!(m.length > 0, "zero-length mappings are forbidden");
            let se = m.source_offset.checked_add(m.length).context("source range overflow")?;
            let de = m.target_offset.checked_add(m.length).context("target range overflow")?;
            ensure!(se <= source_len && de <= target_len, "field mapping exceeds memory layout");
            src.push((m.source_offset, se));
            dst.push((m.target_offset, de));
        }
        ensure!(!overlaps(&mut src) && !overlaps(&mut dst), "field mappings overlap");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(source_len as u64).to_le_bytes());
        bytes.extend_from_slice(&(target_len as u64).to_le_bytes());
        let mut sorted = mappings.clone();
        sorted.sort_by_key(|m| (m.source_offset, m.target_offset, m.length));
        for m in &sorted {
            bytes.extend_from_slice(&(m.source_offset as u64).to_le_bytes());
            bytes.extend_from_slice(&(m.target_offset as u64).to_le_bytes());
            bytes.extend_from_slice(&(m.length as u64).to_le_bytes());
        }
        let plan_hash = *blake3::hash(&bytes).as_bytes();
        Ok(Self { source_len, target_len, mappings, plan_hash })
    }

    pub fn plan_hash(&self) -> [u8; 32] { self.plan_hash }

    pub fn migrate(&self, source: &[u8], fill: u8) -> Result<(Vec<u8>, MigrationReceipt)> {
        ensure!(source.len() == self.source_len, "old memory length mismatch");
        let mut target = vec![fill; self.target_len];
        for m in &self.mappings {
            target[m.target_offset..m.target_offset + m.length]
                .copy_from_slice(&source[m.source_offset..m.source_offset + m.length]);
        }
        let receipt = MigrationReceipt {
            source_snapshot: source.to_vec(),
            source_hash: *blake3::hash(source).as_bytes(),
            target_hash: *blake3::hash(&target).as_bytes(),
            plan_hash: self.plan_hash,
        };
        Ok((target, receipt))
    }

    pub fn rollback(&self, current_target: &[u8], receipt: &MigrationReceipt) -> Result<Vec<u8>> {
        ensure!(receipt.plan_hash == self.plan_hash, "receipt belongs to another migration plan");
        ensure!(current_target.len() == self.target_len, "new memory length mismatch");
        ensure!(*blake3::hash(current_target).as_bytes() == receipt.target_hash,
            "target drift detected; rollback refused");
        ensure!(receipt.source_snapshot.len() == self.source_len, "rollback snapshot length mismatch");
        ensure!(*blake3::hash(&receipt.source_snapshot).as_bytes() == receipt.source_hash,
            "rollback snapshot integrity failure");
        Ok(receipt.source_snapshot.clone())
    }
}
fn overlaps(ranges: &mut [(usize, usize)]) -> bool {
    ranges.sort_unstable();
    ranges.windows(2).any(|w| w[1].0 < w[0].1)
}

#[derive(Clone, Debug)]
pub enum IntExpr { Var(String), Const(i64), Add(Box<IntExpr>, Box<IntExpr>), Sub(Box<IntExpr>, Box<IntExpr>), Mul(Box<IntExpr>, Box<IntExpr>) }
#[derive(Clone, Debug)]
pub enum BoolExpr { Eq(IntExpr, IntExpr), Le(IntExpr, IntExpr), Lt(IntExpr, IntExpr), Ge(IntExpr, IntExpr), Gt(IntExpr, IntExpr), And(Vec<BoolExpr>), Not(Box<BoolExpr>) }

#[derive(Clone, Debug)]
pub struct SsaObligation { vars: Vec<String>, assumptions: Vec<BoolExpr>, post: BoolExpr }
impl SsaObligation {
    pub fn new(vars: Vec<String>, assumptions: Vec<BoolExpr>, post: BoolExpr) -> Result<Self> {
        let mut seen = std::collections::HashSet::new();
        for v in &vars {
            ensure!(valid_symbol(v), "invalid symbolic variable");
            ensure!(seen.insert(v), "duplicate symbolic variable");
        }
        let value = Self { vars, assumptions, post };
        value.validate()?;
        Ok(value)
    }
    fn validate(&self) -> Result<()> {
        for a in &self.assumptions { check_bool(a, &self.vars)?; }
        check_bool(&self.post, &self.vars)
    }
    pub fn to_smt2(&self) -> Result<String> {
        self.validate()?;
        let mut s = String::from("(set-logic QF_NIA)\n");
        for v in &self.vars { s.push_str(&format!("(declare-const {v} Int)\n")); }
        for a in &self.assumptions { s.push_str(&format!("(assert {})\n", bool_smt(a))); }
        s.push_str(&format!("(assert (not {}))\n(check-sat)\n", bool_smt(&self.post)));
        Ok(s)
    }
}
fn valid_symbol(s: &str) -> bool {
    let mut c=s.chars();
    matches!(c.next(),Some(x) if x=='_' || x.is_ascii_alphabetic())
        && c.all(|x| x=='_' || x.is_ascii_alphanumeric())
}
fn check_int(e:&IntExpr, vars:&[String])->Result<()> {
    match e {
        IntExpr::Var(v)=>ensure!(vars.contains(v),"undeclared SSA symbol: {v}"),
        IntExpr::Const(_)=>{},
        IntExpr::Add(a,b)|IntExpr::Sub(a,b)|IntExpr::Mul(a,b)=>{check_int(a,vars)?;check_int(b,vars)?;}
    } Ok(())
}
fn check_bool(e:&BoolExpr,vars:&[String])->Result<()> {
    match e {
        BoolExpr::Eq(a,b)|BoolExpr::Le(a,b)|BoolExpr::Lt(a,b)|BoolExpr::Ge(a,b)|BoolExpr::Gt(a,b)=>{check_int(a,vars)?;check_int(b,vars)?;}
        BoolExpr::And(xs)=>{ensure!(!xs.is_empty(),"empty conjunction");for x in xs{check_bool(x,vars)?;}}
        BoolExpr::Not(x)=>check_bool(x,vars)?,
    } Ok(())
}
fn int_smt(e:&IntExpr)->String {
    match e {
        IntExpr::Var(v)=>v.clone(), IntExpr::Const(n)=>n.to_string(),
        IntExpr::Add(a,b)=>format!("(+ {} {})",int_smt(a),int_smt(b)),
        IntExpr::Sub(a,b)=>format!("(- {} {})",int_smt(a),int_smt(b)),
        IntExpr::Mul(a,b)=>format!("(* {} {})",int_smt(a),int_smt(b)),
    }
}
fn bool_smt(e:&BoolExpr)->String {
    match e {
        BoolExpr::Eq(a,b)=>format!("(= {} {})",int_smt(a),int_smt(b)),
        BoolExpr::Le(a,b)=>format!("(<= {} {})",int_smt(a),int_smt(b)),
        BoolExpr::Lt(a,b)=>format!("(< {} {})",int_smt(a),int_smt(b)),
        BoolExpr::Ge(a,b)=>format!("(>= {} {})",int_smt(a),int_smt(b)),
        BoolExpr::Gt(a,b)=>format!("(> {} {})",int_smt(a),int_smt(b)),
        BoolExpr::And(xs)=>format!("(and {})",xs.iter().map(bool_smt).collect::<Vec<_>>().join(" ")),
        BoolExpr::Not(x)=>format!("(not {})",bool_smt(x)),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SolverOutcome { Unsat, Sat, Unknown }
#[derive(Clone, Debug)]
pub struct SolverReport { pub outcome: SolverOutcome, pub transcript: String, pub obligation_hash: [u8;32] }
#[derive(Clone, Debug)]
pub struct Z3Runner { executable: PathBuf, timeout: Duration }
impl Z3Runner {
    pub fn new(executable: impl Into<PathBuf>, timeout: Duration)->Self{Self{executable:executable.into(),timeout}}
    pub fn check(&self, obligation:&SsaObligation)->Result<SolverReport>{
        let smt=obligation.to_smt2()?;
        let hash=*blake3::hash(smt.as_bytes()).as_bytes();
        let out=run_process(&self.executable,&["-in".into(),"-smt2".into()],Some(smt.as_bytes()),self.timeout)?;
        ensure!(out.status.success(),"Z3 failed: {}",out.stderr);
        let first=out.stdout.lines().find(|l|!l.trim().is_empty()).unwrap_or("").trim();
        let outcome=match first{"unsat"=>SolverOutcome::Unsat,"sat"=>SolverOutcome::Sat,"unknown"=>SolverOutcome::Unknown,_=>bail!("unrecognized Z3 response: {}",out.stdout)};
        Ok(SolverReport{outcome,transcript:out.stdout,obligation_hash:hash})
    }
}

pub const AUTONOMOUS_MUTATION_GUARD:&str=include_str!("../models/AutonomousMutationGuard.tla");
#[derive(Clone, Debug)]
pub struct ApalacheRunner { executable:PathBuf, timeout:Duration, length:u32 }
impl ApalacheRunner {
    pub fn new(executable:impl Into<PathBuf>,timeout:Duration,length:u32)->Result<Self>{
        ensure!(length>0,"model-check length must be positive");
        Ok(Self{executable:executable.into(),timeout,length})
    }
    pub fn check_embedded_model(&self)->Result<[u8;32]>{
        let hash=*blake3::hash(AUTONOMOUS_MUTATION_GUARD.as_bytes()).as_bytes();
        let dir=std::env::temp_dir().join(format!("kalki-apalache-{}-{}",std::process::id(),TEMP_ID.fetch_add(1,Ordering::Relaxed)));
        fs::create_dir(&dir)?;
        let spec=dir.join("AutonomousMutationGuard.tla");
        let result=(||{
            fs::write(&spec,AUTONOMOUS_MUTATION_GUARD)?;
            let args=vec!["check".into(),"--init=Init".into(),"--next=Next".into(),"--inv=Safety".into(),format!("--length={}",self.length),spec.to_string_lossy().into_owned()];
            let out=run_process(&self.executable,&args,None,self.timeout)?;
            let transcript=format!("{}\n{}",out.stdout,out.stderr);
            ensure!(out.status.success(),"Apalache failed: {transcript}");
            ensure!(transcript.contains("Checker reports no error")||transcript.contains("NoError"),
                "Apalache did not emit an explicit no-counterexample result: {transcript}");
            Ok(hash)
        })();
        let _=fs::remove_dir_all(&dir);
        result
    }
}

struct ProcessOutput{status:ExitStatus,stdout:String,stderr:String}
fn run_process(program:&PathBuf,args:&[String],input:Option<&[u8]>,timeout:Duration)->Result<ProcessOutput>{
    let mut cmd=Command::new(program);
    cmd.args(args).stdin(if input.is_some(){Stdio::piped()}else{Stdio::null()}).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child=cmd.spawn().with_context(||format!("starting verifier {}",program.display()))?;
    let mut stdout=child.stdout.take().context("stdout pipe")?;
    let mut stderr=child.stderr.take().context("stderr pipe")?;
    let ot=thread::spawn(move||{let mut b=Vec::new();let _=stdout.read_to_end(&mut b);b});
    let et=thread::spawn(move||{let mut b=Vec::new();let _=stderr.read_to_end(&mut b);b});
    if let Some(bytes)=input{child.stdin.take().context("stdin pipe")?.write_all(bytes)?;}
    let start=Instant::now();
    let status=loop{
        if let Some(s)=child.try_wait()?{break s;}
        if start.elapsed()>=timeout{let _=child.kill();let _=child.wait();let _=ot.join();let _=et.join();bail!("verifier timeout after {timeout:?}");}
        thread::sleep(Duration::from_millis(20));
    };
    let stdout=String::from_utf8_lossy(&ot.join().map_err(|_|anyhow::anyhow!("stdout reader failed"))?).into_owned();
    let stderr=String::from_utf8_lossy(&et.join().map_err(|_|anyhow::anyhow!("stderr reader failed"))?).into_owned();
    Ok(ProcessOutput{status,stdout,stderr})
}

#[derive(Clone,Debug)]
pub struct VerificationEvidence{old_hash:[u8;32],new_hash:[u8;32],migration_hash:[u8;32],obligation_hash:[u8;32],spec_hash:[u8;32],z3_log_hash:[u8;32]}
impl VerificationEvidence {
    pub fn old_hash(&self)->[u8;32]{self.old_hash}
    pub fn new_hash(&self)->[u8;32]{self.new_hash}
    pub fn migration_hash(&self)->[u8;32]{self.migration_hash}
    pub fn obligation_hash(&self)->[u8;32]{self.obligation_hash}
    pub fn spec_hash(&self)->[u8;32]{self.spec_hash}
    pub fn z3_log_hash(&self)->[u8;32]{self.z3_log_hash}
}
pub struct VerificationPipeline{z3:Z3Runner,apalache:ApalacheRunner}
impl VerificationPipeline{
    pub fn new(z3:Z3Runner,apalache:ApalacheRunner)->Self{Self{z3,apalache}}
    pub fn verify(&self,old:&[u8],new:&[u8],obligation:&SsaObligation,lens:&MemoryLens)->Result<VerificationEvidence>{
        let z=self.z3.check(obligation)?;
        ensure!(z.outcome==SolverOutcome::Unsat,"Z3 did not prove the negated postcondition unsatisfiable");
        let spec_hash=self.apalache.check_embedded_model()?;
        Ok(VerificationEvidence{old_hash:*blake3::hash(old).as_bytes(),new_hash:*blake3::hash(new).as_bytes(),migration_hash:lens.plan_hash(),obligation_hash:z.obligation_hash,spec_hash,z3_log_hash:*blake3::hash(z.transcript.as_bytes()).as_bytes()})
    }
}
pub struct VerifiedCandidate<T>{old_hash:[u8;32],new_hash:[u8;32],runtime:Arc<T>,_evidence:VerificationEvidence}
impl<T> VerifiedCandidate<T>{
    pub fn new(runtime:T,old:&[u8],new:&[u8],evidence:VerificationEvidence)->Result<Self>{
        let old_hash=*blake3::hash(old).as_bytes();let new_hash=*blake3::hash(new).as_bytes();
        ensure!(evidence.old_hash==old_hash,"evidence bound to another old artifact");
        ensure!(evidence.new_hash==new_hash,"evidence bound to another new artifact");
        Ok(Self{old_hash,new_hash,runtime:Arc::new(runtime),_evidence:evidence})
    }
}
pub struct ActiveRuntime<T>{hash:[u8;32],runtime:Arc<T>}
impl<T> ActiveRuntime<T>{pub fn artifact_hash(&self)->[u8;32]{self.hash}pub fn runtime(&self)->&Arc<T>{&self.runtime}}
pub struct AtomicRouter<T>{active:RwLock<Arc<ActiveRuntime<T>>>}
impl<T> AtomicRouter<T>{
    pub fn new(initial:&[u8],runtime:T)->Self{Self{active:RwLock::new(Arc::new(ActiveRuntime{hash:*blake3::hash(initial).as_bytes(),runtime:Arc::new(runtime)}))}}
    pub fn load(&self)->Result<Arc<ActiveRuntime<T>>>{Ok(self.active.read().map_err(|_|anyhow::anyhow!("router lock poisoned"))?.clone())}
    pub fn activate(&self,candidate:VerifiedCandidate<T>)->Result<[u8;32]>{
        let mut active=self.active.write().map_err(|_|anyhow::anyhow!("router lock poisoned"))?;
        ensure!(active.hash==candidate.old_hash,"stale candidate: active artifact changed");
        let hash=candidate.new_hash;
        *active=Arc::new(ActiveRuntime{hash,runtime:candidate.runtime});
        Ok(hash)
    }
}

#[cfg(test)]
mod tests{
 use super::*;
 fn lens()->MemoryLens{MemoryLens::new(8,10,vec![FieldMapping{source_offset:0,target_offset:2,length:4},FieldMapping{source_offset:4,target_offset:6,length:4}]).unwrap()}
 #[test]fn lens_migrates_and_receipt_rolls_back(){let l=lens();let old=[1,2,3,4,5,6,7,8];let(n,r)=l.migrate(&old,0).unwrap();assert_eq!(n,vec![0,0,1,2,3,4,5,6,7,8]);assert_eq!(l.rollback(&n,&r).unwrap(),old);}
 #[test]fn lens_rejects_oversized_layout(){assert!(MemoryLens::new(MAX_MIGRATION_BYTES+1,8,vec![]).is_err());}
 #[test]fn lens_rejects_overlapping_destination(){assert!(MemoryLens::new(8,8,vec![FieldMapping{source_offset:0,target_offset:0,length:4},FieldMapping{source_offset:4,target_offset:2,length:4}]).is_err());}
 #[test]fn lens_rejects_state_drift_before_rollback(){let l=lens();let(mut n,r)=l.migrate(&[1,2,3,4,5,6,7,8],0).unwrap();n[3]^=1;assert!(l.rollback(&n,&r).is_err());}
 #[test]fn smt_query_negates_postcondition(){let b=IntExpr::Var("balance".into());let a=IntExpr::Var("amount".into());let p=BoolExpr::Ge(IntExpr::Sub(Box::new(b.clone()),Box::new(a.clone())),IntExpr::Const(0));let o=SsaObligation::new(vec!["balance".into(),"amount".into()],vec![BoolExpr::Ge(b.clone(),a.clone()),BoolExpr::Gt(a,IntExpr::Const(0))],p).unwrap();let s=o.to_smt2().unwrap();assert!(s.contains("(assert (not (>= (- balance amount) 0)))"));}
 #[test]fn smt_rejects_undeclared_variable(){assert!(SsaObligation::new(vec!["x".into()],vec![],BoolExpr::Gt(IntExpr::Var("y".into()),IntExpr::Const(0))).is_err());}
 #[test]fn model_has_atomic_commit_invariant(){assert!(AUTONOMOUS_MUTATION_GUARD.contains("Commit =="));assert!(AUTONOMOUS_MUTATION_GUARD.contains("Safety =="));}
 #[test]fn router_swap_keeps_old_reader_alive(){let old=b"old";let new=b"new";let evidence=VerificationEvidence{old_hash:*blake3::hash(old).as_bytes(),new_hash:*blake3::hash(new).as_bytes(),migration_hash:[1;32],obligation_hash:[2;32],spec_hash:[3;32],z3_log_hash:[4;32]};let c=VerifiedCandidate::new("new-runtime",old,new,evidence).unwrap();let r=AtomicRouter::new(old,"old-runtime");let reader=r.load().unwrap();r.activate(c).unwrap();assert_eq!(*reader.runtime().as_ref(),"old-runtime");assert_eq!(*r.load().unwrap().runtime().as_ref(),"new-runtime");}
}
