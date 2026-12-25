#![forbid(unsafe_code)]

pub mod attestation;
pub mod storage;
pub mod transport;

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_big_array::BigArray;
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use utopia_01101983 as datalog;

pub const PROTOCOL_ID: u32 = 0x0110_1983;
pub const MAX_FRAME_BYTES: usize = 256 * 1024;
pub const MAX_ENVELOPE_BYTES: u64 = (MAX_FRAME_BYTES - 2048) as u64;
pub const MAX_PROOF_NODES: usize = 32;
pub const BUCKETS: usize = 16;
pub type PeerId = [u8; 32];
pub type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Sig64(#[serde(with = "BigArray")] pub [u8; 64]);
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Term { Atom(String), Int(i64), Hash(Digest) }
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Fact { pub predicate: String, pub args: Vec<Term> }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProofNode {
    AttestedObservation { fact: Fact, attestation_id: Digest },
    Derived { rule_id: String, conclusion: Fact, premises: Vec<Digest> },
}
impl ProofNode {
    pub fn digest(&self) -> Digest {
        let bytes = bincode::serialize(&(PROTOCOL_ID, self)).expect("serializable proof node");
        *blake3::hash(&bytes).as_bytes()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopePayload { pub protocol:u32, pub epoch:u64, pub sender:PeerId, pub sequence:u64, pub proof_dag:Vec<ProofNode>, pub target_digest:Digest }
impl EnvelopePayload {
    pub fn signing_bytes(&self)->Result<Vec<u8>,FabricError>{
        let body=bincode::serialize(self).map_err(|e|FabricError::Encoding(e.to_string()))?;
        let mut out=b"01101983-ENVELOPE-V1".to_vec(); out.extend(body); Ok(out)
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
pub struct SignedEnvelope { pub payload:EnvelopePayload, pub signature:Sig64 }
impl SignedEnvelope {
    pub fn id(&self)->Result<Digest,FabricError>{Ok(*blake3::hash(&self.payload.signing_bytes()?).as_bytes())}
    pub fn verify_signature(&self)->Result<(),FabricError>{
        if self.payload.protocol!=PROTOCOL_ID{return Err(FabricError::Protocol);}
        let key=VerifyingKey::from_bytes(&self.payload.sender).map_err(|_|FabricError::Signature)?;
        key.verify(&self.payload.signing_bytes()?,&Signature::from_bytes(&self.signature.0)).map_err(|_|FabricError::Signature)
    }
}
#[derive(Debug,Error,PartialEq,Eq)]
pub enum FabricError {
 #[error("protocol mismatch")] Protocol,
 #[error("invalid signature or peer key")] Signature,
 #[error("epoch mismatch: expected {expected}, got {got}")] Epoch{expected:u64,got:u64},
 #[error("peer is not authorized")] Unauthorized,
 #[error("sequence mismatch: expected {expected}, got {got}")] Sequence{expected:u64,got:u64},
 #[error("proof DAG is empty or exceeds configured bound")] ProofBound,
 #[error("missing proof premise {0:?}")] MissingPremise(Digest),
 #[error("untrusted attestation {0:?}")] UntrustedAttestation(Digest),
 #[error("attested observation does not match verified provenance")] AttestationFactMismatch,
 #[error("unknown Datalog rule {0}")] UnknownRule(String),
 #[error("Datalog rule rejected derivation {0}")] InvalidDerivation(String),
 #[error("proof target digest mismatch")] TargetMismatch,
 #[error("encoding error: {0}")] Encoding(String),
 #[error("resource limit exceeded")] Limit,
 #[error("Datalog evaluation failed: {0}")] Datalog(String),
}
#[derive(Clone,Debug,Default,Serialize,Deserialize)]
pub struct DurableState {
 pub epoch:u64,pub peers:BTreeSet<PeerId>,pub quarantined:BTreeSet<PeerId>,
 pub sequences:BTreeMap<PeerId,u64>,pub trusted_attestations:BTreeMap<Digest,Fact>,
 pub facts:BTreeSet<Fact>,pub envelopes:BTreeMap<Digest,SignedEnvelope>,
}
fn to_datalog_fact(fact:&Fact)->datalog::Fact{
    let args=fact.args.iter().map(|term|match term{
        Term::Atom(v)=>datalog::Term::Atom(v.clone()),
        Term::Int(v)=>datalog::Term::Int(*v),
        Term::Hash(v)=>datalog::Term::Bytes(v.to_vec()),
    }).collect();
    datalog::Fact{predicate:fact.predicate.clone(),args}
}
#[derive(Clone)]
pub struct StateMachine { pub durable:DurableState, rules:BTreeMap<String,datalog::Rule> }
impl StateMachine {
 pub fn new(peers:BTreeSet<PeerId>)->Self{Self{durable:DurableState{epoch:1,peers,..Default::default()},rules:BTreeMap::new()}}
 pub fn from_durable(durable:DurableState)->Self{Self{durable,rules:BTreeMap::new()}}
 pub fn register_rule(&mut self,rule:datalog::Rule){self.rules.insert(rule.id.clone(),rule);}
 pub fn trust_attestation(&mut self,id:Digest,fact:Fact){self.durable.trusted_attestations.insert(id,fact);}
 pub fn quarantine(&mut self,peer:PeerId){self.durable.peers.remove(&peer);self.durable.quarantined.insert(peer);}
 pub fn admit(&mut self,env:SignedEnvelope)->Result<Fact,FabricError>{
  if env.payload.protocol!=PROTOCOL_ID{return Err(FabricError::Protocol);}
  if bincode::serialized_size(&env).map_err(|e|FabricError::Encoding(e.to_string()))?>MAX_ENVELOPE_BYTES{return Err(FabricError::Limit);}
  if env.payload.epoch!=self.durable.epoch{return Err(FabricError::Epoch{expected:self.durable.epoch,got:env.payload.epoch});}
  if !self.durable.peers.contains(&env.payload.sender)||self.durable.quarantined.contains(&env.payload.sender){return Err(FabricError::Unauthorized);}
  let expected=self.durable.sequences.get(&env.payload.sender).copied().unwrap_or(0).checked_add(1).ok_or(FabricError::Limit)?;
  if env.payload.sequence!=expected{return Err(FabricError::Sequence{expected,got:env.payload.sequence});}
  env.verify_signature()?; let fact=self.verify_dag(&env.payload)?; let id=env.id()?;
  self.durable.sequences.insert(env.payload.sender,env.payload.sequence);
  self.durable.facts.insert(fact.clone()); self.durable.envelopes.insert(id,env); Ok(fact)
 }
 fn verify_dag(&self,payload:&EnvelopePayload)->Result<Fact,FabricError>{
  if payload.proof_dag.is_empty()||payload.proof_dag.len()>MAX_PROOF_NODES{return Err(FabricError::ProofBound);}
  let mut seen:BTreeMap<Digest,Fact>=BTreeMap::new();
  for node in &payload.proof_dag {match node {
   ProofNode::AttestedObservation{fact,attestation_id}=>{
    match self.durable.trusted_attestations.get(attestation_id){
     None=>return Err(FabricError::UntrustedAttestation(*attestation_id)),
     Some(trusted_fact) if trusted_fact!=fact=>return Err(FabricError::AttestationFactMismatch),
     Some(_)=>{}
    }
    seen.insert(node.digest(),fact.clone());
   }
   ProofNode::Derived{rule_id,conclusion,premises}=>{
    let rule=self.rules.get(rule_id).ok_or_else(||FabricError::UnknownRule(rule_id.clone()))?;
    let inputs=premises.iter().map(|p|seen.get(p).cloned().ok_or(FabricError::MissingPremise(*p))).collect::<Result<Vec<_>,_>>()?;
    let base=inputs.iter().map(to_datalog_fact).collect::<Vec<_>>();
    let target=to_datalog_fact(conclusion);
    let derived=datalog::evaluate_with_limits(base.clone(),std::slice::from_ref(rule),8,256,512)
        .map_err(|e|FabricError::Datalog(format!("{e:?}")))?;
    if base.contains(&target)||!derived.contains(&target){return Err(FabricError::InvalidDerivation(rule_id.clone()));}
    seen.insert(node.digest(),conclusion.clone());
   }
  }}
  let last=payload.proof_dag.last().expect("nonempty checked").digest();
  if last!=payload.target_digest{return Err(FabricError::TargetMismatch);}
  seen.remove(&last).ok_or(FabricError::TargetMismatch)
 }
 fn merkle_bucket_root(bucket:u8,ids:&[Digest])->Digest{
  let mut level:Vec<Digest>=if ids.is_empty(){
   let mut h=blake3::Hasher::new();h.update(b"01101983-MERKLE-EMPTY-V1");h.update(&PROTOCOL_ID.to_be_bytes());h.update(&[bucket]);vec![*h.finalize().as_bytes()]
  }else{ids.iter().map(|id|{let mut h=blake3::Hasher::new();h.update(b"01101983-MERKLE-LEAF-V1");h.update(&PROTOCOL_ID.to_be_bytes());h.update(id);*h.finalize().as_bytes()}).collect()};
  while level.len()>1{
   let mut next=Vec::with_capacity(level.len().div_ceil(2));
   for pair in level.chunks(2){let right=pair.get(1).unwrap_or(&pair[0]);let mut h=blake3::Hasher::new();h.update(b"01101983-MERKLE-NODE-V1");h.update(&pair[0]);h.update(right);next.push(*h.finalize().as_bytes());}
   level=next;
  }
  let mut root=blake3::Hasher::new();root.update(b"01101983-MERKLE-ROOT-V1");root.update(&PROTOCOL_ID.to_be_bytes());root.update(&[bucket]);root.update(&level[0]);*root.finalize().as_bytes()
 }
 pub fn bucket_roots(&self)->[Digest;BUCKETS]{
  let mut buckets:[Vec<Digest>;BUCKETS]=std::array::from_fn(|_|Vec::new());
  for id in self.durable.envelopes.keys(){buckets[(id[0]>>4) as usize].push(*id);}
  std::array::from_fn(|i|Self::merkle_bucket_root(i as u8,&buckets[i]))
 }
 pub fn export_bucket(&self,bucket:u8)->Vec<SignedEnvelope>{
  let mut cursor=None;let mut all=Vec::new();
  loop{
   let(mut page,next)=self.export_bucket_page(bucket,cursor);all.append(&mut page);
   if let Some(id)=next{cursor=Some(id);}else{break;}
  }
  all
 }
 pub fn export_bucket_page(&self,bucket:u8,after:Option<Digest>)->(Vec<SignedEnvelope>,Option<Digest>){
  let mut iter=self.durable.envelopes.iter().filter(|(id,_)|id[0]>>4==bucket).filter(|(id,_)|after.map(|a|**id>a).unwrap_or(true));
  let Some((id,env))=iter.next() else{return (Vec::new(),None)};
  let has_more=iter.next().is_some();(vec![env.clone()],if has_more{Some(*id)}else{None})
 }
 pub fn reconcile(&mut self,mut incoming:Vec<SignedEnvelope>)->(usize,Vec<FabricError>){
  incoming.sort_by_key(|e|(e.payload.sender,e.payload.sequence));let mut count=0;let mut errors=Vec::new();
  for env in incoming {if let Ok(id)=env.id(){if self.durable.envelopes.contains_key(&id){continue;}}
   match self.admit(env){Ok(_)=>count+=1,Err(e)=>errors.push(e)}
  }(count,errors)
 }
}
#[cfg(test)]
mod tests{
 use super::*;use ed25519_dalek::{Signer,SigningKey};
 fn approve_rule()->datalog::Rule{
  let repo=datalog::Term::Var("repo".into());let commit=datalog::Term::Var("commit".into());
  datalog::Rule{id:"approve".into(),head:datalog::Fact{predicate:"approved".into(),args:vec![repo.clone(),commit.clone()]},
   body:vec![datalog::Fact{predicate:"ci_passed".into(),args:vec![repo,commit]}]}
 }
 fn signed(sk:&SigningKey,proof:Vec<ProofNode>,seq:u64)->SignedEnvelope{
  let payload=EnvelopePayload{protocol:PROTOCOL_ID,epoch:1,sender:sk.verifying_key().to_bytes(),sequence:seq,target_digest:proof.last().unwrap().digest(),proof_dag:proof};
  SignedEnvelope{signature:Sig64(sk.sign(&payload.signing_bytes().unwrap()).to_bytes()),payload}
 }
 #[test]fn valid_signature_does_not_make_false_proof_true(){
  let sk=SigningKey::from_bytes(&[7;32]);let peer=sk.verifying_key().to_bytes();let mut peers=BTreeSet::new();peers.insert(peer);
  let mut sm=StateMachine::new(peers);sm.register_rule(approve_rule());let att=[9;32];
  let observation=Fact{predicate:"ci_passed".into(),args:vec![Term::Atom("repo-a".into()),Term::Atom("commit-1".into())]};
  sm.trust_attestation(att,observation.clone());
  let obs=ProofNode::AttestedObservation{fact:observation,attestation_id:att};
  let bad=ProofNode::Derived{rule_id:"approve".into(),conclusion:Fact{predicate:"approved".into(),args:vec![Term::Atom("repo-b".into()),Term::Atom("commit-1".into())]},premises:vec![obs.digest()]};
  assert!(matches!(sm.admit(signed(&sk,vec![obs,bad],1)),Err(FabricError::InvalidDerivation(_))));
 }
 #[test]fn trusted_attestation_digest_is_bound_to_exact_observation(){
  let sk=SigningKey::from_bytes(&[11;32]);let peer=sk.verifying_key().to_bytes();let mut peers=BTreeSet::new();peers.insert(peer);
  let mut sm=StateMachine::new(peers);let att=[0xA5;32];
  let trusted=Fact{predicate:"slsa_provenance_verified".into(),args:vec![Term::Atom("trusted/repo".into()),Term::Atom("commit-a".into())]};
  sm.trust_attestation(att,trusted);
  let forged=ProofNode::AttestedObservation{fact:Fact{predicate:"slsa_provenance_verified".into(),args:vec![Term::Atom("attacker/repo".into()),Term::Atom("commit-b".into())]},attestation_id:att};
  assert_eq!(sm.admit(signed(&sk,vec![forged],1)),Err(FabricError::AttestationFactMismatch));
 }
 #[test]fn envelope_reconciliation_requires_full_local_validation(){
  let sk=SigningKey::from_bytes(&[8;32]);let peer=sk.verifying_key().to_bytes();let mut peers=BTreeSet::new();peers.insert(peer);
  let mut a=StateMachine::new(peers.clone());let mut b=StateMachine::new(peers);a.register_rule(approve_rule());b.register_rule(approve_rule());
  let att=[4;32];let observation=Fact{predicate:"ci_passed".into(),args:vec![Term::Atom("repo".into()),Term::Int(1)]};
  a.trust_attestation(att,observation.clone());b.trust_attestation(att,observation.clone());
  let obs=ProofNode::AttestedObservation{fact:observation,attestation_id:att};
  let der=ProofNode::Derived{rule_id:"approve".into(),conclusion:Fact{predicate:"approved".into(),args:vec![Term::Atom("repo".into()),Term::Int(1)]},premises:vec![obs.digest()]};
  let env=signed(&sk,vec![obs,der],1);a.admit(env.clone()).unwrap();let bucket=env.id().unwrap()[0]>>4;
  let(n,errors)=b.reconcile(a.export_bucket(bucket));assert_eq!(n,1);assert!(errors.is_empty());assert_eq!(a.bucket_roots(),b.bucket_roots());
  assert!(matches!(b.admit(env),Err(FabricError::Sequence{expected:2,got:1})));
 }
}
