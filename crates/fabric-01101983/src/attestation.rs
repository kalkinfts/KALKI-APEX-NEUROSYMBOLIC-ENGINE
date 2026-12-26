//! Hardware quote policy boundary. A vendor-backed verifier must validate quote signatures,
//! certificate chains, revocation/TCB status and vendor-specific fields before returning claims.
use serde::{Deserialize,Serialize}; use sha2::{Digest,Sha256}; use std::collections::BTreeSet; use thiserror::Error;
const DOMAIN:&[u8]=b"KALKI-01101983-HARDWARE-LEAF-V1";
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]pub enum QuoteKind{Tpm2,SevSnp}
#[derive(Debug,Clone,Serialize,Deserialize)]pub struct HardwareQuote{pub kind:QuoteKind,pub quote:Vec<u8>,pub certificate_chain:Vec<Vec<u8>>,pub nonce:[u8;32],pub observed_at_unix:u64}
#[derive(Debug,Clone,PartialEq,Eq)]pub struct VerifiedMeasurements{pub kind:QuoteKind,pub report_data:[u8;32],pub measurement:Vec<u8>,pub signer_identity:Vec<u8>,pub debug_enabled:bool}
#[derive(Debug,Error)]pub enum AttestationError{
 #[error("quote is empty or exceeds configured size limit")]QuoteSize,
 #[error("quote nonce mismatch")]Nonce,
 #[error("quote freshness window exceeded")]Stale,
 #[error("quote report_data is not bound to the leaf payload")]ReportData,
 #[error("measurement is not allowlisted")]Measurement,
 #[error("debug mode is prohibited")]DebugMode,
 #[error("vendor quote verification failed: {0}")]Verification(String),
 #[error("clock moved backwards")]Clock,
}
/// Implement with TPM2 AK quote validation or AMD SEV-SNP report verification (VCEK/VLEK,
/// certificate chain, TCB policy and report signature). Ok is a security assertion.
pub trait HardwareQuoteVerifier:Send+Sync{fn verify(&self,q:&HardwareQuote)->Result<VerifiedMeasurements,AttestationError>;}
#[derive(Debug,Clone)]pub struct AttestationPolicy{pub allowed_measurements:BTreeSet<Vec<u8>>,pub max_quote_age_secs:u64,pub max_quote_bytes:usize,pub reject_debug:bool}
impl AttestationPolicy{
 pub fn leaf_binding(payload:&[u8])->[u8;32]{let mut h=Sha256::new();h.update(DOMAIN);h.update((payload.len()as u64).to_be_bytes());h.update(payload);h.finalize().into()}
 pub fn validate<V:HardwareQuoteVerifier>(&self,v:&V,q:&HardwareQuote,nonce:&[u8;32],leaf_payload:&[u8],now:u64)->Result<VerifiedMeasurements,AttestationError>{
  if q.quote.is_empty()||q.quote.len()>self.max_quote_bytes{return Err(AttestationError::QuoteSize)}
  if &q.nonce!=nonce{return Err(AttestationError::Nonce)}
  let age=now.checked_sub(q.observed_at_unix).ok_or(AttestationError::Clock)?;
  if age>self.max_quote_age_secs{return Err(AttestationError::Stale)}
  let m=v.verify(q)?; if m.report_data!=Self::leaf_binding(leaf_payload){return Err(AttestationError::ReportData)}
  if !self.allowed_measurements.contains(&m.measurement){return Err(AttestationError::Measurement)}
  if self.reject_debug&&m.debug_enabled{return Err(AttestationError::DebugMode)} Ok(m)
 }
}
#[cfg(test)]mod tests{use super::*;struct Fake(VerifiedMeasurements);impl HardwareQuoteVerifier for Fake{fn verify(&self,_:&HardwareQuote)->Result<VerifiedMeasurements,AttestationError>{Ok(self.0.clone())}}
 fn setup()->(AttestationPolicy,HardwareQuote,Fake,Vec<u8>){let payload=b"signed leaf".to_vec();let q=HardwareQuote{kind:QuoteKind::Tpm2,quote:vec![1],certificate_chain:vec![],nonce:[4;32],observed_at_unix:100};let m=VerifiedMeasurements{kind:QuoteKind::Tpm2,report_data:AttestationPolicy::leaf_binding(&payload),measurement:vec![8],signer_identity:vec![2],debug_enabled:false};(AttestationPolicy{allowed_measurements:BTreeSet::from([vec![8]]),max_quote_age_secs:30,max_quote_bytes:4096,reject_debug:true},q,Fake(m),payload)}
 #[test]fn binds_fresh_quote_to_leaf_and_allowlisted_measurement(){let(p,q,v,b)=setup();assert!(p.validate(&v,&q,&[4;32],&b,120).is_ok());}
 #[test]fn rejects_nonce_replay(){let(p,q,v,b)=setup();assert!(matches!(p.validate(&v,&q,&[5;32],&b,120),Err(AttestationError::Nonce)));}
 #[test]fn rejects_leaf_substitution(){let(p,q,v,_)=setup();assert!(matches!(p.validate(&v,&q,&[4;32],b"other",120),Err(AttestationError::ReportData)));}
}
