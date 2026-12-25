use crate::{Digest, Fact, ProofNode, StateMachine, Term, PROTOCOL_ID, MAX_FRAME_BYTES};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use jsonwebtoken::{decode, decode_header, jwk::JwkSet, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use std::collections::BTreeMap;
use thiserror::Error;

#[derive(Debug,Error)]
pub enum AttestationError {
 #[error("OIDC token rejected: {0}")] Oidc(String),
 #[error("DSSE envelope rejected: {0}")] Dsse(String),
 #[error("provenance subject does not match OIDC commit")] SubjectMismatch,
}
#[derive(Clone,Debug)]
pub struct TrustPolicy {
 pub issuer:String, pub audience:String, pub repository:String, pub workflow_ref:String,
 pub builder_id:String, pub dsse_ed25519_keys:BTreeMap<String,[u8;32]>,
}
#[derive(Debug,Deserialize)]
struct OidcClaims {
 iss:String, aud:Audience, #[serde(rename="exp")] _exp:usize, sub:String, repository:String, workflow_ref:String, sha:String,
}
#[derive(Debug,Deserialize)]
#[serde(untagged)]
enum Audience { One(String), Many(Vec<String>) }
#[derive(Debug,Deserialize)]
struct DsseEnvelope { payload_type:String, payload:String, signatures:Vec<DsseSignature> }
#[derive(Debug,Deserialize)]
struct DsseSignature { keyid:String, sig:String }
#[derive(Debug,Deserialize)]
struct Statement { #[serde(rename="_type")] statement_type:String, #[serde(rename="predicateType")] predicate_type:String, subject:Vec<Subject>, predicate:serde_json::Value }
#[derive(Debug,Deserialize)]
struct Subject { digest:BTreeMap<String,String> }

fn pae(typ:&str,payload:&[u8])->Vec<u8>{
 let mut out=format!("DSSEv1 {} {} {} ",typ.len(),typ,payload.len()).into_bytes(); out.extend(payload); out
}

/// Verify GitHub OIDC JWT using caller-supplied GitHub JWKS, then verify the SLSA
/// in-toto statement's DSSE Ed25519 signature against an independently pinned key.
pub fn verify_github_slsa(
 token:&str, jwks_json:&str, dsse_json:&[u8], policy:&TrustPolicy
)->Result<ProofNode,AttestationError>{
 if token.len()>16*1024 || jwks_json.len()>1024*1024 || dsse_json.len()>MAX_FRAME_BYTES { return Err(AttestationError::Dsse("input exceeds verification bounds".into())); }
 let header=decode_header(token).map_err(|e|AttestationError::Oidc(e.to_string()))?;
 if header.alg!=Algorithm::RS256 {return Err(AttestationError::Oidc("only RS256 GitHub OIDC JWTs are accepted".into()));}
 let kid=header.kid.ok_or_else(||AttestationError::Oidc("missing JWT kid".into()))?;
 let jwks:JwkSet=serde_json::from_str(jwks_json).map_err(|e|AttestationError::Oidc(e.to_string()))?;
 let jwk=jwks.find(&kid).ok_or_else(||AttestationError::Oidc("unknown JWT kid".into()))?;
 let key=DecodingKey::from_jwk(jwk).map_err(|e|AttestationError::Oidc(e.to_string()))?;
 let mut validation=Validation::new(Algorithm::RS256);
 validation.set_issuer(&[policy.issuer.as_str()]);
 validation.set_audience(&[policy.audience.as_str()]);
 validation.validate_exp=true; validation.validate_nbf=true;
 let claims=decode::<OidcClaims>(token,&key,&validation).map_err(|e|AttestationError::Oidc(e.to_string()))?.claims;
 let aud_ok=match &claims.aud {Audience::One(a)=>a==&policy.audience,Audience::Many(a)=>a.contains(&policy.audience)};
 if claims.iss!=policy.issuer || !aud_ok || claims.repository!=policy.repository || claims.workflow_ref!=policy.workflow_ref {
  return Err(AttestationError::Oidc("issuer/audience/repository/workflow claim mismatch".into()));
 }
 let expected_sub=format!("repo:{}:ref:{}",policy.repository,policy.workflow_ref.rsplit_once('@').map(|(_,r)|r).unwrap_or(""));
 if claims.sub!=expected_sub || claims.sha.len()!=40 || !claims.sha.bytes().all(|b|b.is_ascii_hexdigit()) {
  return Err(AttestationError::Oidc("invalid subject or commit SHA claim".into()));
 }
 let dsse:DsseEnvelope=serde_json::from_slice(dsse_json).map_err(|e|AttestationError::Dsse(e.to_string()))?;
 if dsse.payload_type!="application/vnd.in-toto+json" {return Err(AttestationError::Dsse("unsupported payload type".into()));}
 let payload=STANDARD.decode(&dsse.payload).map_err(|e|AttestationError::Dsse(e.to_string()))?;
 let statement:Statement=serde_json::from_slice(&payload).map_err(|e|AttestationError::Dsse(e.to_string()))?;
 if statement.statement_type!="https://in-toto.io/Statement/v1" || statement.predicate_type!="https://slsa.dev/provenance/v1" || statement.subject.is_empty() {
  return Err(AttestationError::Dsse("not an in-toto Statement v1 with subjects".into()));
 }
 let expected_commit=claims.sha.to_ascii_lowercase();
 let workflow=statement.predicate.pointer("/buildDefinition/externalParameters/workflow");
 let expected_path_ref=policy.workflow_ref.strip_prefix(&format!("{}/",policy.repository)).and_then(|v|v.split_once('@'));
 let repo_value=workflow.and_then(|v|v.get("repository")).and_then(|v|v.as_str()).unwrap_or("");
 let repo_matches=repo_value==policy.repository || repo_value==format!("https://github.com/{}",policy.repository);
 let builder_matches=statement.predicate.pointer("/runDetails/builder/id").and_then(|v|v.as_str())==Some(policy.builder_id.as_str());
 let workflow_matches=repo_matches
  && workflow.and_then(|v|v.get("path")).and_then(|v|v.as_str())==expected_path_ref.map(|(p,_)|p)
  && workflow.and_then(|v|v.get("ref")).and_then(|v|v.as_str())==expected_path_ref.map(|(_,r)|r);
 let dependencies=statement.predicate.pointer("/buildDefinition/resolvedDependencies").and_then(|v|v.as_array());
 let commit_matches=dependencies.map(|items|items.iter().any(|d|d.pointer("/digest/gitCommit").and_then(|v|v.as_str()).map(|v|v.to_ascii_lowercase()==expected_commit).unwrap_or(false) && d.get("uri").and_then(|v|v.as_str()).map(|u|u.contains(&policy.repository)).unwrap_or(false))).unwrap_or(false);
 if !workflow_matches || !builder_matches || !commit_matches {return Err(AttestationError::SubjectMismatch);}
 let message=pae(&dsse.payload_type,&payload);
 let mut verified=false;
 for sig in &dsse.signatures {
  if let Some(raw_key)=policy.dsse_ed25519_keys.get(&sig.keyid) {
   let key=VerifyingKey::from_bytes(raw_key).map_err(|e|AttestationError::Dsse(e.to_string()))?;
   let raw_sig=STANDARD.decode(&sig.sig).map_err(|e|AttestationError::Dsse(e.to_string()))?;
   let sig_bytes:[u8;64]=raw_sig.as_slice().try_into().map_err(|_|AttestationError::Dsse("Ed25519 signature must be 64 bytes".into()))?;
   if key.verify(&message,&Signature::from_bytes(&sig_bytes)).is_ok(){verified=true;break;}
  }
 }
 if !verified {return Err(AttestationError::Dsse("no trusted DSSE signature verified".into()));}
 let mut h=blake3::Hasher::new(); h.update(&PROTOCOL_ID.to_be_bytes()); h.update(dsse_json);
 let digest:Digest=*h.finalize().as_bytes();
 Ok(ProofNode::AttestedObservation{
  fact:Fact{predicate:"slsa_provenance_verified".into(),args:vec![Term::Atom(policy.repository.clone()),Term::Atom(expected_commit)]},
  attestation_id:digest,
 })
}

/// Verifies both identity and signed provenance, then installs the resulting attestation
/// digest in the local allowlist so the returned observation can be admitted.
pub fn verify_and_trust_github_slsa(
 token:&str,jwks_json:&str,dsse_json:&[u8],policy:&TrustPolicy,state:&mut StateMachine
)->Result<ProofNode,AttestationError>{
 let node=verify_github_slsa(token,jwks_json,dsse_json,policy)?;
 if let ProofNode::AttestedObservation{attestation_id,fact}=&node { state.trust_attestation(*attestation_id,fact.clone()); }
 Ok(node)
}
