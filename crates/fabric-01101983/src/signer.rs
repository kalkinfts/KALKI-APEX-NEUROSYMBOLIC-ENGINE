//! Non-exporting Ed25519 signer adapters for HSM and remote KMS providers.
//! Provider implementations must keep private key material inside the device/service.
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use thiserror::Error;
#[derive(Debug, Error)] pub enum SignerError {
 #[error("signer backend unavailable: {0}")] Unavailable(String),
 #[error("signer returned an invalid Ed25519 signature")] InvalidSignature,
 #[error("signer key is not a valid Ed25519 public key")] InvalidPublicKey,
 #[error("provider does not support Ed25519")] UnsupportedAlgorithm,
}
pub trait Ed25519Signer: Send + Sync {
 fn key_id(&self)->&str;
 fn public_key(&self)->Result<[u8;32],SignerError>;
 fn sign(&self,message:&[u8])->Result<[u8;64],SignerError>;
}
fn validate(s:&dyn Ed25519Signer,m:&[u8],sig:&[u8;64])->Result<(),SignerError>{
 let key=VerifyingKey::from_bytes(&s.public_key()?).map_err(|_|SignerError::InvalidPublicKey)?;
 key.verify(m,&Signature::from_bytes(sig)).map_err(|_|SignerError::InvalidSignature)
}
/// Implement this against a PKCS#11 module using CKM_EDDSA and a non-exportable private object.
pub trait Pkcs11Ed25519Session:Send+Sync{
 fn public_key_raw(&self,id:&[u8])->Result<[u8;32],SignerError>;
 fn sign_ed25519_raw(&self,id:&[u8],message:&[u8])->Result<[u8;64],SignerError>;
}
pub struct Pkcs11Signer<S>{key_id:String,object_id:Vec<u8>,session:S}
impl<S:Pkcs11Ed25519Session> Pkcs11Signer<S>{pub fn new(key_id:String,object_id:Vec<u8>,session:S)->Self{Self{key_id,object_id,session}}}
impl<S:Pkcs11Ed25519Session> Ed25519Signer for Pkcs11Signer<S>{
 fn key_id(&self)->&str{&self.key_id}
 fn public_key(&self)->Result<[u8;32],SignerError>{self.session.public_key_raw(&self.object_id)}
 fn sign(&self,m:&[u8])->Result<[u8;64],SignerError>{let sig=self.session.sign_ed25519_raw(&self.object_id,m)?;validate(self,m,&sig)?;Ok(sig)}
}
/// Provider adapter contract. The provider MUST identify the key algorithm as ED25519.
pub trait CloudKmsEd25519Client:Send+Sync{
 fn algorithm(&self,version:&str)->Result<String,SignerError>;
 fn public_key_raw(&self,version:&str)->Result<[u8;32],SignerError>;
 fn sign_raw(&self,version:&str,message:&[u8])->Result<[u8;64],SignerError>;
}
pub struct CloudKmsSigner<C>{version:String,client:C}
impl<C:CloudKmsEd25519Client> CloudKmsSigner<C>{
 pub fn new(version:String,client:C)->Result<Self,SignerError>{if client.algorithm(&version)?!="ED25519"{return Err(SignerError::UnsupportedAlgorithm)}Ok(Self{version,client})}
}
impl<C:CloudKmsEd25519Client> Ed25519Signer for CloudKmsSigner<C>{
 fn key_id(&self)->&str{&self.version}
 fn public_key(&self)->Result<[u8;32],SignerError>{self.client.public_key_raw(&self.version)}
 fn sign(&self,m:&[u8])->Result<[u8;64],SignerError>{let sig=self.client.sign_raw(&self.version,m)?;validate(self,m,&sig)?;Ok(sig)}
}
#[cfg(test)] mod tests{
 use super::*; use ed25519_dalek::{Signer,SigningKey}; use rand::rngs::OsRng;
 struct MockKms{key:SigningKey,algorithm:String}
 impl CloudKmsEd25519Client for MockKms{
  fn algorithm(&self,_:&str)->Result<String,SignerError>{Ok(self.algorithm.clone())}
  fn public_key_raw(&self,_:&str)->Result<[u8;32],SignerError>{Ok(self.key.verifying_key().to_bytes())}
  fn sign_raw(&self,_:&str,m:&[u8])->Result<[u8;64],SignerError>{Ok(self.key.sign(m).to_bytes())}
 }
 #[test]fn kms_signatures_are_verified_before_return(){let kms=MockKms{key:SigningKey::generate(&mut OsRng),algorithm:"ED25519".into()};let s=CloudKmsSigner::new("key/1".into(),kms).unwrap();let m=b"domain-separated governance digest";let sig=s.sign(m).unwrap();let vk=VerifyingKey::from_bytes(&s.public_key().unwrap()).unwrap();vk.verify(m,&Signature::from_bytes(&sig)).unwrap();}
 #[test]fn kms_rejects_incompatible_algorithms(){let kms=MockKms{key:SigningKey::generate(&mut OsRng),algorithm:"RSA_SIGN_PSS_2048_SHA256".into()};assert!(matches!(CloudKmsSigner::new("key/1".into(),kms),Err(SignerError::UnsupportedAlgorithm)));}
}
