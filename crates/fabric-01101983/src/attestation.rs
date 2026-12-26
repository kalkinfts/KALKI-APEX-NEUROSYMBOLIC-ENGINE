//! Strict hardware evidence framing plus policy enforcement.
//! Parsing is not signature verification: production verifiers must authenticate
//! TPM AK chains or AMD VCEK/VLEK chains and validate revocation/TCB policy.
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

const DOMAIN: &[u8] = b"KALKI-01101983-HARDWARE-LEAF-V1";
const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QuoteKind { Tpm2, SevSnp }
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareQuote {
    pub kind: QuoteKind,
    /// TPMS_ATTEST bytes for TPM2; 1184-byte ATTESTATION_REPORT for SEV-SNP.
    pub quote: Vec<u8>,
    pub certificate_chain: Vec<Vec<u8>>,
    pub nonce: [u8; 32],
    pub observed_at_unix: u64,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMeasurements {
    pub kind: QuoteKind,
    pub report_data: [u8; 32],
    pub measurement: Vec<u8>,
    pub signer_identity: Vec<u8>,
    pub debug_enabled: bool,
}
#[derive(Debug, Error)]
pub enum AttestationError {
    #[error("quote is empty or exceeds configured size limit")] QuoteSize,
    #[error("quote nonce mismatch")] Nonce,
    #[error("quote freshness window exceeded")] Stale,
    #[error("quote report_data is not bound to the leaf payload")] ReportData,
    #[error("measurement is not allowlisted")] Measurement,
    #[error("debug mode is prohibited")] DebugMode,
    #[error("malformed hardware quote: {0}")] Malformed(String),
    #[error("vendor quote verification failed: {0}")] Verification(String),
    #[error("clock moved backwards")] Clock,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmPcrSelection { pub hash_algorithm: u16, pub selected_pcrs: Vec<u8> }
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTpmQuote {
    pub qualified_signer: Vec<u8>,
    pub extra_data: Vec<u8>,
    pub clock: u64,
    pub reset_count: u32,
    pub restart_count: u32,
    pub clock_safe: bool,
    pub firmware_version: u64,
    pub pcr_selections: Vec<TpmPcrSelection>,
    pub pcr_digest: Vec<u8>,
}
/// Parse TPM2 TPMS_ATTEST quote framing with strict bounds and exact consumption.
/// The separate TPMT_SIGNATURE and AK certificate are verified by the backend.
pub fn parse_tpm_quote(bytes: &[u8]) -> Result<ParsedTpmQuote, AttestationError> {
    let mut r = TpmReader { bytes, offset: 0 };
    if r.u32()? != TPM_GENERATED_VALUE || r.u16()? != TPM_ST_ATTEST_QUOTE {
        return Err(AttestationError::Malformed("TPMS_ATTEST magic/type is not a TPM quote".into()));
    }
    let qualified_signer = r.tpm2b(1024)?;
    let extra_data = r.tpm2b(1024)?;
    let clock = r.u64()?;
    let reset_count = r.u32()?;
    let restart_count = r.u32()?;
    let safe = r.u8()?;
    if safe > 1 { return Err(AttestationError::Malformed("TPM clock safe flag is not boolean".into())); }
    let firmware_version = r.u64()?;
    let selection_count = r.u32()? as usize;
    if selection_count == 0 || selection_count > 16 {
        return Err(AttestationError::Malformed("TPM PCR selection count outside 1..=16".into()));
    }
    let mut pcr_selections = Vec::with_capacity(selection_count);
    for _ in 0..selection_count {
        let hash_algorithm = r.u16()?;
        let select_len = r.u8()? as usize;
        if select_len == 0 || select_len > 4 {
            return Err(AttestationError::Malformed("TPM PCR bitmap length outside 1..=4".into()));
        }
        let selected_pcrs = r.take(select_len)?.to_vec();
        if selected_pcrs.iter().all(|byte| *byte == 0) {
            return Err(AttestationError::Malformed("TPM PCR selection is empty".into()));
        }
        pcr_selections.push(TpmPcrSelection { hash_algorithm, selected_pcrs });
    }
    let pcr_digest = r.tpm2b(128)?;
    if pcr_digest.is_empty() || r.offset != bytes.len() {
        return Err(AttestationError::Malformed("TPM quote has empty digest or trailing bytes".into()));
    }
    Ok(ParsedTpmQuote { qualified_signer, extra_data, clock, reset_count, restart_count, clock_safe: safe == 1, firmware_version, pcr_selections, pcr_digest })
}
struct TpmReader<'a> { bytes: &'a [u8], offset: usize }
impl<'a> TpmReader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], AttestationError> {
        let end = self.offset.checked_add(len).ok_or_else(|| AttestationError::Malformed("TPM quote offset overflow".into()))?;
        let out = self.bytes.get(self.offset..end).ok_or_else(|| AttestationError::Malformed("truncated TPM quote".into()))?;
        self.offset = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, AttestationError> { Ok(self.take(1)?[0]) }
    fn u16(&mut self) -> Result<u16, AttestationError> { Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap())) }
    fn u32(&mut self) -> Result<u32, AttestationError> { Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap())) }
    fn u64(&mut self) -> Result<u64, AttestationError> { Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap())) }
    fn tpm2b(&mut self, max: usize) -> Result<Vec<u8>, AttestationError> {
        let len = self.u16()? as usize;
        if len > max { return Err(AttestationError::Malformed("TPM2B field exceeds bound".into())); }
        Ok(self.take(len)?.to_vec())
    }
}
/// Parse the AMD ABI report and extract REPORT_DATA and launch measurement.
/// This does not authenticate the report signature or VCEK/VLEK chain.
pub fn parse_sev_snp_report(bytes: &[u8]) -> Result<([u8; 64], [u8; 48]), AttestationError> {
    if bytes.len() != sev_snp::AttestationReport::SIZE {
        return Err(AttestationError::Malformed("SEV-SNP report must be exactly 1184 bytes".into()));
    }
    let report = sev_snp::AttestationReport::parse(bytes)
        .map_err(|e| AttestationError::Malformed(format!("SEV-SNP report parse: {e}")))?;
    Ok((*report.report_data(), *report.measurement()))
}
/// Backend verifies TPM AK signature/chain/PCR digest or SNP P-384 signature,
/// VCEK/VLEK chain, reported TCB and revocation policy before returning claims.
pub trait HardwareQuoteVerifier: Send + Sync {
    fn verify(&self, q: &HardwareQuote) -> Result<VerifiedMeasurements, AttestationError>;
}
#[derive(Debug, Clone)]
pub struct AttestationPolicy {
    pub allowed_measurements: BTreeSet<Vec<u8>>,
    pub max_quote_age_secs: u64,
    pub max_quote_bytes: usize,
    pub reject_debug: bool,
}
impl AttestationPolicy {
    pub fn leaf_binding(payload: &[u8]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DOMAIN);
        h.update((payload.len() as u64).to_be_bytes());
        h.update(payload);
        h.finalize().into()
    }
    pub fn validate<V: HardwareQuoteVerifier>(&self, verifier: &V, q: &HardwareQuote, nonce: &[u8; 32], leaf_payload: &[u8], now: u64) -> Result<VerifiedMeasurements, AttestationError> {
        if q.quote.is_empty() || q.quote.len() > self.max_quote_bytes { return Err(AttestationError::QuoteSize); }
        if &q.nonce != nonce { return Err(AttestationError::Nonce); }
        let age = now.checked_sub(q.observed_at_unix).ok_or(AttestationError::Clock)?;
        if age > self.max_quote_age_secs { return Err(AttestationError::Stale); }
        let expected = Self::leaf_binding(leaf_payload);
        match &q.kind {
            QuoteKind::Tpm2 => {
                let parsed = parse_tpm_quote(&q.quote)?;
                if parsed.extra_data.as_slice() != nonce { return Err(AttestationError::Nonce); }
            }
            QuoteKind::SevSnp => {
                let (report_data, _) = parse_sev_snp_report(&q.quote)?;
                if report_data[..32] != expected || report_data[32..].iter().any(|byte| *byte != 0) {
                    return Err(AttestationError::ReportData);
                }
            }
        }
        let measurements = verifier.verify(q)?;
        if measurements.kind != q.kind { return Err(AttestationError::Verification("verifier returned a mismatched TEE kind".into())); }
        if measurements.report_data != expected { return Err(AttestationError::ReportData); }
        if !self.allowed_measurements.contains(&measurements.measurement) { return Err(AttestationError::Measurement); }
        if self.reject_debug && measurements.debug_enabled { return Err(AttestationError::DebugMode); }
        Ok(measurements)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Fake(VerifiedMeasurements);
    impl HardwareQuoteVerifier for Fake {
        fn verify(&self, _: &HardwareQuote) -> Result<VerifiedMeasurements, AttestationError> { Ok(self.0.clone()) }
    }
    fn tpm_quote(nonce: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&TPM_GENERATED_VALUE.to_be_bytes());
        b.extend_from_slice(&TPM_ST_ATTEST_QUOTE.to_be_bytes());
        b.extend_from_slice(&0u16.to_be_bytes());
        b.extend_from_slice(&(nonce.len() as u16).to_be_bytes());
        b.extend_from_slice(nonce);
        b.extend_from_slice(&1u64.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.extend_from_slice(&0u32.to_be_bytes());
        b.push(1);
        b.extend_from_slice(&0u64.to_be_bytes());
        b.extend_from_slice(&1u32.to_be_bytes());
        b.extend_from_slice(&0x000bu16.to_be_bytes());
        b.push(3);
        b.extend_from_slice(&[1, 0, 0]);
        b.extend_from_slice(&32u16.to_be_bytes());
        b.extend_from_slice(&[7; 32]);
        b
    }
    fn setup() -> (AttestationPolicy, HardwareQuote, Fake, Vec<u8>) {
        let payload = b"signed leaf".to_vec();
        let quote = HardwareQuote { kind: QuoteKind::Tpm2, quote: tpm_quote(&[4; 32]), certificate_chain: vec![], nonce: [4; 32], observed_at_unix: 100 };
        let measurement = vec![8];
        let fake = Fake(VerifiedMeasurements { kind: QuoteKind::Tpm2, report_data: AttestationPolicy::leaf_binding(&payload), measurement: measurement.clone(), signer_identity: vec![2], debug_enabled: false });
        (AttestationPolicy { allowed_measurements: BTreeSet::from([measurement]), max_quote_age_secs: 30, max_quote_bytes: 4096, reject_debug: true }, quote, fake, payload)
    }
    #[test]
    fn parses_tpm_quote_and_extracts_nonce() {
        let parsed = parse_tpm_quote(&tpm_quote(&[9; 32])).unwrap();
        assert_eq!(parsed.extra_data, vec![9; 32]);
        assert_eq!(parsed.pcr_selections.len(), 1);
        assert_eq!(parsed.pcr_digest, vec![7; 32]);
    }
    #[test]
    fn rejects_truncated_and_trailing_tpm_quote_bytes() {
        let mut bytes = tpm_quote(&[1; 32]); bytes.pop();
        assert!(parse_tpm_quote(&bytes).is_err());
        let mut bytes = tpm_quote(&[1; 32]); bytes.push(0);
        assert!(parse_tpm_quote(&bytes).is_err());
    }
    #[test]
    fn binds_fresh_quote_to_leaf_and_allowlisted_measurement() { let (p,q,v,b)=setup(); assert!(p.validate(&v,&q,&[4;32],&b,120).is_ok()); }
    #[test]
    fn rejects_nonce_replay() { let (p,q,v,b)=setup(); assert!(matches!(p.validate(&v,&q,&[5;32],&b,120),Err(AttestationError::Nonce))); }
    #[test]
    fn rejects_leaf_substitution() { let (p,q,v,_)=setup(); assert!(matches!(p.validate(&v,&q,&[4;32],b"other",120),Err(AttestationError::ReportData))); }
}
