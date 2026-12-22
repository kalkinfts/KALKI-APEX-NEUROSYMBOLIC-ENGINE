//! Offline pain.001.001.09 XML preview serializer.
//! Output is not bank-certified. Validate against the selected bank's XSD and
//! usage guideline before sending; this module has no network or settlement code.

use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Party {
    pub name: String,
    pub iban: String,
    pub bicfi: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreditTransfer {
    pub end_to_end_id: String,
    pub creditor_name: String,
    pub creditor_iban: String,
    pub creditor_bicfi: String,
    pub amount_minor: u128,
    /// Reference to a separately verifiable, signed KALKI artifact.
    pub artifact_digest_hex: String,
    pub remittance_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pain001Batch {
    pub message_id: String,
    /// RFC 3339 date-time supplied by the caller.
    pub creation_datetime: String,
    /// ISO 8601 calendar date YYYY-MM-DD supplied by the caller.
    pub requested_execution_date: String,
    pub currency: String,
    /// Currency exponent is provider/currency metadata, never inferred.
    pub currency_exponent: u8,
    pub debtor: Party,
    pub initiating_party_name: String,
    pub payment_information_id: String,
    pub transfers: Vec<CreditTransfer>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SerializeError {
    EmptyBatch,
    InvalidCurrency,
    InvalidExponent,
    InvalidIdentifier,
    InvalidIban,
    InvalidBic,
    InvalidArtifactDigest,
    ZeroAmount,
    AmountOverflow,
}

fn valid_bic(value: &str) -> bool {
    let b = value.as_bytes();
    (b.len() == 8 || b.len() == 11)
        && b[..6].iter().all(u8::is_ascii_alphabetic)
        && b[6..].iter().all(u8::is_ascii_alphanumeric)
}

fn valid_iban(value: &str) -> bool {
    let compact: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    (15..=34).contains(&compact.len())
        && compact.as_bytes()[..2].iter().all(u8::is_ascii_alphabetic)
        && compact.as_bytes()[2..4].iter().all(u8::is_ascii_digit)
        && compact.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn decimal_amount(minor: u128, exponent: u8) -> Result<String, SerializeError> {
    if exponent > 9 {
        return Err(SerializeError::InvalidExponent);
    }
    if exponent == 0 {
        return Ok(minor.to_string());
    }
    let scale = 10_u128.checked_pow(u32::from(exponent)).ok_or(SerializeError::AmountOverflow)?;
    Ok(format!("{}.{:0width$}", minor / scale, minor % scale, width = usize::from(exponent)))
}

impl Pain001Batch {
    pub fn serialize(&self) -> Result<String, SerializeError> {
        if self.transfers.is_empty() {
            return Err(SerializeError::EmptyBatch);
        }
        if self.currency.len() != 3 || !self.currency.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(SerializeError::InvalidCurrency);
        }
        if self.currency_exponent > 9 {
            return Err(SerializeError::InvalidExponent);
        }
        for value in [&self.message_id, &self.payment_information_id, &self.initiating_party_name] {
            if value.is_empty() || value.len() > 70 {
                return Err(SerializeError::InvalidIdentifier);
            }
        }
        if !valid_iban(&self.debtor.iban) {
            return Err(SerializeError::InvalidIban);
        }
        if !valid_bic(&self.debtor.bicfi) {
            return Err(SerializeError::InvalidBic);
        }
        let mut total = 0_u128;
        for tx in &self.transfers {
            if tx.end_to_end_id.is_empty() || tx.end_to_end_id.len() > 35
                || tx.creditor_name.is_empty() || tx.creditor_name.len() > 140
                || tx.artifact_digest_hex.len() != 64
                || !tx.artifact_digest_hex.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(SerializeError::InvalidArtifactDigest);
            }
            if !valid_iban(&tx.creditor_iban) {
                return Err(SerializeError::InvalidIban);
            }
            if !valid_bic(&tx.creditor_bicfi) {
                return Err(SerializeError::InvalidBic);
            }
            if tx.amount_minor == 0 {
                return Err(SerializeError::ZeroAmount);
            }
            total = total.checked_add(tx.amount_minor).ok_or(SerializeError::AmountOverflow)?;
        }

        let tx_count = self.transfers.len();
        let mut xml = String::with_capacity(4096);
        write!(
            xml,
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Document xmlns=\"urn:iso:std:iso:20022:tech:xsd:pain.001.001.09\"><CstmrCdtTrfInitn><GrpHdr><MsgId>{}</MsgId><CreDtTm>{}</CreDtTm><NbOfTxs>{}</NbOfTxs><CtrlSum>{}</CtrlSum><InitgPty><Nm>{}</Nm></InitgPty></GrpHdr>",
            xml_escape(&self.message_id),
            xml_escape(&self.creation_datetime),
            tx_count,
            decimal_amount(total, self.currency_exponent)?,
            xml_escape(&self.initiating_party_name)
        ).expect("writing to String cannot fail");

        write!(
            xml,
            "<PmtInf><PmtInfId>{}</PmtInfId><PmtMtd>TRF</PmtMtd><NbOfTxs>{}</NbOfTxs><CtrlSum>{}</CtrlSum><ReqdExctnDt><Dt>{}</Dt></ReqdExctnDt><Dbtr><Nm>{}</Nm></Dbtr><DbtrAcct><Id><IBAN>{}</IBAN></Id></DbtrAcct><DbtrAgt><FinInstnId><BICFI>{}</BICFI></FinInstnId></DbtrAgt>",
            xml_escape(&self.payment_information_id),
            tx_count,
            decimal_amount(total, self.currency_exponent)?,
            xml_escape(&self.requested_execution_date),
            xml_escape(&self.debtor.name),
            xml_escape(&self.debtor.iban),
            xml_escape(&self.debtor.bicfi)
        ).expect("writing to String cannot fail");

        for tx in &self.transfers {
            write!(
                xml,
                "<CdtTrfTxInf><PmtId><EndToEndId>{}</EndToEndId></PmtId><Amt><InstdAmt Ccy=\"{}\">{}</InstdAmt></Amt><CdtrAgt><FinInstnId><BICFI>{}</BICFI></FinInstnId></CdtrAgt><Cdtr><Nm>{}</Nm></Cdtr><CdtrAcct><Id><IBAN>{}</IBAN></Id></CdtrAcct><RmtInf><Ustrd>{}</Ustrd><Ustrd>KALKI-ARTIFACT:{}</Ustrd></RmtInf></CdtTrfTxInf>",
                xml_escape(&tx.end_to_end_id),
                self.currency,
                decimal_amount(tx.amount_minor, self.currency_exponent)?,
                xml_escape(&tx.creditor_bicfi),
                xml_escape(&tx.creditor_name),
                xml_escape(&tx.creditor_iban),
                xml_escape(&tx.remittance_text),
                tx.artifact_digest_hex.to_ascii_lowercase()
            ).expect("writing to String cannot fail");
        }
        xml.push_str("</PmtInf></CstmrCdtTrfInitn></Document>");
        Ok(xml)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn batch() -> Pain001Batch {
        Pain001Batch {
            message_id: "KALKI-MSG-001".into(),
            creation_datetime: "2026-12-22T00:00:00Z".into(),
            requested_execution_date: "2026-12-23".into(),
            currency: "EUR".into(),
            currency_exponent: 2,
            debtor: Party {
                name: "Kalki Demo".into(),
                iban: "DE89370400440532013000".into(),
                bicfi: "COBADEFFXXX".into(),
            },
            initiating_party_name: "Kalki Demo".into(),
            payment_information_id: "KALKI-PMT-001".into(),
            transfers: vec![CreditTransfer {
                end_to_end_id: "KALKI-TX-001".into(),
                creditor_name: "Example & Co".into(),
                creditor_iban: "FR1420041010050500013M02606".into(),
                creditor_bicfi: "PSSTFRPPXXX".into(),
                amount_minor: 12345,
                artifact_digest_hex: "ab".repeat(32),
                remittance_text: "Invoice <42>".into(),
            }],
        }
    }

    #[test]
    fn serializes_minor_units_and_escapes_xml() {
        let xml = batch().serialize().expect("valid demo batch");
        assert!(xml.contains("<InstdAmt Ccy=\"EUR\">123.45</InstdAmt>"));
        assert!(xml.contains("Example &amp; Co"));
        assert!(xml.contains("Invoice &lt;42&gt;"));
        assert!(xml.contains("KALKI-ARTIFACT:"));
        assert!(xml.contains("pain.001.001.09"));
    }

    #[test]
    fn rejects_empty_batches_and_invalid_artifact_digests() {
        let mut b = batch();
        b.transfers.clear();
        assert_eq!(b.serialize(), Err(SerializeError::EmptyBatch));
        let mut b = batch();
        b.transfers[0].artifact_digest_hex = "not-a-digest".into();
        assert_eq!(b.serialize(), Err(SerializeError::InvalidArtifactDigest));
    }

    #[test]
    fn rejects_amount_overflow() {
        let mut b = batch();
        b.transfers[0].amount_minor = u128::MAX;
        let second = b.transfers[0].clone();
        b.transfers.push(CreditTransfer {
            amount_minor: 1,
            ..second
        });
        assert_eq!(b.serialize(), Err(SerializeError::AmountOverflow));
    }
}
