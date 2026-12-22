import Std

namespace Kalki.LegalKernel

abbrev MinorUnits := Nat
abbrev CountryCode := Nat

structure PaymentIR where
  txId : String
  senderDomain : String
  destinationRef : String
  dkimDmarcPass : Bool
  nonce : Nat
  createdAtMs : Nat
  expiresAtMs : Nat
  amountMinor : MinorUnits
  taxWithheldMinor : MinorUnits
  payerCountry : CountryCode
  payeeCountry : CountryCode
  vatExempt : Bool
  verifiedSignerCount : Nat
  deriving Repr, DecidableEq

structure Policy where
  allowedCountries : List CountryCode
  trustedSenderDomains : List String
  maxAmountMinor : MinorUnits
  thresholdMinor : MinorUnits
  signaturesBelow : Nat
  signaturesAtOrAbove : Nat
  taxRateBps : Nat
  maxTtlMs : Nat
  deriving Repr, DecidableEq

def validEnvelope (p : PaymentIR) (policy : Policy) (nowMs : Nat) : Prop :=
  p.txId.length > 0 ∧
  p.txId.length ≤ 128 ∧
  p.senderDomain.length > 0 ∧
  p.senderDomain.length ≤ 253 ∧
  p.destinationRef.length > 0 ∧
  p.destinationRef.length ≤ 128 ∧
  p.dkimDmarcPass = true ∧
  p.senderDomain ∈ policy.trustedSenderDomains ∧
  p.nonce > 0 ∧
  p.nonce ≤ 18446744073709551615 ∧
  p.createdAtMs ≤ 18446744073709551615 ∧
  p.expiresAtMs ≤ 18446744073709551615 ∧
  p.createdAtMs ≤ nowMs ∧
  nowMs ≤ p.expiresAtMs ∧
  p.createdAtMs < p.expiresAtMs ∧
  p.expiresAtMs - p.createdAtMs ≤ policy.maxTtlMs ∧
  p.amountMinor > 0 ∧
  p.amountMinor ≤ 340282366920938463463374607431768211455 ∧
  p.amountMinor ≤ policy.maxAmountMinor

def validGeofence (p : PaymentIR) (policy : Policy) : Prop :=
  p.payerCountry ∈ policy.allowedCountries ∧
  p.payeeCountry ∈ policy.allowedCountries

def requiredSignatures (p : PaymentIR) (policy : Policy) : Nat :=
  if p.amountMinor ≥ policy.thresholdMinor
  then policy.signaturesAtOrAbove
  else policy.signaturesBelow

def validSignatures (p : PaymentIR) (policy : Policy) : Prop :=
  p.verifiedSignerCount ≥ requiredSignatures p policy

def expectedTax (p : PaymentIR) (policy : Policy) : Nat :=
  if p.payerCountry = p.payeeCountry ∨ p.vatExempt = true then 0
  else (p.amountMinor * policy.taxRateBps + 9999) / 10000

def validTax (p : PaymentIR) (policy : Policy) : Prop :=
  p.taxWithheldMinor = expectedTax p policy ∧
  p.taxWithheldMinor < p.amountMinor

def LegalInvariant (p : PaymentIR) (policy : Policy) (nowMs : Nat) : Prop :=
  validEnvelope p policy nowMs ∧
  validGeofence p policy ∧
  validSignatures p policy ∧
  validTax p policy

/-- Executable decision procedure generated from the exact proposition. -/
instance (p : PaymentIR) (policy : Policy) (nowMs : Nat) :
    Decidable (LegalInvariant p policy nowMs) := by
  unfold LegalInvariant validEnvelope validGeofence validSignatures validTax
  infer_instance

def decideCompliance (p : PaymentIR) (policy : Policy) (nowMs : Nat) : Bool :=
  decide (LegalInvariant p policy nowMs)

theorem compliance_soundness (p : PaymentIR) (policy : Policy) (nowMs : Nat) :
    decideCompliance p policy nowMs = true → LegalInvariant p policy nowMs := by
  intro h
  change decide (LegalInvariant p policy nowMs) = true at h
  exact decide_eq_true_eq.mp h

theorem compliance_completeness (p : PaymentIR) (policy : Policy) (nowMs : Nat) :
    LegalInvariant p policy nowMs → decideCompliance p policy nowMs = true := by
  intro h
  change decide (LegalInvariant p policy nowMs) = true
  exact decide_eq_true_eq.mpr h
end Kalki.LegalKernel
