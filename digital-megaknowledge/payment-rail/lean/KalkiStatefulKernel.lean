import Std

namespace Kalki.StatefulKernel

abbrev MinorUnits := Nat
abbrev CountryCode := Nat

structure LedgerSnapshot where
  rolling24hVolumeMinor : MinorUnits
  lastNonce : Nat
  rollingCapMinor : MinorUnits
  multisigThresholdMinor : MinorUnits
  signaturesBelowThreshold : Nat
  signaturesAtThreshold : Nat
  allowedCountries : List CountryCode
  trustedSenderDomains : List String
  taxRateBps : Nat
  maxTtlMs : Nat
  deriving Repr, DecidableEq

structure PaymentEnvelope where
  txId : String
  senderDomain : String
  nonce : Nat
  createdAtMs : Nat
  expiresAtMs : Nat
  amountMinor : MinorUnits
  taxWithheldMinor : MinorUnits
  payerCountry : CountryCode
  payeeCountry : CountryCode
  vatExempt : Bool
  dkimDmarcPass : Bool
  sanctionedDestination : Bool
  verifiedSignerCount : Nat
  deriving Repr, DecidableEq

def validEnvelope (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat) : Prop :=
  s.rolling24hVolumeMinor ≤ 340282366920938463463374607431768211455 ∧
  s.rollingCapMinor ≤ 340282366920938463463374607431768211455 ∧
  s.multisigThresholdMinor ≤ 340282366920938463463374607431768211455 ∧
  p.txId.length > 0 ∧ p.txId.length ≤ 128 ∧
  p.senderDomain ∈ s.trustedSenderDomains ∧
  p.dkimDmarcPass = true ∧
  p.sanctionedDestination = false ∧
  p.nonce = s.lastNonce + 1 ∧
  p.nonce ≤ 18446744073709551615 ∧
  p.createdAtMs ≤ nowMs ∧ nowMs ≤ p.expiresAtMs ∧
  p.expiresAtMs ≤ 18446744073709551615 ∧
  p.createdAtMs < p.expiresAtMs ∧
  p.expiresAtMs - p.createdAtMs ≤ s.maxTtlMs ∧
  p.amountMinor > 0 ∧
  p.amountMinor ≤ 340282366920938463463374607431768211455

def validGeofence (p : PaymentEnvelope) (s : LedgerSnapshot) : Prop :=
  p.payerCountry ∈ s.allowedCountries ∧ p.payeeCountry ∈ s.allowedCountries

def projectedVolume (p : PaymentEnvelope) (s : LedgerSnapshot) : Nat :=
  s.rolling24hVolumeMinor + p.amountMinor

def validVelocityAndApprovals (p : PaymentEnvelope) (s : LedgerSnapshot) : Prop :=
  let projected := projectedVolume p s
  projected ≤ s.rollingCapMinor ∧
  if projected ≥ s.multisigThresholdMinor then
    p.verifiedSignerCount ≥ s.signaturesAtThreshold
  else
    p.verifiedSignerCount ≥ s.signaturesBelowThreshold

def expectedTax (p : PaymentEnvelope) (s : LedgerSnapshot) : Nat :=
  if p.payerCountry = p.payeeCountry ∨ p.vatExempt then 0
  else (p.amountMinor * s.taxRateBps + 9999) / 10000

def validTax (p : PaymentEnvelope) (s : LedgerSnapshot) : Prop :=
  p.taxWithheldMinor = expectedTax p s ∧ p.taxWithheldMinor < p.amountMinor

def StatefulLegalInvariant (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat) : Prop :=
  validEnvelope p s nowMs ∧
  validGeofence p s ∧
  validVelocityAndApprovals p s ∧
  validTax p s

instance (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat) :
    Decidable (StatefulLegalInvariant p s nowMs) := by
  unfold StatefulLegalInvariant validEnvelope validGeofence
    validVelocityAndApprovals projectedVolume validTax expectedTax
  infer_instance

def decideStateful (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat) : Bool :=
  decide (StatefulLegalInvariant p s nowMs)

theorem stateful_compliance_soundness
    (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat) :
    decideStateful p s nowMs = true → StatefulLegalInvariant p s nowMs := by
  intro h
  change decide (StatefulLegalInvariant p s nowMs) = true at h
  exact decide_eq_true_eq.mp h

theorem stateful_compliance_completeness
    (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat) :
    StatefulLegalInvariant p s nowMs → decideStateful p s nowMs = true := by
  intro h
  change decide (StatefulLegalInvariant p s nowMs) = true
  exact decide_eq_true_eq.mpr h

/-- The kernel requires two approvals for the transaction that would take
    the locked rolling total to or above the configured threshold. -/
theorem threshold_requires_configured_multisig
    (p : PaymentEnvelope) (s : LedgerSnapshot) (nowMs : Nat)
    (h : StatefulLegalInvariant p s nowMs)
    (hthreshold : projectedVolume p s ≥ s.multisigThresholdMinor) :
    p.verifiedSignerCount ≥ s.signaturesAtThreshold := by
  have hvel := h.2.2.1
  change
    (s.rolling24hVolumeMinor + p.amountMinor ≤ s.rollingCapMinor) ∧
    (if s.rolling24hVolumeMinor + p.amountMinor ≥ s.multisigThresholdMinor
      then p.verifiedSignerCount ≥ s.signaturesAtThreshold
      else p.verifiedSignerCount ≥ s.signaturesBelowThreshold) at hvel
  change s.rolling24hVolumeMinor + p.amountMinor ≥ s.multisigThresholdMinor at hthreshold
  rw [if_pos hthreshold] at hvel
  exact hvel.2

end Kalki.StatefulKernel
