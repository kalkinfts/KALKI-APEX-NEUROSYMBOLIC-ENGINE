import Std
import KalkiLegalKernel

open Kalki.LegalKernel

def demoPolicy : Policy := {
  allowedCountries := [480, 250, 276, 702, 826],
  trustedSenderDomains := ["treasury.example"],
  maxAmountMinor := 50000000,
  thresholdMinor := 1000000,
  signaturesBelow := 1,
  signaturesAtOrAbove := 2,
  taxRateBps := 1500,
  maxTtlMs := 300000
}

def validDemo : PaymentIR := {
  txId := "demo-001",
  senderDomain := "treasury.example",
  destinationRef := "beneficiary-token-01",
  dkimDmarcPass := true,
  nonce := 1,
  createdAtMs := 1000,
  expiresAtMs := 60000,
  amountMinor := 100000,
  taxWithheldMinor := 15000,
  payerCountry := 480,
  payeeCountry := 250,
  vatExempt := false,
  verifiedSignerCount := 1
}

#eval decideCompliance validDemo demoPolicy 2000
