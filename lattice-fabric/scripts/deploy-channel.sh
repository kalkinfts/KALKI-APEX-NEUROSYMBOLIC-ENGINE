#!/usr/bin/env bash
set -euo pipefail

: "${RPC_URL:?Set RPC_URL to the target chain RPC endpoint}"
: "${DEPLOYER_PRIVATE_KEY:?Set DEPLOYER_PRIVATE_KEY in your shell or secret manager}"
: "${TOKEN_ADDRESS:?Set TOKEN_ADDRESS to an audited ERC-20 address}"
: "${FRAUD_VERIFIER_ADDRESS:?Set FRAUD_VERIFIER_ADDRESS to an independently reviewed verifier}"
CHALLENGE_PERIOD_SECONDS="${CHALLENGE_PERIOD_SECONDS:-86400}"

if [[ ! "$TOKEN_ADDRESS" =~ ^0x[0-9a-fA-F]{40}$ ]]; then
  echo "TOKEN_ADDRESS must be a 20-byte hex address" >&2
  exit 2
fi
if [[ ! "$FRAUD_VERIFIER_ADDRESS" =~ ^0x[0-9a-fA-F]{40}$ ]]; then
  echo "FRAUD_VERIFIER_ADDRESS must be a 20-byte hex address" >&2
  exit 2
fi
if [[ ! "$CHALLENGE_PERIOD_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
  echo "CHALLENGE_PERIOD_SECONDS must be a positive integer" >&2
  exit 2
fi

cat <<'NOTICE'
Deployment safety gate:
- This script deploys the current prototype contract only.
- The verifier address must be a production verifier you have independently audited.
- The repository's test verifier is a mock and MUST NOT be deployed.
- This contract does not register a RISC Zero image ID; that integration is not implemented.
- Test on a local chain or testnet first. No mainnet deployment is authorized by running this script.
NOTICE

read -r -p "Type DEPLOY-TESTNET to continue: " CONFIRM
if [[ "$CONFIRM" != "DEPLOY-TESTNET" ]]; then
  echo "Deployment cancelled."
  exit 1
fi

forge create \
  --rpc-url "$RPC_URL" \
  --private-key "$DEPLOYER_PRIVATE_KEY" \
  --constructor-args "$TOKEN_ADDRESS" "$FRAUD_VERIFIER_ADDRESS" "$CHALLENGE_PERIOD_SECONDS" \
  contracts/SovereignComputeChannel.sol:SovereignComputeChannel
