# Deployment guide

This is a guarded **testnet-only deployment helper** for the current Solidity prototype.

## Preconditions

- Foundry installed and dependencies available.
- A local test chain or testnet RPC endpoint.
- An ERC-20 test token address.
- A separately implemented and independently reviewed fraud-verifier contract address.
- A deployer key held in a local secret manager or shell environment. Never paste it into chat, commit it, or put it in a public .env file.

## Run

From `lattice-fabric/`:

```sh
cp .env.example .env
# Fill .env locally; keep it untracked.
set -a
source .env
set +a
bash scripts/deploy-channel.sh
```

The script requires typing `DEPLOY-TESTNET` before it submits a deployment transaction.

## Critical limitations

- The current Solidity contract takes a generic `IFraudVerifier` address at construction.
- The Foundry tests use `MockFraudVerifier`; never deploy that mock.
- The current contract has no RISC Zero image-ID registry and no production RISC Zero verifier adapter.
- The repository does not yet include a RISC Zero guest/host build pipeline or hardware quote validation.
- A successful deployment does not mean the verifier is sound, the contract is audited, or the compute network is production-ready.

Do not deploy to mainnet. Before any production deployment, implement and test the real verifier adapter, define the public journal schema, add verifier/image-ID governance, run adversarial contract tests, and obtain an independent security audit.
