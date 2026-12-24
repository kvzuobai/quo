# QUO Smart Contracts (QMS Testnet 2)

Foundry smart-contract suite for **QUO** (*Post-Quantum One-Time Vault*) on **QMS Network** (`Chain ID 19480`).

## Architecture
- [`src/PQVerifier.sol`](./src/PQVerifier.sol): Pure `keccak256` 67-chain Winternitz one-time signature (WOTS, `w=16`) + 4-level Merkle tree verifier with domain separation (`"QUOV_PQ_V1"`).
- [`src/QuovPQAccount.sol`](./src/QuovPQAccount.sol): Standalone Post-Quantum Smart Account with strict PQ-only execution (`ecdsaDailyLimit = 0` default), `onlyPQExecution` privilege guard, `usedKeyBitmap` pre-call replay burn, `LastKeyMustRotateRoot` protection, and 48-hour cancellable Guardian Recovery.
- [`src/QuovFactory.sol`](./src/QuovFactory.sol): Deterministic `CREATE2` ERC-1167 minimal-proxy factory (`createAccount`, `createAccountFor`, `predictAccountAddress`).

## Live Deployment (`QMS Testnet 2 · Chain ID 19480`)
- **`QuovFactory` (Verified):** `0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1`
- **`QuovPQAccount` (Implementation):** `0x3737bBDbe7735cfe394E31Faf80d4A8EEaa74C66`

## Commands

```bash
# Build contracts (requires via_ir = true + optimizer = true in foundry.toml)
forge build

# Run full test suite (16 adversarial unit tests + 2 stateful invariant fuzz tests, 128k calls each)
forge test -vv
```
