# QUO — Post-Quantum One-Time Wallet for QMS Network

**QUO** (*Post-Quantum One-Time Vault*) is a standalone Post-Quantum Smart Account wallet (**Web + Chrome Extension MV3**) built natively for **QMS Network** (Chain ID `19480`) using pure `keccak256` **hash-based Winternitz one-time signatures (WOTS) + Merkle tree** verified on-chain.

---

### Honest Threat Model & Architecture
QMS Network secures consensus (`Casimir` PoUW) and hybrid post-quantum finality (`ML-DSA-44 + Ed25519`), yet user accounts still rely on quantum-vulnerable ECDSA (`secp256k1`).

- **True PQ Vault Boundary (`QuovFactory.sol` CREATE2 Standalone Account):** A standalone smart account has **no protocol-level ECDSA private key**, so it cannot be re-delegated or drained by a quantum attacker.
- **Honest EIP-7702 Positioning:** While `QuovPQAccount.sol` is compatible with QMS's EIP-7702 (tx type 4) as a UX migration bridge, standard EIP-7702 EOAs retain their protocol-level `secp256k1` key and remain vulnerable to Type-4 re-delegation until QMS Reth introduces an irreversible delegation-lock flag. QUO explicitly documents this boundary and targets standalone CREATE2 vaults (with 1-Click Migration from MetaMask / legacy EOAs) for true quantum security today.

---

### Key Product & Security Features
1. **Strict PQ-Only Mode (`ecdsaDailyLimit = 0` default):** Every transfer and privileged mutation (`rotatePQRoot`, `setECDSADailyLimit`, `setGuardian`, `cancelRecovery`) enforces `onlyPQExecution` (`msg.sender == address(this) && _inPQExecution`).
2. **One-Time Key Replay Guard + Domain Separation (`PQVerifier.sol`):** Verifies 67 Winternitz one-time signature (WOTS) chains (`w=16`) + 4-level Merkle tree proof over a domain-separated digest (`"QUOV_PQ_V1"`, `chainid`, `address(this)`, `keyGeneration`, `keyIndex`, `pqNonce`, `to`, `value`, `minCallGas`, `keccak256(data)`), permanently burning `usedKeyBitmap` before external calls (`nonReentrant`), with `LastKeyMustRotateRoot` protection.
3. **3-Layer Non-Custodial Recovery (Zero Raw Seed Exposure):**
   - **Layer 1 (Extension — 0s wait):** Automatic encrypted sync (`PBKDF2 250k + AES-256-GCM`) via `chrome.storage.sync`.
   - **Layer 2 (Web & Extension — 0s wait):** Encrypted `.quo` backup & instant restore (auto-downloaded after on-chain `Rotate Seals`).
   - **Layer 3 (Emergency — 48h timelock):** On-chain Guardian Recovery with automatic old-vault discovery via QMSScan API, cancellable anytime via PQ signature.
4. **Sponsored Gasless Relayer (`/api/relay`):** Permissionless `createAccountFor` + `executeWithPQ` relaying with non-blocking confirmation so users never have to fund a separate Gas Payer EOA.
5. **1-Click Migration & Safe Send:** Sweep QMS from MetaMask / legacy EOAs directly into a standalone CREATE2 QUO Vault, plus Own-Vault Quick-Pick and instant on-chain Recipient Pre-Check.

---

### Live Deployment on QMS Testnet 2 (`Chain ID 19480`)
- **`QuovFactory` (Verified):** https://testnet.qmsscan.io/address/0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1
- **`QuovPQAccount` (Implementation):** https://testnet.qmsscan.io/address/0x3737bBDbe7735cfe394E31Faf80d4A8EEaa74C66
- **Live Strict-PQ Vault (`ecdsaDailyLimit = 0`):** https://testnet.qmsscan.io/address/0xe0007C785D99abc1dBcD0b9E6daED59350D7c3e2
- **Live On-Chain PQ Transfer (`executeWithPQ`, Key #0 burned):** https://testnet.qmsscan.io/tx/0x1533afc094c663957c353c3b6d5156e7e451bb1ed808b03a429f81bf2af4c4f8

### Measured Benchmarks & Verification
- **On-chain PQ verification + transfer (`executeWithPQ`):** **`228,927 gas`** measured on QMS Testnet 2 ([live proof tx `0x1533...c4f8`](https://testnet.qmsscan.io/tx/0x1533afc094c663957c353c3b6d5156e7e451bb1ed808b03a429f81bf2af4c4f8); varies ~229k–313k gas depending on WOTS chain depth and cold/warm storage; pure `keccak256`, no hard fork or L1 precompile required)
- **Browser WOTS + Merkle tree signing (`web/src/pqCrypto.ts`):** **~11 ms**
- **Foundry Suite:** **18/18 tests PASS** (`QuovPQTest`: **16** adversarial unit tests; `QuovPQInvariantTest`: **2** stateful invariant fuzz tests, **128,000** randomized ECDSA attack calls each on a `0.1 QMS` daily-limit configuration)
- **Independent Harness Auditor (`harness/auditor.py`):** **`APPROVED` (12/12 checks PASS)** including Solidity/TS crypto parity, non-exportable vault (`REG-007`), E2E relayer safety (`REG-008`), independent CREATE2 salt (`REG-009`), and frontend/relayer hardening (`REG-010`).

---

## Quickstart

```bash
# 1. Run 18 Foundry adversarial & stateful invariant fuzz tests
cd contracts && forge test -vv

# 2. Run independent 12-check auditor gate
python harness/auditor.py

# 3. Run wallet web app (includes local /api/relay dev middleware)
cd web && npm install && npm run dev

# 4. Build Chrome Extension MV3 (outputs to ./extension/)
cd web && npm run build:ext
```

### Vercel Deployment (`Root Directory: web`)
Set these environment variables in Vercel:
- `VITE_FACTORY_ADDRESS=0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1`
- `VITE_IMPLEMENTATION_ADDRESS=0x3737bBDbe7735cfe394E31Faf80d4A8EEaa74C66`
- `RELAYER_PRIVATE_KEY=<your-testnet-relayer-key>` *(server-only for `/api/relay`, never prefix with `VITE_`)*
