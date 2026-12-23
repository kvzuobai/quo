# QUO — QMS Builder Program (Cohort 2) Application Kit

Form URL: `https://qms.finance/builders-program/apply`

---

## Step 01 — You & Your Team

- **Name or nickname *:** `<YOUR_NAME>`
- **Email *:** `<YOUR_EMAIL>`
- **Discord handle *:** `<YOUR_DISCORD>` *(max 32 chars)*
- **X handle *:** `@<YOUR_X_HANDLE>` *(open X DMs so QMS can reach out)*
- **Founder 01 — Name *:** `<YOUR_FULL_NAME>`
- **Founder 01 — Role *:** `Founder & Smart Contract Engineer` *(max 30 chars)*
- **Founder 01 — Link *:** `https://github.com/<YOUR_GITHUB>`
- **Are the founders publicly identifiable? *:** `Yes, fully`

**Relevant experience and past projects * (≤ 400 chars):**
> Smart-contract security & Web3 engineer focused on EVM account abstraction, Solidity cryptography, and adversarial invariant testing. Built QUO—a Post-Quantum Smart Account with pure keccak256 hash-based Winternitz one-time signatures + Merkle tree verification (~246k gas) and 128k-call Foundry fuzz testing—closing the ECDSA vulnerability gap on QMS Testnet 2 (Chain ID 19480).

*(~382 / 400 chars)*

---

## Step 02 — Your Project

- **Project Name:** `QUO`
- **One-liner:**
  > Standalone Post-Quantum Smart Account & Chrome wallet for QMS using on-chain keccak256 hash-based Winternitz one-time signatures + Merkle tree (~246k gas), live on Testnet 2.
- **Category:** `Wallets / Post-Quantum Smart Accounts`
- **Stage:** `Hardened Testnet MVP (16 adversarial tests + 128k-call Foundry fuzz suite + Web App & Extension)`
- **Links:**
  - **GitHub:** `https://github.com/kvzuobai/quo`
  - **Live Demo:** `https://quo-vert.vercel.app/`
  - **QMS Scan Contracts (Live on Testnet 2 · Chain ID 19480):**
    - `QuovFactory` (Verified): `https://testnet.qmsscan.io/address/0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1`
    - `QuovPQAccount` (Implementation): `https://testnet.qmsscan.io/address/0x3737bBDbe7735cfe394E31Faf80d4A8EEaa74C66`
    - Live Strict-PQ Vault (`ecdsaDailyLimit = 0`): `https://testnet.qmsscan.io/address/0xe0007C785D99abc1dBcD0b9E6daED59350D7c3e2`
    - Live `createAccount` tx: `https://testnet.qmsscan.io/tx/0x6ba8dd7d69ff0f01edcd0a69f84157bf7af4cd12c5043c2af329cf468a5b03c2`
    - Live `executeWithPQ` (67-chain WOTS + 4-level Merkle proof) tx: `https://testnet.qmsscan.io/tx/0x1533afc094c663957c353c3b6d5156e7e451bb1ed808b03a429f81bf2af4c4f8`

### What are you building & Why QMS?
> QMS Testnet 2 (`19480`) already delivers PoUW consensus (`Casimir`) and hybrid post-quantum finality (`ML-DSA-44 + Ed25519`), while user accounts still rely on quantum-vulnerable ECDSA (`secp256k1`).
>
> **Honest Protocol Boundary (CREATE2 vs EIP-7702):**
> Under standard EIP-7702, an EOA retains its protocol-level `secp256k1` key—meaning a quantum attacker who breaks ECDSA can sign a new Type-4 tx to re-delegate the account away. Therefore, Quov positions **standalone `CREATE2` smart accounts (`QuovFactory.sol`)** as the **true quantum-resistant vault today** (zero protocol-level ECDSA key, impossible to re-delegate), while supporting EIP-7702 as a UX migration bridge and proposing a QMS Reth protocol flag for irreversible delegation locking.
>
> **Measured Engineering Proof:**
> - **`PQVerifier.sol`:** Pure `keccak256` 67-chain hash-based Winternitz one-time signatures ($w=16$) + 4-level Merkle tree verifier with full domain separation (`"QUOV_PQ_V1"`, `chainid`, `address(this)`, `keyGeneration`, `keyIndex`, `nonce`). **Measured cost: `246,451 gas`** for full PQ verification + transfer, **~11ms** signing in browser.
> - **Hardened `QuovPQAccount.sol`:** 24h rolling `ecdsaDailyLimit` (native QMS only, blocks ERC-20 calldata drains & spam-drains; `0` = Strict PQ-Only), `onlyPQExecution` guard on all privilege mutations (ECDSA owner cannot raise limits or rotate `pqRoot`), and a 48-hour Guardian Recovery Timelock cancellable via PQ signature (guardian recommended to be a PQ account/multisig).
> - **Adversarial Verification:** 16 attack-scenario unit tests + 2 Foundry stateful invariant fuzz tests (**128,000 randomized ECDSA-compromised attack calls** against a `0.1 QMS` daily-limit configuration, 0 invariant violations).

---

## Step 03 — Traction, Users & 90-Day Plan

- **Days 1–30 (Testnet 2 Live Proof & `@quov/pq-sdk`):**
  - Deploy & verify `QuovFactory` + `QuovPQAccount` on QMS Testnet 2 (`19480`), publish live QMSScan tx proofs (ECDSA daily-cap block, PQ-signed transfer, leafIndex replay block) and live Vercel wallet demo.
  - Release `@quov/pq-sdk` so QMS wallets & dApps can embed hash-based Winternitz one-time signature + Merkle tree signing in 5 lines of code.
- **Days 31–60 (Deep Merkle Trees, Passkey Backup & Ecosystem Integrations):**
  - Scale Merkle trees to height 8–10 (256–1,024 one-time keys/root) with Passkey-encrypted seed backup and `Permit2` gas-sponsored PQ relayer.
  - Partner with Cohort 1 wallet & multisig teams on QMS to offer PQ Treasury Vaults; complete external audit.
- **Days 61–90 (Mainnet Launch & Native PQ Precompile Readiness):**
  - Launch on QMS Mainnet and add pluggable verifier adapters for native QMS L1 PQ precompiles (e.g., ML-DSA-44) as they ship.

---

## Step 04 — Support & Submit

1. **QMS Reth / Protocol Collaboration:** Discuss adding an irreversible EIP-7702 delegation-lock flag and future ML-DSA precompile interfaces so Quov aligns with QMS's native PQ roadmap.
2. **Ecosystem Introductions:** Connect with Cohort 1 wallet, lending, and multisig teams to integrate Quov as QMS's shared Post-Quantum account layer.
3. **Visibility:** Feature Quov in "Built on QMS" alongside our live Testnet 2 gas benchmarks & demo.
