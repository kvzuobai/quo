import { defineChain, parseAbi, type Address } from "viem";

export const qmsTestnet = defineChain({
  id: 19480,
  name: "QMS Testnet",
  nativeCurrency: { name: "QMS", symbol: "QMS", decimals: 18 },
  rpcUrls: {
    default: {
      http: ["https://rpc.testnet.qms.finance"],
      webSocket: ["wss://rpc.testnet.qms.finance"],
    },
  },
  blockExplorers: {
    default: { name: "QMS Scan", url: "https://testnet.qmsscan.io" },
  },
  contracts: {
    multicall3: {
      address: "0xcA11bde05977b3631167028862bE2a173976CA11",
    },
  },
  testnet: true,
});

export const DEFAULT_FACTORY_ADDRESS = "0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1" as Address;
export const DEFAULT_IMPLEMENTATION_ADDRESS = "0x3737bBDbe7735cfe394E31Faf80d4A8EEaa74C66" as Address;
export const LIVE_PROOF_TX =
  "0x1533afc094c663957c353c3b6d5156e7e451bb1ed808b03a429f81bf2af4c4f8" as const;
export const FAUCET_URL = "https://faucet.testnet.qms.finance";
export const SCAN_URL = "https://testnet.qmsscan.io";

export const FACTORY_ADDRESS = (import.meta.env.VITE_FACTORY_ADDRESS ||
  DEFAULT_FACTORY_ADDRESS) as Address;
export const IMPLEMENTATION_ADDRESS = (import.meta.env.VITE_IMPLEMENTATION_ADDRESS ||
  DEFAULT_IMPLEMENTATION_ADDRESS) as Address;
export const IS_LIVE_DEPLOYED = Boolean(FACTORY_ADDRESS);

export const FACTORY_ABI = parseAbi([
  "function implementation() view returns (address)",
  "function accountOf(address owner) view returns (address)",
  "function predictAccountAddress(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) view returns (address)",
  "function createAccount(bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) returns (address)",
  "function createAccountFor(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) returns (address)",
]);

export const ACCOUNT_ABI = parseAbi([
  "function owner() view returns (address)",
  "function guardian() view returns (address)",
  "function pqRoot() view returns (bytes32)",
  "function usedKeyBitmap() view returns (uint16)",
  "function keyGeneration() view returns (uint32)",
  "function pqNonce() view returns (uint64)",
  "function standardNonce() view returns (uint64)",
  "function ecdsaDailyLimit() view returns (uint256)",
  "function spentToday() view returns (uint256)",
  "function remainingDailyECDSALimit() view returns (uint256)",
  "function remainingKeys() view returns (uint256)",
  "function pendingRecoveryRoot() view returns (bytes32)",
  "function recoveryExecuteAfter() view returns (uint64)",
  "function getPQDigest(address to, uint256 value, bytes data, uint256 minCallGas, uint256 keyIndex, uint64 txNonce) view returns (bytes32)",
  "function executeWithPQ(address to, uint256 value, bytes data, uint256 minCallGas, uint256 keyIndex, bytes32[] sig, bytes32[] merkleProof) returns (bool, bytes)",
  "function executeStandard(address to, uint256 value)",
  "function rotatePQRoot(bytes32 newRoot)",
  "function setGuardian(address newGuardian)",
  "function setECDSADailyLimit(uint256 newLimit)",
  "function proposeRecovery(bytes32 newRoot)",
  "function cancelRecovery()",
  "function executeRecovery()",
  "event GuardianUpdated(address indexed account, address indexed guardian)",
]);
