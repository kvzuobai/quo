/**
 * Browser-native Post-Quantum WOTS + Merkle tree Signer (keccak256, w=16, height=4 -> 16 one-time keys).
 * Matches contracts/src/PQVerifier.sol and contracts/src/QuovPQAccount.sol byte-for-byte.
 */
import {
  concatHex,
  encodePacked,
  hexToBytes,
  keccak256,
  toHex,
  type Address,
  type Hex,
} from "viem";

export const WOTS_LEN = 67;
export const WOTS_MAX = 15;
export const TREE_HEIGHT = 4;
export const MAX_KEYS = 16;

export interface XMSSKeyset {
  seed: Hex;
  root: Hex;
  leaves: Hex[];
  l1: Hex[];
  l2: Hex[];
  l3: Hex[];
}

export interface PQSignatureBundle {
  digest: Hex;
  keyIndex: number;
  sig: Hex[];
  merkleProof: Hex[];
  signTimeMs: number;
}

function assertValidKeyIndex(keyIndex: number): void {
  if (!Number.isInteger(keyIndex) || keyIndex < 0 || keyIndex >= MAX_KEYS) {
    throw new Error(`Invalid PQ keyIndex: ${keyIndex}`);
  }
}

function secretElement(seed: Hex, keyIndex: number, chainIdx: number): Hex {
  return keccak256(
    encodePacked(
      ["bytes32", "uint256", "uint256"],
      [seed, BigInt(keyIndex), BigInt(chainIdx)]
    )
  );
}

function hashChain(value: Hex, steps: number): Hex {
  let out = value;
  for (let i = 0; i < steps; i++) {
    out = keccak256(out);
  }
  return out;
}

function computeWotsLeaf(seed: Hex, keyIndex: number): Hex {
  const tips: Hex[] = new Array(WOTS_LEN);
  for (let c = 0; c < WOTS_LEN; c++) {
    tips[c] = hashChain(secretElement(seed, keyIndex, c), WOTS_MAX);
  }
  return keccak256(concatHex(tips));
}

export function generateRandomSeed(): Hex {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

export function deriveXMSSKeyset(seed: Hex): XMSSKeyset {
  if (hexToBytes(seed).length !== 32) {
    throw new Error("Master seed must be exactly 32 bytes");
  }
  const leaves: Hex[] = new Array(16);
  for (let i = 0; i < 16; i++) {
    leaves[i] = computeWotsLeaf(seed, i);
  }

  const l1: Hex[] = new Array(8);
  for (let i = 0; i < 8; i++) {
    l1[i] = keccak256(concatHex([leaves[i * 2], leaves[i * 2 + 1]]));
  }

  const l2: Hex[] = new Array(4);
  for (let i = 0; i < 4; i++) {
    l2[i] = keccak256(concatHex([l1[i * 2], l1[i * 2 + 1]]));
  }

  const l3: Hex[] = new Array(2);
  for (let i = 0; i < 2; i++) {
    l3[i] = keccak256(concatHex([l2[i * 2], l2[i * 2 + 1]]));
  }

  const root = keccak256(concatHex([l3[0], l3[1]]));
  return { seed, root, leaves, l1, l2, l3 };
}

export function computePQDigest(params: {
  chainId: bigint;
  account: Address;
  keyGeneration: number;
  keyIndex: number;
  pqNonce: bigint;
  to: Address;
  value: bigint;
  minCallGas?: bigint;
  data?: Hex;
}): Hex {
  assertValidKeyIndex(params.keyIndex);
  const dataHash = keccak256(params.data ?? "0x");
  return keccak256(
    encodePacked(
      [
        "string",
        "uint256",
        "address",
        "uint32",
        "uint256",
        "uint64",
        "address",
        "uint256",
        "uint256",
        "bytes32",
      ],
      [
        "QUOV_PQ_V1",
        params.chainId,
        params.account,
        params.keyGeneration,
        BigInt(params.keyIndex),
        params.pqNonce,
        params.to,
        params.value,
        params.minCallGas ?? 50_000n,
        dataHash,
      ]
    )
  );
}

export function signWithXMSS(
  keyset: XMSSKeyset,
  keyIndex: number,
  digest: Hex
): PQSignatureBundle {
  assertValidKeyIndex(keyIndex);
  const digestBytes = hexToBytes(digest);
  if (digestBytes.length !== 32) {
    throw new Error(`Invalid digest length: expected 32 bytes, got ${digestBytes.length}`);
  }

  const start = performance.now();
  const sig: Hex[] = new Array(WOTS_LEN);
  let checksum = 0;

  for (let i = 0; i < 32; i++) {
    const b = digestBytes[i];
    const hi = b >> 4;
    const lo = b & 0x0f;
    checksum += (WOTS_MAX - hi) + (WOTS_MAX - lo);

    sig[i * 2] = hashChain(secretElement(keyset.seed, keyIndex, i * 2), hi);
    sig[i * 2 + 1] = hashChain(secretElement(keyset.seed, keyIndex, i * 2 + 1), lo);
  }

  sig[64] = hashChain(secretElement(keyset.seed, keyIndex, 64), (checksum >> 8) & 0x0f);
  sig[65] = hashChain(secretElement(keyset.seed, keyIndex, 65), (checksum >> 4) & 0x0f);
  sig[66] = hashChain(secretElement(keyset.seed, keyIndex, 66), checksum & 0x0f);

  const merkleProof: Hex[] = [
    keyset.leaves[keyIndex ^ 1],
    keyset.l1[(keyIndex >> 1) ^ 1],
    keyset.l2[(keyIndex >> 2) ^ 1],
    keyset.l3[(keyIndex >> 3) ^ 1],
  ];

  const signTimeMs = Math.max(1, Math.round(performance.now() - start));
  return { digest, keyIndex, sig, merkleProof, signTimeMs };
}

export function verifyXMSSLocal(pqRoot: Hex, bundle: PQSignatureBundle): boolean {
  assertValidKeyIndex(bundle.keyIndex);
  const digestBytes = hexToBytes(bundle.digest);
  if (digestBytes.length !== 32) return false;
  if (bundle.sig.length !== WOTS_LEN) return false;
  if (bundle.merkleProof.length !== TREE_HEIGHT) return false;

  const tips: Hex[] = new Array(WOTS_LEN);
  let checksum = 0;

  for (let i = 0; i < 32; i++) {
    const b = digestBytes[i];
    const hi = b >> 4;
    const lo = b & 0x0f;
    checksum += (WOTS_MAX - hi) + (WOTS_MAX - lo);

    tips[i * 2] = hashChain(bundle.sig[i * 2], WOTS_MAX - hi);
    tips[i * 2 + 1] = hashChain(bundle.sig[i * 2 + 1], WOTS_MAX - lo);
  }

  tips[64] = hashChain(bundle.sig[64], WOTS_MAX - ((checksum >> 8) & 0x0f));
  tips[65] = hashChain(bundle.sig[65], WOTS_MAX - ((checksum >> 4) & 0x0f));
  tips[66] = hashChain(bundle.sig[66], WOTS_MAX - (checksum & 0x0f));

  let node = keccak256(concatHex(tips));
  let idx = bundle.keyIndex;
  for (let level = 0; level < TREE_HEIGHT; level++) {
    const sib = bundle.merkleProof[level];
    node = (idx & 1) === 0 ? keccak256(concatHex([node, sib])) : keccak256(concatHex([sib, node]));
    idx >>= 1;
  }
  return node.toLowerCase() === pqRoot.toLowerCase();
}
