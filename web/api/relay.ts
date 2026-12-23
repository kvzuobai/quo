import {
  createPublicClient,
  createWalletClient,
  defineChain,
  formatEther,
  http,
  isAddress,
  parseAbi,
  zeroHash,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

const qmsTestnet = defineChain({
  id: 19480,
  name: "QMS Testnet",
  nativeCurrency: { name: "QMS", symbol: "QMS", decimals: 18 },
  rpcUrls: {
    default: { http: ["https://rpc.testnet.qms.finance"] },
  },
  testnet: true,
});

const FACTORY_ADDRESS = (process.env.VITE_FACTORY_ADDRESS ||
  "0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1") as Address;

const FACTORY_ABI = parseAbi([
  "function predictAccountAddress(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) view returns (address)",
  "function createAccountFor(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) returns (address)",
]);

const ACCOUNT_ABI = parseAbi([
  "function pqRoot() view returns (bytes32)",
  "function executeWithPQ(address to, uint256 value, bytes data, uint256 minCallGas, uint256 keyIndex, bytes32[] sig, bytes32[] merkleProof) returns (bool, bytes)",
]);

const HEX32_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_DATA_RE = /^0x([0-9a-fA-F]{2})*$/;

interface ReqLike {
  method?: string;
  headers?: Record<string, string | string[] | undefined>;
  body?: unknown;
}

interface ResLike {
  status: (code: number) => ResLike;
  json: (data: unknown) => void;
  setHeader: (name: string, val: string) => void;
  end: () => void;
}

function resolveAllowedOrigin(originHeader: string | undefined): string | null {
  if (!originHeader) return "https://quo-vert.vercel.app";
  if (
    originHeader === "https://quo-vert.vercel.app" ||
    originHeader.startsWith("http://localhost:") ||
    originHeader.startsWith("http://127.0.0.1:") ||
    originHeader.startsWith("chrome-extension://")
  ) {
    return originHeader;
  }
  return null;
}

export default async function handler(req: ReqLike, res: ResLike) {
  const origin = typeof req.headers?.origin === "string" ? req.headers.origin : undefined;
  const allowedOrigin = resolveAllowedOrigin(origin);
  if (allowedOrigin) {
    res.setHeader("Access-Control-Allow-Origin", allowedOrigin);
    res.setHeader("Vary", "Origin");
  }
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.status(allowedOrigin ? 204 : 403).end();
    return;
  }

  if (origin && !allowedOrigin) {
    res.status(403).json({ error: "Origin not allowed" });
    return;
  }

  // C-4: Dedicated RELAYER_PRIVATE_KEY only (no fallback to admin PRIVATE_KEY)
  const rawKey = process.env.RELAYER_PRIVATE_KEY;
  if (!rawKey || !/^(?:0x)?[0-9a-fA-F]{64}$/.test(rawKey.trim())) {
    res.status(503).json({ available: false, error: "Relayer key not configured" });
    return;
  }

  const relayerKey = (rawKey.trim().startsWith("0x")
    ? rawKey.trim()
    : `0x${rawKey.trim()}`) as Hex;
  const account = privateKeyToAccount(relayerKey);
  const publicClient = createPublicClient({ chain: qmsTestnet, transport: http() });

  if (req.method === "GET") {
    const [bal, gp] = await Promise.all([
      publicClient.getBalance({ address: account.address }).catch(() => 0n),
      publicClient.getGasPrice().catch(() => 1_000_000_000n),
    ]);
    const minNeeded = (gp > 0n ? gp : 1_000_000_000n) * 450_000n;
    res.status(200).json({
      available: bal >= minNeeded,
      relayer: account.address,
      balanceQms: formatEther(bal),
    });
    return;
  }

  if (req.method !== "POST") {
    res.status(405).json({ error: "Method not allowed" });
    return;
  }

  try {
    const body = (typeof req.body === "string" ? JSON.parse(req.body) : req.body) as {
      vaultAddress: Address;
      needsDeploy?: boolean;
      deploySpec?: {
        accountOwner: Address;
        pqRoot: Hex;
        guardian: Address;
        ecdsaDailyLimit: string;
        salt: Hex;
      };
      to: Address;
      value: string;
      data: Hex;
      minCallGas: string;
      keyIndex: number;
      sig: Hex[];
      merkleProof: Hex[];
    };

    // Strict schema validation (C-4)
    if (
      !body ||
      !isAddress(body.vaultAddress) ||
      !isAddress(body.to) ||
      !Number.isInteger(body.keyIndex) ||
      body.keyIndex < 0 ||
      body.keyIndex >= 16 ||
      !Array.isArray(body.sig) ||
      body.sig.length !== 67 ||
      !body.sig.every((s) => typeof s === "string" && HEX32_RE.test(s)) ||
      !Array.isArray(body.merkleProof) ||
      body.merkleProof.length !== 4 ||
      !body.merkleProof.every((p) => typeof p === "string" && HEX32_RE.test(p))
    ) {
      res.status(400).json({ error: "Invalid PQ relay payload" });
      return;
    }

    const callData = (body.data || "0x") as Hex;
    if (!HEX_DATA_RE.test(callData) || callData.length > 2048) {
      res.status(400).json({ error: "Invalid or oversized calldata" });
      return;
    }

    const [relayerBal, liveGp] = await Promise.all([
      publicClient.getBalance({ address: account.address }).catch(() => 0n),
      publicClient.getGasPrice().catch(() => 1_000_000_000n),
    ]);
    const minNeeded = (liveGp > 0n ? liveGp : 1_000_000_000n) * 450_000n;
    if (relayerBal < minNeeded) {
      res.status(503).json({
        error: `QUO Relayer (${account.address.slice(0, 6)}...${account.address.slice(-4)}) is out of testnet QMS for gas.`,
      });
      return;
    }

    const walletClient = createWalletClient({
      account,
      chain: qmsTestnet,
      transport: http(),
    });

    const existingCode = await publicClient.getCode({ address: body.vaultAddress });
    const isAlreadyDeployed = Boolean(existingCode && existingCode !== "0x");

    let deployTxHash: Hex | undefined;
    if (!isAlreadyDeployed) {
      if (
        !body.needsDeploy ||
        !body.deploySpec ||
        !isAddress(body.deploySpec.accountOwner) ||
        !isAddress(body.deploySpec.guardian) ||
        !HEX32_RE.test(body.deploySpec.pqRoot) ||
        !HEX32_RE.test(body.deploySpec.salt)
      ) {
        res.status(400).json({ error: "Missing or invalid deploySpec for undeployed vault" });
        return;
      }

      // C-4: Verify predicted CREATE2 address matches vaultAddress and vault has balance
      const predicted = await publicClient.readContract({
        address: FACTORY_ADDRESS,
        abi: FACTORY_ABI,
        functionName: "predictAccountAddress",
        args: [
          body.deploySpec.accountOwner,
          body.deploySpec.pqRoot,
          body.deploySpec.guardian,
          BigInt(body.deploySpec.ecdsaDailyLimit || "0"),
          body.deploySpec.salt,
        ],
      });
      if (predicted.toLowerCase() !== body.vaultAddress.toLowerCase()) {
        res.status(400).json({ error: "deploySpec does not match vaultAddress" });
        return;
      }
      const vaultBal = await publicClient.getBalance({ address: body.vaultAddress });
      if (vaultBal === 0n) {
        res.status(400).json({ error: "Refusing to sponsor deploy for 0 QMS vault" });
        return;
      }

      deployTxHash = await walletClient.writeContract({
        address: FACTORY_ADDRESS,
        abi: FACTORY_ABI,
        functionName: "createAccountFor",
        args: [
          body.deploySpec.accountOwner,
          body.deploySpec.pqRoot,
          body.deploySpec.guardian,
          BigInt(body.deploySpec.ecdsaDailyLimit || "0"),
          body.deploySpec.salt,
        ],
      });
      await publicClient.waitForTransactionReceipt({
        hash: deployTxHash,
        pollingInterval: 500,
      });
    } else {
      // Verify target contract is a QUO vault with active pqRoot
      const root = await publicClient
        .readContract({
          address: body.vaultAddress,
          abi: ACCOUNT_ABI,
          functionName: "pqRoot",
        })
        .catch(() => zeroHash);
      if (!root || root === zeroHash) {
        res.status(400).json({ error: "Target address is not a valid QUO PQ Vault" });
        return;
      }
    }

    const execArgs = [
      body.to,
      BigInt(body.value || "0"),
      callData,
      BigInt(body.minCallGas || "50000"),
      BigInt(body.keyIndex),
      body.sig,
      body.merkleProof,
    ] as const;

    // C-4: Mandatory simulation before paying gas (prevents invalid-sig gas draining)
    await publicClient.simulateContract({
      account: account.address,
      address: body.vaultAddress,
      abi: ACCOUNT_ABI,
      functionName: "executeWithPQ",
      args: execArgs,
    });

    const txHash = await walletClient.writeContract({
      address: body.vaultAddress,
      abi: ACCOUNT_ABI,
      functionName: "executeWithPQ",
      args: execArgs,
      gas: 380_000n,
    });

    res.status(200).json({ txHash, deployTxHash, pending: true });
  } catch (err) {
    res.status(400).json({ error: "Relay rejected: " + (err as Error).message.slice(0, 120) });
  }
}
