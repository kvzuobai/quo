import {
  createPublicClient,
  createWalletClient,
  defineChain,
  formatEther,
  http,
  isAddress,
  parseAbi,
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
  "function createAccountFor(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) returns (address)",
]);

const ACCOUNT_ABI = parseAbi([
  "function executeWithPQ(address to, uint256 value, bytes data, uint256 minCallGas, uint256 keyIndex, bytes32[] sig, bytes32[] merkleProof) returns (bool, bytes)",
]);

interface ReqLike {
  method?: string;
  body?: unknown;
}

interface ResLike {
  status: (code: number) => ResLike;
  json: (data: unknown) => void;
  setHeader: (name: string, val: string) => void;
  end: () => void;
}

export default async function handler(req: ReqLike, res: ResLike) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }

  const rawKey = process.env.RELAYER_PRIVATE_KEY || process.env.PRIVATE_KEY;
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

    if (!body || !isAddress(body.vaultAddress) || !isAddress(body.to)) {
      res.status(400).json({ error: "Invalid vaultAddress or recipient" });
      return;
    }

    const [relayerBal, liveGp] = await Promise.all([
      publicClient.getBalance({ address: account.address }).catch(() => 0n),
      publicClient.getGasPrice().catch(() => 1_000_000_000n),
    ]);
    const minNeeded = (liveGp > 0n ? liveGp : 1_000_000_000n) * 450_000n;
    if (relayerBal < minNeeded) {
      res.status(503).json({
        error: `QUO Relayer (${account.address.slice(0, 6)}...${account.address.slice(-4)}) is out of testnet QMS for gas — top up from Faucet.`,
      });
      return;
    }

    const walletClient = createWalletClient({
      account,
      chain: qmsTestnet,
      transport: http(),
    });

    let deployTxHash: Hex | undefined;
    if (body.needsDeploy && body.deploySpec) {
      const code = await publicClient.getCode({ address: body.vaultAddress });
      if (!code || code === "0x") {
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
      }
    }

    const txHash = await walletClient.writeContract({
      address: body.vaultAddress,
      abi: ACCOUNT_ABI,
      functionName: "executeWithPQ",
      args: [
        body.to,
        BigInt(body.value || "0"),
        body.data || "0x",
        BigInt(body.minCallGas || "50000"),
        BigInt(body.keyIndex),
        body.sig,
        body.merkleProof,
      ],
      gas: 380_000n,
    });

    res.status(200).json({ txHash, deployTxHash, pending: true });
  } catch (err) {
    res.status(500).json({ error: (err as Error).message.slice(0, 200) });
  }
}
