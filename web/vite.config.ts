import fs from "node:fs";
import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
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

function loadRelayerKeyFromEnv(): Hex | null {
  const envCandidates = [
    process.env.RELAYER_PRIVATE_KEY,
    process.env.PRIVATE_KEY,
  ];
  for (const c of envCandidates) {
    if (c && /^(?:0x)?[0-9a-fA-F]{64}$/.test(c.trim())) {
      const t = c.trim();
      return (t.startsWith("0x") ? t : `0x${t}`) as Hex;
    }
  }
  try {
    const envPath = path.resolve(__dirname, "../contracts/.env");
    if (fs.existsSync(envPath)) {
      const content = fs.readFileSync(envPath, "utf-8");
      const m = /(?:RELAYER_PRIVATE_KEY|PRIVATE_KEY)\s*=\s*["']?(0x)?([0-9a-fA-F]{64})["']?/.exec(
        content
      );
      if (m) {
        return `0x${m[2]}` as Hex;
      }
    }
  } catch {
    // Ignore read errors
  }
  return null;
}

function quoLocalRelayerPlugin(): Plugin {
  const qmsTestnet = defineChain({
    id: 19480,
    name: "QMS Testnet",
    nativeCurrency: { name: "QMS", symbol: "QMS", decimals: 18 },
    rpcUrls: { default: { http: ["https://rpc.testnet.qms.finance"] } },
    testnet: true,
  });

  const factoryAddress = (process.env.VITE_FACTORY_ADDRESS ||
    "0x93164B0a22a69a7cc4fEBBaD39dB2E1D0F0c88D1") as Address;

  const factoryAbi = parseAbi([
    "function createAccountFor(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) returns (address)",
  ]);

  const accountAbi = parseAbi([
    "function executeWithPQ(address to, uint256 value, bytes data, uint256 minCallGas, uint256 keyIndex, bytes32[] sig, bytes32[] merkleProof) returns (bool, bytes)",
  ]);

  return {
    name: "quo-local-relayer",
    configureServer(server) {
      server.middlewares.use("/api/relay", async (req, res) => {
        res.setHeader("Content-Type", "application/json");
        const key = loadRelayerKeyFromEnv();
        if (!key) {
          res.statusCode = 503;
          res.end(JSON.stringify({ available: false, error: "Relayer key not found" }));
          return;
        }

        const account = privateKeyToAccount(key);
        const publicClient = createPublicClient({ chain: qmsTestnet, transport: http() });

        if (req.method === "GET") {
          const [bal, gp] = await Promise.all([
            publicClient.getBalance({ address: account.address }).catch(() => 0n),
            publicClient.getGasPrice().catch(() => 1_000_000_000n),
          ]);
          const minNeeded = (gp > 0n ? gp : 1_000_000_000n) * 450_000n;
          res.statusCode = 200;
          res.end(
            JSON.stringify({
              available: bal >= minNeeded,
              relayer: account.address,
              balanceQms: formatEther(bal),
            })
          );
          return;
        }

        if (req.method !== "POST") {
          res.statusCode = 405;
          res.end(JSON.stringify({ error: "Method not allowed" }));
          return;
        }

        try {
          const chunks: Buffer[] = [];
          for await (const chunk of req) {
            chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
          }
          const body = JSON.parse(Buffer.concat(chunks).toString("utf-8")) as {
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
            res.statusCode = 400;
            res.end(JSON.stringify({ error: "Invalid vaultAddress or recipient" }));
            return;
          }

          const [relayerBal, liveGp] = await Promise.all([
            publicClient.getBalance({ address: account.address }).catch(() => 0n),
            publicClient.getGasPrice().catch(() => 1_000_000_000n),
          ]);
          const minNeeded = (liveGp > 0n ? liveGp : 1_000_000_000n) * 450_000n;
          if (relayerBal < minNeeded) {
            res.statusCode = 503;
            res.end(
              JSON.stringify({
                error: `QUO Relayer (${account.address.slice(0, 6)}...${account.address.slice(-4)}) is out of testnet QMS for gas — send ~0.05 QMS to it from Faucet.`,
              })
            );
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
                address: factoryAddress,
                abi: factoryAbi,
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
            abi: accountAbi,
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

          // Return txHash immediately (~1s) instead of blocking 22s for QMS block mining
          res.statusCode = 200;
          res.end(JSON.stringify({ txHash, deployTxHash, pending: true }));
        } catch (err) {
          res.statusCode = 500;
          res.end(JSON.stringify({ error: (err as Error).message.slice(0, 200) }));
        }
      });
    },
  };
}

export default defineConfig({
  plugins: [react(), quoLocalRelayerPlugin()],
  build: {
    target: "esnext",
  },
});
