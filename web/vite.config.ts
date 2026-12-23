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
  zeroHash,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";

const HEX32_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_DATA_RE = /^0x([0-9a-fA-F]{2})*$/;
const MAX_BODY_BYTES = 16_384;

function loadRelayerKeyFromEnv(): Hex | null {
  const envCandidates = [process.env.RELAYER_PRIVATE_KEY, process.env.PRIVATE_KEY];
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
    "function predictAccountAddress(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) view returns (address)",
    "function createAccountFor(address accountOwner, bytes32 pqRoot, address guardian, uint256 ecdsaDailyLimit, bytes32 salt) returns (address)",
  ]);

  const accountAbi = parseAbi([
    "function pqRoot() view returns (bytes32)",
    "function executeWithPQ(address to, uint256 value, bytes data, uint256 minCallGas, uint256 keyIndex, bytes32[] sig, bytes32[] merkleProof) returns (bool, bytes)",
  ]);

  return {
    name: "quo-local-relayer",
    configureServer(server) {
      server.middlewares.use("/api/relay", async (req, res) => {
        res.setHeader("Content-Type", "application/json");

        // C-5: Block cross-site CSRF on localhost dev server
        const origin = req.headers.origin;
        if (
          origin &&
          !origin.startsWith("http://localhost:") &&
          !origin.startsWith("http://127.0.0.1:") &&
          !origin.startsWith("chrome-extension://")
        ) {
          res.statusCode = 403;
          res.end(JSON.stringify({ error: "Cross-origin request blocked" }));
          return;
        }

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

        // C-5: Require application/json to block simple text/plain CSRF
        const ct = String(req.headers["content-type"] || "");
        if (!ct.toLowerCase().includes("application/json")) {
          res.statusCode = 415;
          res.end(JSON.stringify({ error: "Content-Type must be application/json" }));
          return;
        }

        try {
          const chunks: Buffer[] = [];
          let totalBytes = 0;
          for await (const chunk of req) {
            const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
            totalBytes += buf.length;
            if (totalBytes > MAX_BODY_BYTES) {
              res.statusCode = 413;
              res.end(JSON.stringify({ error: "Payload too large" }));
              return;
            }
            chunks.push(buf);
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
            res.statusCode = 400;
            res.end(JSON.stringify({ error: "Invalid PQ relay payload" }));
            return;
          }

          const callData = (body.data || "0x") as Hex;
          if (!HEX_DATA_RE.test(callData) || callData.length > 2048) {
            res.statusCode = 400;
            res.end(JSON.stringify({ error: "Invalid or oversized calldata" }));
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
                error: `QUO Relayer (${account.address.slice(0, 6)}...${account.address.slice(-4)}) is out of testnet QMS for gas.`,
              })
            );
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
              res.statusCode = 400;
              res.end(JSON.stringify({ error: "Missing or invalid deploySpec" }));
              return;
            }
            const predicted = await publicClient.readContract({
              address: factoryAddress,
              abi: factoryAbi,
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
              res.statusCode = 400;
              res.end(JSON.stringify({ error: "deploySpec does not match vaultAddress" }));
              return;
            }
            const vaultBal = await publicClient.getBalance({ address: body.vaultAddress });
            if (vaultBal === 0n) {
              res.statusCode = 400;
              res.end(JSON.stringify({ error: "Refusing to sponsor deploy for 0 QMS vault" }));
              return;
            }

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
          } else {
            const root = await publicClient
              .readContract({
                address: body.vaultAddress,
                abi: accountAbi,
                functionName: "pqRoot",
              })
              .catch(() => zeroHash);
            if (!root || root === zeroHash) {
              res.statusCode = 400;
              res.end(JSON.stringify({ error: "Target is not a valid QUO PQ Vault" }));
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

          await publicClient.simulateContract({
            account: account.address,
            address: body.vaultAddress,
            abi: accountAbi,
            functionName: "executeWithPQ",
            args: execArgs,
          });

          const txHash = await walletClient.writeContract({
            address: body.vaultAddress,
            abi: accountAbi,
            functionName: "executeWithPQ",
            args: execArgs,
            gas: 380_000n,
          });

          res.statusCode = 200;
          res.end(JSON.stringify({ txHash, deployTxHash, pending: true }));
        } catch (err) {
          res.statusCode = 400;
          res.end(JSON.stringify({ error: "Relay rejected: " + (err as Error).message.slice(0, 120) }));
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
