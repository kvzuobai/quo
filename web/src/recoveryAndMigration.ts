import {
  createWalletClient,
  decodeAbiParameters,
  formatEther,
  http,
  isAddress,
  parseAbiItem,
  zeroHash,
  type Address,
  type Hex,
  type PublicClient,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { ACCOUNT_ABI, FACTORY_ADDRESS, SCAN_URL, qmsTestnet } from "./config";

export interface DiscoveredGuardianVault {
  address: Address;
  balanceWei: bigint;
  pqRoot: Hex;
  pendingRecoveryRoot: Hex;
  recoveryExecuteAfter: bigint;
}

const GUARDIAN_UPDATED_EVENT = parseAbiItem(
  "event GuardianUpdated(address indexed account, address indexed guardian)"
);

interface ScanLogItem {
  topics?: string[];
  decoded?: {
    parameters?: { name?: string; value?: string }[];
  };
}

const ACCOUNT_DEPLOYED_TOPIC =
  "0xf0acda094aefca0f382f1150baa03e8c050833d76fb46857830a24f2c5abcdcb";

async function fetchFactoryDeployedVaultSet(): Promise<Set<string>> {
  const deployed = new Set<string>();
  try {
    let nextQuery = "";
    for (let page = 0; page < 10; page++) {
      const url = `${SCAN_URL}/api/v2/addresses/${FACTORY_ADDRESS}/logs${nextQuery}`;
      const res = await fetch(url);
      if (!res.ok) break;
      const data = (await res.json()) as {
        items?: ScanLogItem[];
        next_page_params?: Record<string, string | number> | null;
      };
      for (const item of data.items ?? []) {
        const t0 = item.topics?.[0]?.toLowerCase();
        if (t0 && t0 !== ACCOUNT_DEPLOYED_TOPIC) continue;
        const paramAddr = item.decoded?.parameters?.find((p) => p.name === "account")?.value;
        if (paramAddr && isAddress(paramAddr)) {
          deployed.add(paramAddr.toLowerCase());
          continue;
        }
        const topic2 = item.topics?.[2];
        if (topic2 && topic2.length === 66) {
          const derived = `0x${topic2.slice(26)}`;
          if (isAddress(derived)) {
            deployed.add(derived.toLowerCase());
          }
        }
      }
      if (!data.next_page_params) break;
      const qs = new URLSearchParams();
      for (const [k, v] of Object.entries(data.next_page_params)) {
        qs.set(k, String(v));
      }
      nextQuery = `?${qs.toString()}`;
    }
  } catch {
    // Ignore network errors
  }
  return deployed;
}

/**
 * H-5: Verifies that `vaultAddress` was genuinely deployed by QuovFactory.
 */
export async function isFactoryDeployedVault(vaultAddress: Address): Promise<boolean> {
  const deployed = await fetchFactoryDeployedVaultSet();
  return deployed.has(vaultAddress.toLowerCase());
}

/**
 * Automatically discovers all QUO Smart Accounts on QMS Testnet that currently have
 * `guardianAddress` set as their active on-chain Guardian — strictly verified against
 * QuovFactory AccountDeployed logs (H-5) to prevent fake contract phishing.
 */
export async function scanProtectedVaultsForGuardian(
  publicClient: PublicClient,
  guardianAddress: Address
): Promise<DiscoveredGuardianVault[]> {
  const factoryVaults = await fetchFactoryDeployedVaultSet();
  const candidateSet = new Set<Address>();
  for (const lower of factoryVaults) {
    candidateSet.add(lower as Address);
  }

  // Also scan the latest 95 blocks via RPC for brand-new deployments, keeping only factory vaults
  try {
    const latestBlock = await publicClient.getBlockNumber();
    const fromBlock = latestBlock > 95n ? latestBlock - 95n : 0n;
    const logs = await publicClient.getLogs({
      event: GUARDIAN_UPDATED_EVENT,
      args: { guardian: guardianAddress },
      fromBlock,
      toBlock: latestBlock,
    });
    for (const log of logs) {
      if (log.args.account && factoryVaults.has(log.args.account.toLowerCase())) {
        candidateSet.add(log.args.account);
      }
    }
  } catch {
    // Ignore RPC tail errors
  }

  // 3. Verify live on-chain guardian() & state in parallel across all candidates
  const checked = await Promise.all(
    Array.from(candidateSet).map(async (addr): Promise<DiscoveredGuardianVault | null> => {
      try {
        const [currentGuardian, balanceWei, pqRoot, pendingRecoveryRoot, recoveryExecuteAfter] =
          await Promise.all([
            publicClient.readContract({
              address: addr,
              abi: ACCOUNT_ABI,
              functionName: "guardian",
            }),
            publicClient.getBalance({ address: addr }),
            publicClient.readContract({
              address: addr,
              abi: ACCOUNT_ABI,
              functionName: "pqRoot",
            }),
            publicClient.readContract({
              address: addr,
              abi: ACCOUNT_ABI,
              functionName: "pendingRecoveryRoot",
            }),
            publicClient.readContract({
              address: addr,
              abi: ACCOUNT_ABI,
              functionName: "recoveryExecuteAfter",
            }),
          ]);

        if (currentGuardian.toLowerCase() === guardianAddress.toLowerCase()) {
          return {
            address: addr,
            balanceWei,
            pqRoot,
            pendingRecoveryRoot,
            recoveryExecuteAfter,
          };
        }
      } catch {
        // Skip non-conforming contracts
      }
      return null;
    })
  );

  return checked.filter((v): v is DiscoveredGuardianVault => v !== null);
}

export function formatCountdown(executeAfterSec: bigint): { ready: boolean; label: string } {
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  if (executeAfterSec === 0n) return { ready: false, label: "" };
  if (nowSec >= executeAfterSec) {
    return { ready: true, label: "Ready to execute now" };
  }
  const diff = Number(executeAfterSec - nowSec);
  const hours = Math.floor(diff / 3600);
  const mins = Math.floor((diff % 3600) / 60);
  return { ready: false, label: `${hours}h ${mins}m left` };
}

export function hasPendingRecovery(pendingRoot: Hex | null | undefined): boolean {
  return Boolean(pendingRoot && pendingRoot !== zeroHash);
}

// ============================================================================
// EIP-1193 Browser Wallet (MetaMask / Rabby / Phantom EVM) 1-Click Migration
// ============================================================================

interface Eip1193Provider {
  request: (args: { method: string; params?: unknown[] }) => Promise<unknown>;
}

export function getInjectedEthereum(): Eip1193Provider | null {
  try {
    const w = window as unknown as { ethereum?: Eip1193Provider };
    if (w.ethereum && typeof w.ethereum.request === "function") {
      return w.ethereum;
    }
  } catch {
    // Ignore
  }
  return null;
}

export async function connectInjectedWalletOnQms(publicClient: PublicClient): Promise<{
  address: Address;
  balanceWei: bigint;
}> {
  const eth = getInjectedEthereum();
  if (!eth) {
    throw new Error("No browser wallet detected (MetaMask / Rabby). Use EOA Key below instead.");
  }

  const accounts = (await eth.request({ method: "eth_requestAccounts" })) as string[];
  if (!accounts || accounts.length === 0) {
    throw new Error("Wallet connection rejected.");
  }
  const address = accounts[0] as Address;

  const chainHex = "0x4c18"; // 19480
  try {
    await eth.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: chainHex }],
    });
  } catch (err) {
    const code = (err as { code?: number })?.code;
    if (code === 4902) {
      await eth.request({
        method: "wallet_addEthereumChain",
        params: [
          {
            chainId: chainHex,
            chainName: "QMS Testnet",
            nativeCurrency: { name: "QMS", symbol: "QMS", decimals: 18 },
            rpcUrls: ["https://rpc.testnet.qms.finance"],
            blockExplorerUrls: ["https://testnet.qmsscan.io"],
          },
        ],
      });
    } else {
      throw err;
    }
  }

  const balanceWei = await publicClient.getBalance({ address });
  return { address, balanceWei };
}

export async function migrateFromInjectedWallet(
  publicClient: PublicClient,
  fromAddress: Address,
  toVault: Address,
  amountWei: bigint
): Promise<Hex> {
  const eth = getInjectedEthereum();
  if (!eth) throw new Error("No browser wallet detected.");
  if (amountWei <= 0n) throw new Error("Amount must be greater than 0.");

  const txHash = (await eth.request({
    method: "eth_sendTransaction",
    params: [
      {
        from: fromAddress,
        to: toVault,
        value: `0x${amountWei.toString(16)}`,
      },
    ],
  })) as Hex;

  await publicClient.waitForTransactionReceipt({ hash: txHash });
  return txHash;
}

export interface OnChainActivityItem {
  id: string;
  direction: "in" | "out";
  counterparty: string;
  amount: string;
  mode: "PQ" | "ECDSA" | "IN";
  timeLabel: string;
  timestampMs: number;
  keyIndex?: number;
  txHash: Hex;
  digest?: Hex;
}

const PQ_EXECUTED_TOPIC =
  "0x278060b2c2e9a535f617d79425269413527a7220883655ad9a07ef337deaa393";

function formatShortTimestamp(iso?: string): { label: string; ms: number } {
  if (!iso) return { label: "", ms: 0 };
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return { label: "", ms: 0 };
  return {
    label: d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
    ms: d.getTime(),
  };
}

function formatTrimmedQms(wei: bigint): string {
  const n = Number(formatEther(wei));
  if (!Number.isFinite(n) || n === 0) return "0";
  if (n >= 1) return n.toFixed(4).replace(/\.?0+$/, "");
  return n.toFixed(6).replace(/\.?0+$/, "");
}

/**
 * Fetches real persistent on-chain activity for a QUO Vault from QMSScan:
 *  - Outgoing PQ transfers decoded directly from `PQExecuted` contract logs
 *  - Incoming native QMS transfers from `/transactions`
 */
export async function fetchOnChainActivity(
  vaultAddress: Address
): Promise<OnChainActivityItem[]> {
  const lower = vaultAddress.toLowerCase();
  const items: OnChainActivityItem[] = [];
  const seenKey = new Set<string>();

  const [logsRes, txsRes] = await Promise.all([
    fetch(`${SCAN_URL}/api/v2/addresses/${vaultAddress}/logs`)
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null),
    fetch(`${SCAN_URL}/api/v2/addresses/${vaultAddress}/transactions`)
      .then((r) => (r.ok ? r.json() : null))
      .catch(() => null),
  ]);

  // 1. Decode PQExecuted logs (real outgoing PQ transfers)
  const logItems = (logsRes as { items?: { transaction_hash?: string; block_timestamp?: string; topics?: (string | null)[]; data?: string }[] } | null)?.items ?? [];
  for (const log of logItems) {
    if (
      !log.transaction_hash ||
      !log.topics ||
      log.topics[0]?.toLowerCase() !== PQ_EXECUTED_TOPIC ||
      !log.data
    ) {
      continue;
    }
    try {
      const toTopic = log.topics[2];
      const keyTopic = log.topics[3];
      const toAddr =
        toTopic && toTopic.length === 66 ? (`0x${toTopic.slice(26)}` as Address) : vaultAddress;
      const keyIndex = keyTopic ? Number(BigInt(keyTopic)) : 0;
      const [valueWei, , txDigest] = decodeAbiParameters(
        [
          { type: "uint256" },
          { type: "uint64" },
          { type: "bytes32" },
          { type: "bool" },
        ],
        log.data as Hex
      );

      // Skip 0-value internal admin calls (rotatePQRoot / setGuardian) when target is self
      if (valueWei === 0n && toAddr.toLowerCase() === lower) continue;

      const ts = formatShortTimestamp(log.block_timestamp);
      const dedupe = `pq:${log.transaction_hash.toLowerCase()}:${keyIndex}`;
      if (seenKey.has(dedupe)) continue;
      seenKey.add(dedupe);

      items.push({
        id: dedupe,
        direction: "out",
        counterparty: toAddr,
        amount: formatTrimmedQms(valueWei),
        mode: "PQ",
        timeLabel: ts.label,
        timestampMs: ts.ms,
        keyIndex,
        txHash: log.transaction_hash as Hex,
        digest: txDigest,
      });
    } catch {
      // Skip malformed log
    }
  }

  // 2. Incoming native QMS transfers
  const txItems = (txsRes as { items?: { hash?: string; value?: string; timestamp?: string; status?: string; from?: { hash?: string }; to?: { hash?: string } }[] } | null)?.items ?? [];
  for (const tx of txItems) {
    if (!tx.hash || tx.status === "error" || !tx.value) continue;
    let valWei = 0n;
    try {
      valWei = BigInt(tx.value);
    } catch {
      continue;
    }
    if (valWei <= 0n) continue;
    const toHash = tx.to?.hash?.toLowerCase();
    const fromHash = tx.from?.hash;
    if (toHash === lower && fromHash) {
      const dedupe = `in:${tx.hash.toLowerCase()}`;
      if (seenKey.has(dedupe)) continue;
      seenKey.add(dedupe);
      const ts = formatShortTimestamp(tx.timestamp);
      items.push({
        id: dedupe,
        direction: "in",
        counterparty: fromHash,
        amount: formatTrimmedQms(valWei),
        mode: "IN",
        timeLabel: ts.label,
        timestampMs: ts.ms,
        txHash: tx.hash as Hex,
      });
    }
  }

  items.sort((a, b) => b.timestampMs - a.timestampMs);
  return items.slice(0, 10);
}

export async function migrateFromEoaPrivateKey(
  publicClient: PublicClient,
  eoaPrivateKey: Hex,
  toVault: Address,
  amountWei: bigint
): Promise<{ txHash: Hex; migratedQms: string }> {
  const account = privateKeyToAccount(eoaPrivateKey);
  const wc = createWalletClient({
    account,
    chain: qmsTestnet,
    transport: http(),
  });

  const txHash = await wc.sendTransaction({
    to: toVault,
    value: amountWei,
  });
  await publicClient.waitForTransactionReceipt({ hash: txHash });
  return {
    txHash,
    migratedQms: formatEther(amountWei),
  };
}
