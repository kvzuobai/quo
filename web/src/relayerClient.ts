import type { Address, Hex } from "viem";

const DEFAULT_EXTENSION_RELAY_URL = "https://quo-vert.vercel.app/api/relay";

function resolveRelayUrl(): string {
  const envUrl = import.meta.env.VITE_RELAY_URL as string | undefined;
  if (envUrl) return envUrl;
  if (typeof window !== "undefined" && window.location.protocol === "chrome-extension:") {
    return DEFAULT_EXTENSION_RELAY_URL;
  }
  return "/api/relay";
}

const RELAY_URL = resolveRelayUrl();

export interface RelayDeploySpec {
  accountOwner: Address;
  pqRoot: Hex;
  guardian: Address;
  ecdsaDailyLimit: string;
  salt: Hex;
}

export interface RelayExecutePQRequest {
  vaultAddress: Address;
  needsDeploy: boolean;
  deploySpec?: RelayDeploySpec;
  to: Address;
  value: string;
  data: Hex;
  minCallGas: string;
  keyIndex: number;
  sig: Hex[];
  merkleProof: Hex[];
}

export interface RelayHealth {
  available: boolean;
  relayer?: Address;
  balanceQms?: string;
}

export async function checkRelayerHealth(): Promise<RelayHealth> {
  try {
    const res = await fetch(RELAY_URL, { method: "GET" });
    if (!res.ok) return { available: false };
    const data = (await res.json()) as Partial<RelayHealth>;
    return {
      available: Boolean(data.available),
      relayer: data.relayer,
      balanceQms: data.balanceQms,
    };
  } catch {
    return { available: false };
  }
}

export async function relayExecuteWithPQ(
  req: RelayExecutePQRequest
): Promise<{ txHash: Hex; deployTxHash?: Hex }> {
  const res = await fetch(RELAY_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(req),
  });
  const data = (await res.json().catch(() => ({}))) as {
    txHash?: Hex;
    deployTxHash?: Hex;
    error?: string;
  };
  if (!res.ok || !data.txHash || !/^0x[0-9a-fA-F]{64}$/.test(data.txHash)) {
    throw new Error(data.error || `Relayer error (${res.status})`);
  }
  return { txHash: data.txHash, deployTxHash: data.deployTxHash };
}
