import type { Address, Hex } from "viem";

export const ENC_VAULT_KEY = "quo_vault_enc_v1";
export const CHROME_SYNC_PREF_KEY = "quo_chrome_sync_enabled_v1";
export const BACKUP_FLAG_KEY = "quo_backup_downloaded_v1";
export const LEGACY_KEYS_TO_PURGE = ["quo_wallets_v1", "quo_auth_v1", "quov_wallet_v1"];
export const PBKDF2_ITERATIONS = 250_000;

export type ImportKind = "pq" | "eoa";

export interface EncryptedVaultBlob {
  version: 1;
  format?: "QUO_ENCRYPTED_VAULT_V1";
  kdf: "PBKDF2-SHA256";
  iterations: number;
  saltB64: string;
  ivB64: string;
  ctB64: string;
  vaultCount: number;
  updatedAt?: number;
}

export interface QuoVaultAccount {
  id: string;
  name: string;
  importKind?: ImportKind;
  pqSeed: Hex;
  deploySalt: Hex;
  deployRoot: Hex;
  relayerKey: Hex;
  keyGen: number;
  usedKeys: number[];
  pqNonce: string;
  ecdsaLimit: string;
  guardian: string;
  cachedAddress?: Address;
  /** Set when this local PQ seed rescued an existing on-chain Smart Account via Guardian recovery */
  customVaultAddress?: Address;
}

export interface QuoVaultPayload {
  version: 1;
  activeId: string;
  sessionConnected: boolean;
  wallets: QuoVaultAccount[];
}

export interface SessionCrypto {
  key: CryptoKey;
  salt: Uint8Array;
}

interface ChromeStorageArea {
  get: (keys: string | string[]) => Promise<Record<string, unknown>>;
  set: (items: Record<string, unknown>) => Promise<void>;
  remove: (keys: string | string[]) => Promise<void>;
}

function getChromeSyncArea(): ChromeStorageArea | null {
  try {
    const g = globalThis as unknown as {
      chrome?: { storage?: { sync?: ChromeStorageArea } };
    };
    if (g.chrome?.storage?.sync && typeof g.chrome.storage.sync.get === "function") {
      return g.chrome.storage.sync;
    }
  } catch {
    // Not running in a Chrome extension context
  }
  return null;
}

export function isChromeSyncAvailable(): boolean {
  return getChromeSyncArea() !== null;
}

export function getChromeSyncEnabled(): boolean {
  try {
    const raw = window.localStorage.getItem(CHROME_SYNC_PREF_KEY);
    if (raw === null) return isChromeSyncAvailable();
    return raw === "1";
  } catch {
    return isChromeSyncAvailable();
  }
}

export function setChromeSyncEnabledPref(enabled: boolean): void {
  try {
    window.localStorage.setItem(CHROME_SYNC_PREF_KEY, enabled ? "1" : "0");
  } catch {
    // Ignore storage errors
  }
}

export function getBackupDownloadedFlag(): boolean {
  try {
    return window.localStorage.getItem(BACKUP_FLAG_KEY) === "1";
  } catch {
    return false;
  }
}

export function setBackupDownloadedFlag(val: boolean): void {
  try {
    window.localStorage.setItem(BACKUP_FLAG_KEY, val ? "1" : "0");
  } catch {
    // Ignore
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function validateEncryptedBlob(raw: unknown): EncryptedVaultBlob | null {
  if (!raw || typeof raw !== "object") return null;
  const parsed = raw as Partial<EncryptedVaultBlob>;
  if (
    parsed.version === 1 &&
    typeof parsed.saltB64 === "string" &&
    typeof parsed.ivB64 === "string" &&
    typeof parsed.ctB64 === "string"
  ) {
    return {
      version: 1,
      format: "QUO_ENCRYPTED_VAULT_V1",
      kdf: "PBKDF2-SHA256",
      iterations:
        typeof parsed.iterations === "number" ? parsed.iterations : PBKDF2_ITERATIONS,
      saltB64: parsed.saltB64,
      ivB64: parsed.ivB64,
      ctB64: parsed.ctB64,
      vaultCount: typeof parsed.vaultCount === "number" ? parsed.vaultCount : 1,
      updatedAt: typeof parsed.updatedAt === "number" ? parsed.updatedAt : undefined,
    };
  }
  return null;
}

export async function deriveVaultAesKey(
  password: string,
  salt: Uint8Array,
  iterations = PBKDF2_ITERATIONS
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    toArrayBuffer(new TextEncoder().encode(password)),
    "PBKDF2",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt: toArrayBuffer(salt),
      iterations,
      hash: "SHA-256",
    },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function encryptVaultPayload(
  payload: QuoVaultPayload,
  session: SessionCrypto
): Promise<EncryptedVaultBlob> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(JSON.stringify(payload));
  const ctBuf = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    session.key,
    toArrayBuffer(encoded)
  );
  return {
    version: 1,
    format: "QUO_ENCRYPTED_VAULT_V1",
    kdf: "PBKDF2-SHA256",
    iterations: PBKDF2_ITERATIONS,
    saltB64: bytesToBase64(session.salt),
    ivB64: bytesToBase64(iv),
    ctB64: bytesToBase64(new Uint8Array(ctBuf)),
    vaultCount: payload.wallets.length,
    updatedAt: Date.now(),
  };
}

export async function decryptVaultBlob(
  blob: EncryptedVaultBlob,
  password: string
): Promise<{ payload: QuoVaultPayload; session: SessionCrypto }> {
  const salt = base64ToBytes(blob.saltB64);
  const iv = base64ToBytes(blob.ivB64);
  const ct = base64ToBytes(blob.ctB64);
  const key = await deriveVaultAesKey(password, salt, blob.iterations || PBKDF2_ITERATIONS);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(ct)
  );
  const parsed = JSON.parse(new TextDecoder().decode(ptBuf)) as QuoVaultPayload;
  if (parsed.version !== 1 || !Array.isArray(parsed.wallets) || parsed.wallets.length === 0) {
    throw new Error("Corrupted vault payload");
  }
  return { payload: parsed, session: { key, salt } };
}

export function loadEncryptedBlobLocal(): EncryptedVaultBlob | null {
  try {
    const raw = window.localStorage.getItem(ENC_VAULT_KEY);
    if (!raw) return null;
    return validateEncryptedBlob(JSON.parse(raw));
  } catch {
    return null;
  }
}

export async function loadEncryptedBlobFromChromeSync(): Promise<EncryptedVaultBlob | null> {
  const syncArea = getChromeSyncArea();
  if (!syncArea) return null;
  try {
    const data = await syncArea.get(ENC_VAULT_KEY);
    const raw = data[ENC_VAULT_KEY];
    if (!raw) return null;
    const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
    return validateEncryptedBlob(parsed);
  } catch {
    return null;
  }
}

export async function saveEncryptedBlob(
  blob: EncryptedVaultBlob,
  syncToChrome = getChromeSyncEnabled()
): Promise<{ syncedToChrome: boolean; syncError?: string }> {
  const serialized = JSON.stringify(blob);
  try {
    window.localStorage.setItem(ENC_VAULT_KEY, serialized);
    for (const k of LEGACY_KEYS_TO_PURGE) {
      window.localStorage.removeItem(k);
    }
  } catch {
    // Ignore restricted localStorage errors
  }

  if (syncToChrome) {
    const syncArea = getChromeSyncArea();
    if (syncArea) {
      try {
        // chrome.storage.sync QUOTA_BYTES_PER_ITEM is 8,192 bytes
        if (serialized.length <= 7800) {
          await syncArea.set({ [ENC_VAULT_KEY]: serialized });
          return { syncedToChrome: true };
        }
        return { syncedToChrome: false, syncError: "Vault exceeds 8KB Chrome Sync item limit" };
      } catch (err) {
        return { syncedToChrome: false, syncError: (err as Error).message };
      }
    }
  }
  return { syncedToChrome: false };
}

export async function clearChromeSyncBlob(): Promise<void> {
  const syncArea = getChromeSyncArea();
  if (!syncArea) return;
  try {
    await syncArea.remove(ENC_VAULT_KEY);
  } catch {
    // Ignore
  }
}

export function clearAllStoredVaults(): void {
  try {
    window.localStorage.removeItem(ENC_VAULT_KEY);
    for (const k of LEGACY_KEYS_TO_PURGE) {
      window.localStorage.removeItem(k);
    }
  } catch {
    // Ignore storage errors
  }
}

/**
 * Layer 2 Backup: Downloads ONLY the PBKDF2 + AES-256-GCM encrypted ciphertext blob (.quo).
 * Never exposes plaintext seeds or private keys (strictly compliant with REG-007).
 */
export function downloadEncryptedQuoBackup(blob: EncryptedVaultBlob): void {
  const payload = JSON.stringify(
    {
      ...blob,
      format: "QUO_ENCRYPTED_VAULT_V1",
      note: "Encrypted with PBKDF2-SHA256 (250k) + AES-256-GCM. Safe to store on Drive/USB; requires your QUO password to unlock.",
    },
    null,
    2
  );
  const file = new Blob([payload], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const a = document.createElement("a");
  const stamp = new Date().toISOString().slice(0, 10);
  a.href = url;
  a.download = `quo-encrypted-vault-${stamp}.quo`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
  setBackupDownloadedFlag(true);
}

export function parseEncryptedQuoBackup(text: string): EncryptedVaultBlob | null {
  try {
    const parsed = JSON.parse(text);
    return validateEncryptedBlob(parsed);
  } catch {
    return null;
  }
}
