import type { Address, Hex } from "viem";

export const ENC_VAULT_KEY = "quo_vault_enc_v1";
export const CHROME_SYNC_PREF_KEY = "quo_chrome_sync_enabled_v1";
export const BACKUP_FLAG_KEY = "quo_backup_downloaded_v1";
export const LEGACY_KEYS_TO_PURGE = ["quo_wallets_v1", "quo_auth_v1", "quov_wallet_v1"];
export const PBKDF2_ITERATIONS = 250_000;
export const MIN_PBKDF2_ITERATIONS = 100_000;
export const MAX_PBKDF2_ITERATIONS = 2_000_000;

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
  iterations: number;
}

interface ChromeStorageArea {
  get: (keys: string | string[]) => Promise<Record<string, unknown>>;
  set: (items: Record<string, unknown>) => Promise<void>;
  remove: (keys: string | string[]) => Promise<void>;
}

// Serialized persistence queue to prevent out-of-order async overwrites (C-3)
let persistChain: Promise<unknown> = Promise.resolve();

export function runSerializedVaultOp<T>(fn: () => Promise<T>): Promise<T> {
  const exec = async () => {
    const nav = typeof navigator !== "undefined" ? (navigator as Navigator & { locks?: { request: <R>(name: string, cb: () => Promise<R>) => Promise<R> } }) : undefined;
    if (nav?.locks && typeof nav.locks.request === "function") {
      return nav.locks.request("quo-vault-storage-lock", fn);
    }
    return fn();
  };
  const next = persistChain.then(exec, exec);
  persistChain = next.catch(() => undefined);
  return next;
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
    parsed.version !== 1 ||
    typeof parsed.saltB64 !== "string" ||
    typeof parsed.ivB64 !== "string" ||
    typeof parsed.ctB64 !== "string"
  ) {
    return null;
  }
  // H-2: Enforce KDF algorithm & safe iterations bounds (prevent downgrade to 1 or DoS 1e9)
  if (parsed.kdf !== undefined && parsed.kdf !== "PBKDF2-SHA256") {
    return null;
  }
  const iters = typeof parsed.iterations === "number" ? parsed.iterations : PBKDF2_ITERATIONS;
  if (!Number.isInteger(iters) || iters < MIN_PBKDF2_ITERATIONS || iters > MAX_PBKDF2_ITERATIONS) {
    return null;
  }
  try {
    const salt = base64ToBytes(parsed.saltB64);
    const iv = base64ToBytes(parsed.ivB64);
    const ct = base64ToBytes(parsed.ctB64);
    if (salt.length < 16 || iv.length !== 12 || ct.length < 16) {
      return null;
    }
  } catch {
    return null;
  }

  return {
    version: 1,
    format: "QUO_ENCRYPTED_VAULT_V1",
    kdf: "PBKDF2-SHA256",
    iterations: iters,
    saltB64: parsed.saltB64,
    ivB64: parsed.ivB64,
    ctB64: parsed.ctB64,
    vaultCount: typeof parsed.vaultCount === "number" && parsed.vaultCount > 0 ? parsed.vaultCount : 1,
    updatedAt: typeof parsed.updatedAt === "number" ? parsed.updatedAt : undefined,
  };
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
    // H-2: Always preserve the exact iterations used to derive session.key
    iterations: session.iterations,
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
  const validated = validateEncryptedBlob(blob);
  if (!validated) throw new Error("Invalid encrypted vault format");
  const salt = base64ToBytes(validated.saltB64);
  const iv = base64ToBytes(validated.ivB64);
  const ct = base64ToBytes(validated.ctB64);
  const key = await deriveVaultAesKey(password, salt, validated.iterations);
  const ptBuf = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(ct)
  );
  const parsed = JSON.parse(new TextDecoder().decode(ptBuf)) as QuoVaultPayload;
  if (parsed.version !== 1 || !Array.isArray(parsed.wallets) || parsed.wallets.length === 0) {
    throw new Error("Corrupted vault payload");
  }
  // M-4: Basic schema validation on decrypted wallets
  for (const w of parsed.wallets) {
    if (
      !w ||
      typeof w.id !== "string" ||
      typeof w.pqSeed !== "string" ||
      !/^0x[0-9a-fA-F]{64}$/.test(w.pqSeed) ||
      typeof w.deploySalt !== "string" ||
      typeof w.deployRoot !== "string" ||
      !Array.isArray(w.usedKeys)
    ) {
      throw new Error("Corrupted wallet entry in vault");
    }
  }
  return { payload: parsed, session: { key, salt, iterations: validated.iterations } };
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
): Promise<{ savedLocal: boolean; syncedToChrome: boolean; syncError?: string }> {
  return runSerializedVaultOp(async () => {
    const serialized = JSON.stringify(blob);
    let savedLocal = false;
    try {
      window.localStorage.setItem(ENC_VAULT_KEY, serialized);
      for (const k of LEGACY_KEYS_TO_PURGE) {
        window.localStorage.removeItem(k);
      }
      savedLocal = true;
    } catch {
      savedLocal = false;
    }

    if (syncToChrome) {
      const syncArea = getChromeSyncArea();
      if (syncArea) {
        try {
          if (serialized.length <= 7800) {
            await syncArea.set({ [ENC_VAULT_KEY]: serialized });
            return { savedLocal, syncedToChrome: true };
          }
          return {
            savedLocal,
            syncedToChrome: false,
            syncError: "Vault exceeds 8KB Chrome Sync limit — use .quo backup.",
          };
        } catch (err) {
          return { savedLocal, syncedToChrome: false, syncError: (err as Error).message };
        }
      }
    }
    return { savedLocal, syncedToChrome: false };
  });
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
      note: "Encrypted with PBKDF2-SHA256 + AES-256-GCM. Safe to store on Drive/USB; requires your QUO password to unlock.",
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
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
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
