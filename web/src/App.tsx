import {
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type ChangeEvent,
  type CSSProperties,
  type FormEvent,
} from "react";
import {
  createPublicClient,
  createWalletClient,
  encodeFunctionData,
  encodePacked,
  formatEther,
  http,
  isAddress,
  keccak256,
  parseEther,
  zeroAddress,
  zeroHash,
  type Address,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  ArrowDownLeft,
  ArrowLeftRight,
  ArrowRight,
  ArrowUpRight,
  Check,
  ChevronDown,
  Cloud,
  Copy,
  Download,
  ExternalLink,
  Eye,
  EyeOff,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";
import {
  ACCOUNT_ABI,
  FACTORY_ABI,
  FACTORY_ADDRESS,
  FAUCET_URL,
  LIVE_PROOF_TX,
  SCAN_URL,
  qmsTestnet,
} from "./config";
import {
  MAX_KEYS,
  TREE_HEIGHT,
  WOTS_LEN,
  computePQDigest,
  deriveXMSSKeyset,
  generateRandomSeed,
  signWithXMSS,
  verifyXMSSLocal,
} from "./pqCrypto";
import {
  PBKDF2_ITERATIONS,
  clearAllStoredVaults,
  clearChromeSyncBlob,
  decryptVaultBlob,
  deriveVaultAesKey,
  downloadEncryptedQuoBackup,
  encryptVaultPayload,
  getBackupDownloadedFlag,
  getChromeSyncEnabled,
  isChromeSyncAvailable,
  loadEncryptedBlobFromChromeSync,
  loadEncryptedBlobLocal,
  parseEncryptedQuoBackup,
  saveEncryptedBlob,
  setBackupDownloadedFlag,
  setChromeSyncEnabledPref,
  type EncryptedVaultBlob,
  type ImportKind,
  type QuoVaultAccount,
  type QuoVaultPayload,
  type SessionCrypto,
} from "./vaultStorage";
import {
  connectInjectedWalletOnQms,
  fetchOnChainActivity,
  formatCountdown,
  getInjectedEthereum,
  hasPendingRecovery,
  isFactoryDeployedVault,
  migrateFromEoaPrivateKey,
  migrateFromInjectedWallet,
  scanProtectedVaultsForGuardian,
  type DiscoveredGuardianVault,
} from "./recoveryAndMigration";
import {
  OdometerBalance,
  PhaseWorkingPill,
  ProtectionProgressBar,
  ShimmerText,
} from "./AffectPrimitives";
import { checkRelayerHealth, relayExecuteWithPQ } from "./relayerClient";

type Tab = "home" | "send" | "vault";
type AuthView = "setup" | "locked" | "unlocked";
type SetupMode = "create" | "restore";
type DisplayUnit = "QMS" | "USD";
type WalletMode = "live" | "sim";
type SigningPhase = null | "wots" | "merkle" | "deploy" | "broadcast";

const TAB_ORDER: Tab[] = ["home", "send", "vault"];
const PQ_GAS_UNITS = 228_927n;
const ECDSA_GAS_UNITS = 21_000n;
const FALLBACK_GAS_PRICE_WEI = 1_000_000_000n; // 1 Gwei safe fallback
const SIM_ACTIVITY_PREFIX = "quo_sim_activity_v1:";

interface ActivityEntry {
  id: string;
  direction?: "in" | "out";
  to: string;
  amount: string;
  mode: "PQ" | "ECDSA" | "IN";
  simulated?: boolean;
  confirming?: boolean;
  timeLabel: string;
  keyIndex?: number;
  signTimeMs?: number;
  txHash?: Hex;
  digest?: Hex;
  root?: Hex;
}

interface TxReceipt {
  mode: "PQ" | "ECDSA";
  simulated: boolean;
  confirming?: boolean;
  to: string;
  amount: string;
  gasUnits: bigint;
  gasFeeQms: string;
  keyIndex?: number;
  signTimeMs?: number;
  txHash?: Hex;
  proof?: {
    digest: Hex;
    root: Hex;
    keyIndex: number;
  };
}

const publicClient = createPublicClient({
  chain: qmsTestnet,
  transport: http(),
});

function normalizeHex32(raw: string): Hex | null {
  const trimmed = raw.trim();
  const match = /^(?:0x)?([0-9a-fA-F]{64})$/.exec(trimmed);
  if (!match) return null;
  return `0x${match[1].toLowerCase()}` as Hex;
}

function buildVaultAccount(index: number): QuoVaultAccount {
  const pqSeed: Hex = generateRandomSeed();
  // CRITICAL: deploySalt and relayerKey MUST be cryptographically independent from pqSeed
  // because deploySalt is published on-chain in createAccount/createAccountFor calldata!
  const deploySalt: Hex = generateRandomSeed();
  const relayerKey: Hex = generateRandomSeed();

  const initialKeyset = deriveXMSSKeyset(pqSeed);
  return {
    id: `v-${Date.now()}-${index}`,
    name: `Vault ${index}`,
    importKind: "pq",
    pqSeed,
    deploySalt,
    deployRoot: initialKeyset.root,
    relayerKey,
    keyGen: 1,
    usedKeys: [],
    pqNonce: "0",
    ecdsaLimit: "0",
    guardian: "",
  };
}

function getNextVaultIndex(list: QuoVaultAccount[]): number {
  let maxNum = 0;
  for (const w of list) {
    const m = /^Vault\s+(\d+)$/i.exec(w.name.trim());
    if (m) {
      const n = Number(m[1]);
      if (n > maxNum) maxNum = n;
    }
  }
  return Math.max(list.length, maxNum) + 1;
}

function bitmapToUsedKeys(bitmap: number): number[] {
  const used: number[] = [];
  for (let i = 0; i < MAX_KEYS; i++) {
    if ((bitmap & (1 << i)) !== 0) used.push(i);
  }
  return used;
}

function waitMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function shortAddr(addr: string): string {
  return `${addr.slice(0, 6)}...${addr.slice(-4)}`;
}

function formatGasQms(wei: bigint): string {
  if (wei === 0n) return "0";
  const qms = Number(formatEther(wei));
  if (qms >= 0.01) return qms.toFixed(4);
  if (qms >= 0.000001) return qms.toFixed(6);
  return qms.toFixed(8);
}

function formatQuickAmount(val: number): string {
  if (!Number.isFinite(val) || val <= 0) return "0";
  const floored = Math.floor(val * 1_000_000) / 1_000_000;
  return floored.toFixed(6).replace(/\.?0+$/, "");
}

function formatBalanceDisplay(val: number): string {
  if (!Number.isFinite(val) || val === 0) return "0.00";
  if (val >= 100) return val.toFixed(2);
  if (val >= 1) return val.toFixed(4).replace(/0+$/, "").replace(/\.$/, ".00");
  return val.toFixed(4);
}

function nowTimeLabel(): string {
  return new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function loadSimActivity(walletId: string): ActivityEntry[] {
  if (!walletId) return [];
  try {
    const raw = localStorage.getItem(`${SIM_ACTIVITY_PREFIX}${walletId}`);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed
      .filter((item): item is ActivityEntry => Boolean(item && item.simulated && item.id && item.to))
      .slice(0, 10);
  } catch {
    return [];
  }
}

function saveSimActivity(walletId: string, entries: ActivityEntry[]): void {
  if (!walletId) return;
  try {
    const simOnly = entries.filter((e) => e.simulated).slice(0, 10);
    if (simOnly.length === 0) {
      localStorage.removeItem(`${SIM_ACTIVITY_PREFIX}${walletId}`);
    } else {
      localStorage.setItem(`${SIM_ACTIVITY_PREFIX}${walletId}`, JSON.stringify(simOnly));
    }
  } catch {
    // Ignore storage quota errors for non-critical simulated activity history
  }
}

function clearSimActivity(walletId?: string): void {
  try {
    if (walletId) {
      localStorage.removeItem(`${SIM_ACTIVITY_PREFIX}${walletId}`);
      return;
    }
    for (let i = localStorage.length - 1; i >= 0; i--) {
      const k = localStorage.key(i);
      if (k && k.startsWith(SIM_ACTIVITY_PREFIX)) {
        localStorage.removeItem(k);
      }
    }
  } catch {
    // Ignore storage errors
  }
}

function QuoImperialMark({ size = 22 }: { size?: number }) {
  const maskId = useId();
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      aria-hidden="true"
      style={{ display: "block", flexShrink: 0 }}
    >
      <defs>
        <mask id={maskId}>
          <rect width="32" height="32" fill="white" />
          <line
            x1="18.6"
            y1="18.6"
            x2="25.2"
            y2="25.2"
            stroke="black"
            strokeWidth="5.2"
            strokeLinecap="square"
          />
        </mask>
      </defs>
      <circle
        cx="15"
        cy="15"
        r="9.5"
        stroke="#ABD2FA"
        strokeWidth="2.4"
        mask={`url(#${maskId})`}
      />
      <line
        x1="19"
        y1="19"
        x2="24.8"
        y2="24.8"
        stroke="#7692FF"
        strokeWidth="2.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

export function App() {
  // Encrypted storage metadata
  const [encBlob, setEncBlob] = useState<EncryptedVaultBlob | null>(() => loadEncryptedBlobLocal());
  const [authView, setAuthView] = useState<AuthView>(() =>
    loadEncryptedBlobLocal() ? "locked" : "setup"
  );
  const [setupMode, setSetupMode] = useState<SetupMode>("create");
  const [restoreFileBlob, setRestoreFileBlob] = useState<EncryptedVaultBlob | null>(null);
  const [restoreFileName, setRestoreFileName] = useState<string>("");
  const [passwordInput, setPasswordInput] = useState<string>("");
  const [confirmInput, setConfirmInput] = useState<string>("");
  const [showPass, setShowPass] = useState<boolean>(false);
  const [showConfirm, setShowConfirm] = useState<boolean>(false);
  const [forgotOpen, setForgotOpen] = useState<boolean>(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [authShaking, setAuthShaking] = useState<boolean>(false);
  const [unlocking, setUnlocking] = useState<boolean>(false);
  const [authBusy, setAuthBusy] = useState<boolean>(false);

  // Layer 1 & 2 backup/sync status
  const chromeSyncSupported = useMemo(() => isChromeSyncAvailable(), []);
  const [chromeSyncEnabled, setChromeSyncEnabled] = useState<boolean>(() => getChromeSyncEnabled());
  const [restoredFromChromeSync, setRestoredFromChromeSync] = useState<boolean>(false);
  const [backupDownloaded, setBackupDownloaded] = useState<boolean>(() => getBackupDownloadedFlag());

  // On-chain Guardian, pending recovery & revoked-key status
  const [onChainGuardian, setOnChainGuardian] = useState<Address | null>(null);
  const [pendingRecoveryRoot, setPendingRecoveryRoot] = useState<Hex | null>(null);
  const [recoveryExecuteAfter, setRecoveryExecuteAfter] = useState<bigint>(0n);
  const [onChainPqRoot, setOnChainPqRoot] = useState<Hex | null>(null);
  const [relayerAvailable, setRelayerAvailable] = useState<boolean>(false);

  // Layer 3: Guardian Rescue Tool state (auto-scan old vaults)
  const [rescueMode, setRescueMode] = useState<"browser" | "key">("browser");
  const [rescueGuardianKey, setRescueGuardianKey] = useState<string>("");
  const [showRescueKey, setShowRescueKey] = useState<boolean>(false);
  const [rescueGuardianAddr, setRescueGuardianAddr] = useState<Address | null>(null);
  const [discoveredVaults, setDiscoveredVaults] = useState<DiscoveredGuardianVault[]>([]);
  const [scanningVaults, setScanningVaults] = useState<boolean>(false);
  const [rescueTargetVault, setRescueTargetVault] = useState<string>("");
  const [rescueNewRoot, setRescueNewRoot] = useState<string>("");

  // 1-Click Migration Wizard state (MetaMask / Old EOA -> QUO CREATE2 Vault)
  const [migrateSource, setMigrateSource] = useState<"browser" | "eoa">("browser");
  const [injectedAddr, setInjectedAddr] = useState<Address | null>(null);
  const [injectedBalWei, setInjectedBalWei] = useState<bigint>(0n);
  const [migrateEoaKey, setMigrateEoaKey] = useState<string>("");
  const [showMigrateKey, setShowMigrateKey] = useState<boolean>(false);
  const [migrateEoaAddr, setMigrateEoaAddr] = useState<Address | null>(null);
  const [migrateEoaBalWei, setMigrateEoaBalWei] = useState<bigint>(0n);
  const [keepGasReserve, setKeepGasReserve] = useState<boolean>(true);
  const [lastMigrateTx, setLastMigrateTx] = useState<Hex | null>(null);

  const restoreFileInputRef = useRef<HTMLInputElement>(null);
  const vaultRestoreFileInputRef = useRef<HTMLInputElement>(null);

  // Decrypted in-memory vault state (wiped on Lock)
  const [wallets, setWallets] = useState<QuoVaultAccount[]>([]);
  const [activeId, setActiveId] = useState<string>("");
  const [sessionConnected, setSessionConnected] = useState<boolean>(true);
  const sessionCryptoRef = useRef<SessionCrypto | null>(null);

  // UI drawers & modes
  const [drawerOpen, setDrawerOpen] = useState<boolean>(false);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const drawerRef = useRef<HTMLDivElement>(null);
  const switcherBtnRef = useRef<HTMLButtonElement>(null);
  const [receiveOpen, setReceiveOpen] = useState<boolean>(false);
  const [walletMode, setWalletMode] = useState<WalletMode>("live");
  const [tab, setTab] = useState<Tab>("home");
  const [tabDir, setTabDir] = useState<"left" | "right">("right");
  const surfaceRef = useRef<HTMLElement>(null);

  function switchTab(next: Tab) {
    if (next === tab) return;
    setTabDir(TAB_ORDER.indexOf(next) > TAB_ORDER.indexOf(tab) ? "right" : "left");
    setTab(next);
  }

  function handleSurfacePointerMove(e: React.PointerEvent<HTMLElement>) {
    const el = surfaceRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${Math.round(e.clientX - rect.left)}px`);
    el.style.setProperty("--my", `${Math.round(e.clientY - rect.top)}px`);
  }

  // Live chain state from QMS Testnet (19480)
  const [vaultAddress, setVaultAddress] = useState<Address | null>(null);
  const [isDeployed, setIsDeployed] = useState<boolean>(false);
  const [vaultBalanceWei, setVaultBalanceWei] = useState<bigint>(0n);
  const [relayerBalanceWei, setRelayerBalanceWei] = useState<bigint>(0n);
  const [simBalanceQms, setSimBalanceQms] = useState<number>(12.4);
  const [spentToday, setSpentToday] = useState<number>(0);
  const [syncing, setSyncing] = useState<boolean>(false);

  // Live gas price + optional USD reference price
  const [gasPriceWei, setGasPriceWei] = useState<bigint>(FALLBACK_GAS_PRICE_WEI);
  const [displayUnit, setDisplayUnit] = useState<DisplayUnit>("QMS");
  const [refUsdPrice, setRefUsdPrice] = useState<string>("");
  const [editingRefPrice, setEditingRefPrice] = useState<boolean>(false);
  const [refPriceDraft, setRefPriceDraft] = useState<string>("");

  // Send form, validation, signing progress & receipt states
  const [recipient, setRecipient] = useState<string>("");
  const [amount, setAmount] = useState<string>("");
  const [touchedRecipient, setTouchedRecipient] = useState<boolean>(false);
  const [touchedAmount, setTouchedAmount] = useState<boolean>(false);
  const [submitAttempted, setSubmitAttempted] = useState<boolean>(false);
  const [shaking, setShaking] = useState<boolean>(false);
  const [signingPhase, setSigningPhase] = useState<SigningPhase>(null);
  const [txReceipt, setTxReceipt] = useState<TxReceipt | null>(null);

  // Fast Recipient Safety Pre-Check state
  const [recipientCheck, setRecipientCheck] = useState<{
    status: "idle" | "checking" | "safe" | "warn" | "danger";
    title: string;
    detail?: string;
  }>({ status: "idle", title: "" });

  const [lastBurnedKey, setLastBurnedKey] = useState<number | null>(null);
  const [busy, setBusy] = useState<boolean>(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [activity, setActivity] = useState<ActivityEntry[]>([]);

  const recipientRef = useRef<HTMLInputElement>(null);
  const amountRef = useRef<HTMLInputElement>(null);
  const refInputRef = useRef<HTMLInputElement>(null);
  const authInputRef = useRef<HTMLInputElement>(null);
  const shakeTimerRef = useRef<number | null>(null);
  // C-1: Synchronous signing mutex preventing concurrent WOTS double-signing
  const signingLockRef = useRef<boolean>(false);
  // H-6: Monotonic sequence guard preventing stale syncChainState() overwrites across vault switches
  const syncSeqRef = useRef<number>(0);
  const activeIdRef = useRef<string>("");
  activeIdRef.current = activeId;

  const persistEncryptedState = useCallback(
    async (
      nextWallets: QuoVaultAccount[],
      nextActiveId: string,
      nextConnected: boolean,
      sessionOverride?: SessionCrypto
    ) => {
      const session = sessionOverride ?? sessionCryptoRef.current;
      if (!session || nextWallets.length === 0) return;
      const payload: QuoVaultPayload = {
        version: 1,
        activeId: nextActiveId,
        sessionConnected: nextConnected,
        wallets: nextWallets,
      };
      const blob = await encryptVaultPayload(payload, session);
      const res = await saveEncryptedBlob(blob, chromeSyncEnabled);
      setEncBlob(blob);
      // H-3: Surface Chrome Sync 8KB limit warning instead of failing silently
      if (chromeSyncEnabled && chromeSyncSupported && res.syncError) {
        setFeedback(res.syncError);
      }
    },
    [chromeSyncEnabled, chromeSyncSupported]
  );

  // C-1 & C-3: Atomically burn WOTS keyIndex & await persistence BEFORE broadcasting any PQ signature
  const reserveAndPersistPQKey = useCallback(
    async (keyIndex: number): Promise<void> => {
      const nextWallets = wallets.map((w) => {
        if (w.id !== activeId) return w;
        const used = w.usedKeys.includes(keyIndex) ? w.usedKeys : [...w.usedKeys, keyIndex];
        return {
          ...w,
          usedKeys: used,
          pqNonce: (BigInt(w.pqNonce) + 1n).toString(),
        };
      });
      setWallets(nextWallets);
      await persistEncryptedState(nextWallets, activeId, sessionConnected);
    },
    [wallets, activeId, sessionConnected, persistEncryptedState]
  );

  // Layer 1 Auto-Restore: On fresh Windows/Chrome install, pull encrypted vault from chrome.storage.sync
  useEffect(() => {
    if (encBlob || !chromeSyncSupported) return;
    let cancelled = false;
    void (async () => {
      const synced = await loadEncryptedBlobFromChromeSync();
      if (!cancelled && synced) {
        await saveEncryptedBlob(synced, false);
        setEncBlob(synced);
        setRestoredFromChromeSync(true);
        setAuthView("locked");
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [encBlob, chromeSyncSupported]);

  const activeWallet = useMemo(
    () => wallets.find((w) => w.id === activeId) ?? wallets[0] ?? null,
    [wallets, activeId]
  );

  const keyset = useMemo(
    () => (activeWallet ? deriveXMSSKeyset(activeWallet.pqSeed) : null),
    [activeWallet]
  );

  const relayerAccount = useMemo(
    () => (activeWallet ? privateKeyToAccount(activeWallet.relayerKey) : null),
    [activeWallet]
  );

  const pqNonce = useMemo(() => {
    if (!activeWallet) return 0n;
    try {
      return BigInt(activeWallet.pqNonce);
    } catch {
      return 0n;
    }
  }, [activeWallet]);

  const updateActiveWallet = useCallback(
    (updater: (prev: QuoVaultAccount) => QuoVaultAccount) => {
      setWallets((prev) => {
        const next = prev.map((w) => (w.id === activeId ? updater(w) : w));
        void persistEncryptedState(next, activeId, sessionConnected);
        return next;
      });
    },
    [activeId, sessionConnected, persistEncryptedState]
  );

  const syncChainState = useCallback(async () => {
    if (!sessionConnected || !activeWallet || !relayerAccount) return;
    const seq = ++syncSeqRef.current;
    const targetWalletId = activeWallet.id;
    setSyncing(true);
    try {
      const [predicted, relayerBal, liveGas, relayHealth] = await Promise.all([
        publicClient
          .readContract({
            address: FACTORY_ADDRESS,
            abi: FACTORY_ABI,
            functionName: "predictAccountAddress",
            args: [
              relayerAccount.address,
              activeWallet.deployRoot,
              zeroAddress,
              0n,
              activeWallet.deploySalt,
            ],
          })
          .catch(() => null),
        publicClient.getBalance({ address: relayerAccount.address }).catch(() => 0n),
        publicClient.getGasPrice().catch(() => null),
        checkRelayerHealth(),
      ]);

      // H-6: Discard stale response if user switched vault or newer sync started
      if (seq !== syncSeqRef.current || activeIdRef.current !== targetWalletId) return;

      setRelayerBalanceWei(relayerBal);
      setRelayerAvailable(relayHealth.available);
      if (liveGas !== null && liveGas >= 0n) {
        setGasPriceWei(liveGas);
      }

      const targetAddr = activeWallet.customVaultAddress ?? predicted;
      if (targetAddr) {
        setVaultAddress(targetAddr);
        if (activeWallet.cachedAddress !== targetAddr) {
          updateActiveWallet((prev) => ({ ...prev, cachedAddress: targetAddr }));
        }
        const [vBal, code, chainActivity] = await Promise.all([
          publicClient.getBalance({ address: targetAddr }).catch(() => 0n),
          publicClient.getCode({ address: targetAddr }).catch(() => undefined),
          fetchOnChainActivity(targetAddr).catch(() => []),
        ]);
        if (seq !== syncSeqRef.current || activeIdRef.current !== targetWalletId) return;

        setVaultBalanceWei(vBal);
        if (chainActivity.length > 0) {
          setActivity((prev) => {
            const onChainMapped: ActivityEntry[] = chainActivity.map((c) => ({
              id: c.id,
              direction: c.direction,
              to: c.counterparty,
              amount: c.amount,
              mode: c.mode,
              timeLabel: c.timeLabel,
              keyIndex: c.keyIndex,
              txHash: c.txHash,
              digest: c.digest,
            }));
            const onChainHashes = new Set(
              onChainMapped.map((m) => m.txHash?.toLowerCase()).filter(Boolean)
            );
            // Keep simulated or still-confirming local entries not yet indexed on QMSScan
            const localOnly = prev.filter(
              (p) =>
                p.simulated ||
                (p.confirming && (!p.txHash || !onChainHashes.has(p.txHash.toLowerCase())))
            );
            return [...localOnly, ...onChainMapped].slice(0, 10);
          });
        }
        const deployed = Boolean(code && code !== "0x");

        // Auto-upgrade legacy undeployed vaults whose deploySalt === pqSeed before first deploy
        if (
          !deployed &&
          !activeWallet.customVaultAddress &&
          activeWallet.deploySalt.toLowerCase() === activeWallet.pqSeed.toLowerCase() &&
          vBal === 0n
        ) {
          const freshSalt: Hex = generateRandomSeed();
          const freshPredicted = await publicClient
            .readContract({
              address: FACTORY_ADDRESS,
              abi: FACTORY_ABI,
              functionName: "predictAccountAddress",
              args: [
                relayerAccount.address,
                activeWallet.deployRoot,
                zeroAddress,
                0n,
                freshSalt,
              ],
            })
            .catch(() => null);
          if (seq !== syncSeqRef.current || activeIdRef.current !== targetWalletId) return;
          updateActiveWallet((prev) => ({
            ...prev,
            deploySalt: freshSalt,
            cachedAddress: freshPredicted ?? undefined,
          }));
          if (freshPredicted) {
            setVaultAddress(freshPredicted);
          }
          setIsDeployed(false);
          return;
        }

        setIsDeployed(deployed);

        if (deployed) {
          const [
            onChainGen,
            onChainNonce,
            onChainBitmap,
            onChainLimit,
            onChainSpent,
            liveGuardian,
            livePendingRoot,
            liveExecAfter,
            livePqRoot,
          ] = await Promise.all([
            publicClient
              .readContract({ address: targetAddr, abi: ACCOUNT_ABI, functionName: "keyGeneration" })
              .catch(() => null),
            publicClient
              .readContract({ address: targetAddr, abi: ACCOUNT_ABI, functionName: "pqNonce" })
              .catch(() => null),
            publicClient
              .readContract({ address: targetAddr, abi: ACCOUNT_ABI, functionName: "usedKeyBitmap" })
              .catch(() => null),
            publicClient
              .readContract({
                address: targetAddr,
                abi: ACCOUNT_ABI,
                functionName: "ecdsaDailyLimit",
              })
              .catch(() => null),
            publicClient
              .readContract({ address: targetAddr, abi: ACCOUNT_ABI, functionName: "spentToday" })
              .catch(() => null),
            publicClient
              .readContract({ address: targetAddr, abi: ACCOUNT_ABI, functionName: "guardian" })
              .catch(() => null),
            publicClient
              .readContract({
                address: targetAddr,
                abi: ACCOUNT_ABI,
                functionName: "pendingRecoveryRoot",
              })
              .catch(() => null),
            publicClient
              .readContract({
                address: targetAddr,
                abi: ACCOUNT_ABI,
                functionName: "recoveryExecuteAfter",
              })
              .catch(() => null),
            publicClient
              .readContract({
                address: targetAddr,
                abi: ACCOUNT_ABI,
                functionName: "pqRoot",
              })
              .catch(() => null),
          ]);

          if (seq !== syncSeqRef.current || activeIdRef.current !== targetWalletId) return;

          setOnChainGuardian(
            liveGuardian && liveGuardian !== zeroAddress ? liveGuardian : null
          );
          setPendingRecoveryRoot(livePendingRoot ?? null);
          setRecoveryExecuteAfter(liveExecAfter ?? 0n);
          setOnChainPqRoot(livePqRoot ?? null);

          if (onChainSpent !== null) {
            setSpentToday(Number(formatEther(onChainSpent)));
          }
          // C-2: Monotonic merge — NEVER roll back locally-burned usedKeys or pqNonce while tx is confirming!
          updateActiveWallet((prev) => {
            const chainGenNum = onChainGen !== null ? Number(onChainGen) : prev.keyGen;
            const nextGen = Math.max(prev.keyGen, chainGenNum);
            const chainNonceBig = onChainNonce !== null ? onChainNonce : 0n;
            const prevNonceBig = BigInt(prev.pqNonce || "0");
            const nextNonce = (
              chainNonceBig > prevNonceBig ? chainNonceBig : prevNonceBig
            ).toString();

            const chainUsed =
              onChainBitmap !== null ? bitmapToUsedKeys(Number(onChainBitmap)) : [];
            const nextUsed =
              chainGenNum > prev.keyGen
                ? chainUsed
                : Array.from(new Set([...prev.usedKeys, ...chainUsed])).sort((a, b) => a - b);

            const nextLimit = onChainLimit !== null ? formatEther(onChainLimit) : prev.ecdsaLimit;
            const nextGuardian =
              liveGuardian && liveGuardian !== zeroAddress ? liveGuardian : prev.guardian;

            const sameUsed =
              prev.usedKeys.length === nextUsed.length &&
              prev.usedKeys.every((k, idx) => k === nextUsed[idx]);
            if (
              prev.keyGen === nextGen &&
              prev.pqNonce === nextNonce &&
              sameUsed &&
              prev.ecdsaLimit === nextLimit &&
              prev.guardian === nextGuardian
            ) {
              return prev;
            }
            return {
              ...prev,
              keyGen: nextGen,
              pqNonce: nextNonce,
              usedKeys: nextUsed,
              ecdsaLimit: nextLimit,
              guardian: nextGuardian,
            };
          });
        } else {
          setOnChainGuardian(null);
          setPendingRecoveryRoot(null);
          setRecoveryExecuteAfter(0n);
          setOnChainPqRoot(null);
        }
      }
    } finally {
      if (seq === syncSeqRef.current) {
        setSyncing(false);
      }
    }
  }, [sessionConnected, activeWallet, relayerAccount, updateActiveWallet]);

  useEffect(() => {
    if (authView === "unlocked" && activeId) {
      const savedSim = loadSimActivity(activeId);
      if (savedSim.length > 0) {
        setActivity((prev) => {
          const existingIds = new Set(prev.map((p) => p.id));
          const missing = savedSim.filter((s) => !existingIds.has(s.id));
          return missing.length > 0 ? [...missing, ...prev].slice(0, 10) : prev;
        });
      }
      void syncChainState();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authView, activeId, sessionConnected]);

  // Close Account Switcher drawer on outside click or Escape key
  useEffect(() => {
    if (!drawerOpen) return;
    function handleKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setDrawerOpen(false);
        setConfirmDeleteId(null);
      }
    }
    function handlePointerDown(e: PointerEvent) {
      const target = e.target as Node | null;
      if (
        target &&
        !drawerRef.current?.contains(target) &&
        !switcherBtnRef.current?.contains(target)
      ) {
        setDrawerOpen(false);
        setConfirmDeleteId(null);
      }
    }
    document.addEventListener("keydown", handleKeyDown);
    document.addEventListener("pointerdown", handlePointerDown);
    return () => {
      document.removeEventListener("keydown", handleKeyDown);
      document.removeEventListener("pointerdown", handlePointerDown);
    };
  }, [drawerOpen]);

  // Auto-refresh balance every 15s and on tab focus (no manual Refresh click needed)
  useEffect(() => {
    if (authView !== "unlocked" || !sessionConnected || !activeId) return;
    const onFocus = () => {
      if (document.visibilityState === "visible") {
        void syncChainState();
      }
    };
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void syncChainState();
      }
    }, 15_000);
    window.addEventListener("focus", onFocus);
    document.addEventListener("visibilitychange", onFocus);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
      document.removeEventListener("visibilitychange", onFocus);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authView, sessionConnected, activeId]);

  useEffect(() => {
    if (editingRefPrice) {
      refInputRef.current?.focus();
      refInputRef.current?.select();
    }
  }, [editingRefPrice]);

  useEffect(() => {
    if (authView === "setup" || authView === "locked") {
      authInputRef.current?.focus();
    }
  }, [authView]);

  useEffect(() => {
    return () => {
      if (shakeTimerRef.current !== null) {
        window.clearTimeout(shakeTimerRef.current);
      }
    };
  }, []);

  function triggerAuthShake() {
    setAuthShaking(false);
    requestAnimationFrame(() => {
      setAuthShaking(true);
      window.setTimeout(() => setAuthShaking(false), 340);
    });
  }

  const isFileRestore = setupMode === "restore";

  const setupReady = isFileRestore
    ? Boolean(restoreFileBlob) && passwordInput.length > 0
    : passwordInput.length >= 6 && confirmInput.length >= 6;

  const unlockReady = passwordInput.length > 0;

  async function handleQuoFilePicked(e: ChangeEvent<HTMLInputElement>, target: "setup" | "vault") {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = parseEncryptedQuoBackup(text);
      if (!parsed) {
        if (target === "setup") {
          setAuthError("Invalid .quo encrypted backup file");
          triggerAuthShake();
        } else {
          setFeedback("Invalid .quo encrypted backup file.");
        }
        return;
      }
      if (target === "setup") {
        setRestoreFileBlob(parsed);
        setRestoreFileName(file.name);
        setAuthError(null);
      } else {
        // H-3: NEVER overwrite localStorage/Chrome Sync before decrypting with password!
        setRestoreFileBlob(parsed);
        setRestoreFileName(file.name);
        setPasswordInput("");
        setAuthError(null);
        setFeedback(null);
        setDrawerOpen(false);
        setSetupMode("restore");
        setAuthView("setup");
      }
    } catch {
      if (target === "setup") {
        setAuthError("Could not read backup file");
        triggerAuthShake();
      } else {
        setFeedback("Could not read backup file.");
      }
    }
  }

  async function handleSetupVault(e: FormEvent) {
    e.preventDefault();

    // Instant 0s restore from encrypted .quo backup file
    if (isFileRestore) {
      if (!restoreFileBlob) {
        setAuthError("Select your encrypted .quo backup file first");
        triggerAuthShake();
        return;
      }
      if (!passwordInput) {
        setAuthError("Enter the password for this .quo backup");
        triggerAuthShake();
        return;
      }
      try {
        setAuthBusy(true);
        setAuthError(null);
        const { payload, session } = await decryptVaultBlob(restoreFileBlob, passwordInput);
        sessionCryptoRef.current = session;
        await saveEncryptedBlob(restoreFileBlob, chromeSyncEnabled);
        setEncBlob(restoreFileBlob);

        setUnlocking(true);
        await waitMs(200);

        const validActive = payload.wallets.some((w) => w.id === payload.activeId)
          ? payload.activeId
          : payload.wallets[0].id;
        setWallets(payload.wallets);
        setActiveId(validActive);
        setSessionConnected(payload.sessionConnected !== false);
        setPasswordInput("");
        setConfirmInput("");
        setRestoreFileBlob(null);
        setRestoreFileName("");
        setShowPass(false);
        setTab("home");
        setUnlocking(false);
        setAuthBusy(false);
        setAuthView("unlocked");
        setFeedback("Restored encrypted vault instantly (0s wait).");
      } catch {
        setAuthBusy(false);
        setAuthError("Incorrect password for this .quo backup");
        triggerAuthShake();
      }
      return;
    }

    if (passwordInput.length < 6) {
      setAuthError("Password must be at least 6 characters");
      triggerAuthShake();
      return;
    }
    if (passwordInput !== confirmInput) {
      setAuthError("Passwords do not match");
      triggerAuthShake();
      return;
    }

    try {
      setAuthBusy(true);
      setAuthError(null);
      const salt = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveVaultAesKey(passwordInput, salt, PBKDF2_ITERATIONS);
      const session: SessionCrypto = { key, salt, iterations: PBKDF2_ITERATIONS };
      const first = buildVaultAccount(1);

      sessionCryptoRef.current = session;
      await persistEncryptedState([first], first.id, true, session);

      setUnlocking(true);
      await waitMs(200);

      setWallets([first]);
      setActiveId(first.id);
      setSessionConnected(true);
      setPasswordInput("");
      setConfirmInput("");
      setShowPass(false);
      setShowConfirm(false);
      setTab("home");
      setUnlocking(false);
      setAuthBusy(false);
      setAuthView("unlocked");
    } catch (err) {
      setAuthBusy(false);
      setAuthError((err as Error).message || "Could not create vault");
      triggerAuthShake();
    }
  }

  async function handleUnlock(e: FormEvent) {
    e.preventDefault();
    if (!encBlob || !passwordInput) {
      setAuthError("Enter your password");
      triggerAuthShake();
      return;
    }

    try {
      setAuthBusy(true);
      setAuthError(null);
      const { payload, session } = await decryptVaultBlob(encBlob, passwordInput);

      setUnlocking(true);
      await waitMs(200);

      sessionCryptoRef.current = session;
      const validActive = payload.wallets.some((w) => w.id === payload.activeId)
        ? payload.activeId
        : payload.wallets[0].id;
      setWallets(payload.wallets);
      setActiveId(validActive);
      setSessionConnected(payload.sessionConnected !== false);
      setPasswordInput("");
      setShowPass(false);
      setForgotOpen(false);
      setTab("home");
      setUnlocking(false);
      setAuthBusy(false);
      setAuthView("unlocked");
    } catch {
      setAuthBusy(false);
      setAuthError("Incorrect password");
      triggerAuthShake();
      authInputRef.current?.select();
    }
  }

  function wipeSensitiveToolState() {
    setRescueGuardianKey("");
    setShowRescueKey(false);
    setMigrateEoaKey("");
    setShowMigrateKey(false);
    setRescueNewRoot("");
    setDiscoveredVaults([]);
    setOnChainPqRoot(null);
    setOnChainGuardian(null);
    setPendingRecoveryRoot(null);
    setRecoveryExecuteAfter(0n);
  }

  function handleResetForNewVault() {
    clearAllStoredVaults();
    clearSimActivity();
    sessionCryptoRef.current = null;
    wipeSensitiveToolState();
    setEncBlob(null);
    setWallets([]);
    setActiveId("");
    setPasswordInput("");
    setConfirmInput("");
    setRestoreFileBlob(null);
    setRestoreFileName("");
    setAuthError(null);
    setForgotOpen(false);
    setSetupMode("create");
    setAuthView("setup");
  }

  function handleLockVault() {
    sessionCryptoRef.current = null;
    wipeSensitiveToolState();
    setWallets([]);
    setActiveId("");
    setVaultAddress(null);
    setIsDeployed(false);
    setVaultBalanceWei(0n);
    setRelayerBalanceWei(0n);
    setActivity([]);
    setTxReceipt(null);
    setFeedback(null);
    setDrawerOpen(false);
    setConfirmDeleteId(null);
    setReceiveOpen(false);
    setEditingRefPrice(false);
    setPasswordInput("");
    setShowPass(false);
    setForgotOpen(false);
    setAuthError(null);
    setUnlocking(false);
    setAuthView("locked");
  }

  async function handleAddWallet() {
    const nextIndex = getNextVaultIndex(wallets);
    const fresh = buildVaultAccount(nextIndex);
    const nextWallets = [...wallets, fresh];
    setWallets(nextWallets);
    setActiveId(fresh.id);
    setVaultAddress(null);
    setIsDeployed(false);
    setVaultBalanceWei(0n);
    setRelayerBalanceWei(0n);
    setActivity([]);
    setTxReceipt(null);
    setLastBurnedKey(null);
    setDrawerOpen(false);
    await persistEncryptedState(nextWallets, fresh.id, sessionConnected);
    setFeedback(`${fresh.name} created.`);
  }

  async function handleRemoveWallet(id: string) {
    const target = wallets.find((w) => w.id === id);
    if (!target) return;
    clearSimActivity(id);
    const remaining = wallets.filter((w) => w.id !== id);
    setConfirmDeleteId(null);

    if (remaining.length === 0) {
      // Removing the last vault resets the device cleanly so user can restore .quo or create fresh
      clearAllStoredVaults();
      await clearChromeSyncBlob();
      sessionCryptoRef.current = null;
      setEncBlob(null);
      setWallets([]);
      setActiveId("");
      setVaultAddress(null);
      setIsDeployed(false);
      setVaultBalanceWei(0n);
      setRelayerBalanceWei(0n);
      setActivity([]);
      setTxReceipt(null);
      setDrawerOpen(false);
      setPasswordInput("");
      setConfirmInput("");
      setSetupMode("restore");
      setAuthError(null);
      setAuthView("setup");
      return;
    }

    const nextActiveId = id === activeId ? remaining[0].id : activeId;
    const nextActive = remaining.find((w) => w.id === nextActiveId) ?? remaining[0];
    setWallets(remaining);
    setActiveId(nextActiveId);
    setVaultAddress(nextActive.cachedAddress ?? null);
    setIsDeployed(false);
    setVaultBalanceWei(0n);
    setRelayerBalanceWei(0n);
    setActivity([]);
    setTxReceipt(null);
    setLastBurnedKey(null);
    await persistEncryptedState(remaining, nextActiveId, sessionConnected);
    setFeedback(`Removed ${target.name} from this device.`);
  }

  function handleSelectWallet(id: string) {
    if (id === activeId) {
      setDrawerOpen(false);
      return;
    }
    const target = wallets.find((w) => w.id === id);
    syncSeqRef.current += 1;
    wipeSensitiveToolState();
    setActiveId(id);
    setVaultAddress(target?.cachedAddress ?? null);
    setIsDeployed(false);
    setVaultBalanceWei(0n);
    setRelayerBalanceWei(0n);
    setActivity([]);
    setTxReceipt(null);
    setLastBurnedKey(null);
    setDrawerOpen(false);
    setFeedback(null);
    void persistEncryptedState(wallets, id, sessionConnected);
  }

  function toggleSessionConnected() {
    const next = !sessionConnected;
    setSessionConnected(next);
    setFeedback(null);
    void persistEncryptedState(wallets, activeId, next);
  }

  const activeAddress =
    vaultAddress ?? activeWallet?.cachedAddress ?? relayerAccount?.address ?? zeroAddress;
  const remainingKeys = activeWallet ? MAX_KEYS - activeWallet.usedKeys.length : 0;
  const tabIndex = TAB_ORDER.indexOf(tab);
  const isEoaImported = activeWallet?.importKind === "eoa";

  const nextAvailableKey = useMemo(() => {
    if (!activeWallet) return -1;
    for (let i = 0; i < MAX_KEYS; i++) {
      if (!activeWallet.usedKeys.includes(i)) return i;
    }
    return -1;
  }, [activeWallet]);

  const liveVaultQms = Number(formatEther(vaultBalanceWei));
  const liveRelayerQms = Number(formatEther(relayerBalanceWei));
  const heroBalanceQms =
    walletMode === "sim"
      ? simBalanceQms
      : isEoaImported && vaultBalanceWei === 0n
        ? liveRelayerQms
        : liveVaultQms;
  const heroBalanceDisplay = formatBalanceDisplay(heroBalanceQms);

  const sendableBalanceQms = walletMode === "live" ? liveVaultQms : simBalanceQms;
  const sendableBalanceDisplay = formatBalanceDisplay(sendableBalanceQms);

  const parsedAmount = Number(amount);
  const safeAmount = Number.isFinite(parsedAmount) && parsedAmount > 0 ? parsedAmount : 0;
  const parsedLimit = Number(activeWallet?.ecdsaLimit ?? "0") || 0;
  const remainingDaily = Math.max(0, parsedLimit - spentToday);
  const requiresPQ = parsedLimit === 0 || safeAmount > remainingDaily;

  const estGasUnits = requiresPQ ? PQ_GAS_UNITS : ECDSA_GAS_UNITS;
  const estGasFeeWei = gasPriceWei * estGasUnits;
  const estGasFeeQmsNum = Number(formatEther(estGasFeeWei));
  const estGasFeeDisplay = formatGasQms(estGasFeeWei);

  const isKeyRevoked = Boolean(
    isDeployed &&
      onChainPqRoot &&
      keyset &&
      onChainPqRoot.toLowerCase() !== keyset.root.toLowerCase()
  );

  const hasGasSponsor = relayerBalanceWei > 0n || relayerAvailable;

  const canBroadcastLive =
    sessionConnected &&
    walletMode === "live" &&
    Boolean(vaultAddress) &&
    vaultBalanceWei > 0n &&
    hasGasSponsor &&
    !isKeyRevoked;

  const refPriceNum = Number(refUsdPrice);
  const hasRefPrice = Number.isFinite(refPriceNum) && refPriceNum > 0;
  const usdBalance = hasRefPrice ? heroBalanceQms * refPriceNum : null;

  const recipientError = useMemo(() => {
    const trimmed = recipient.trim();
    if (!trimmed) return "Enter a recipient address";
    if (!isAddress(trimmed)) return "Invalid address";
    return null;
  }, [recipient]);

  const amountError = useMemo(() => {
    if (!amount.trim() || !Number.isFinite(parsedAmount) || parsedAmount <= 0) {
      return "Enter an amount";
    }
    if (walletMode === "sim" || canBroadcastLive) {
      if (parsedAmount > sendableBalanceQms) {
        return `Insufficient balance (${sendableBalanceDisplay} QMS)`;
      }
      if (walletMode === "sim" && parsedAmount + estGasFeeQmsNum > sendableBalanceQms) {
        return "Insufficient balance for fee";
      }
    }
    return null;
  }, [
    amount,
    parsedAmount,
    walletMode,
    canBroadcastLive,
    sendableBalanceQms,
    sendableBalanceDisplay,
    estGasFeeQmsNum,
  ]);

  const sendReady =
    !recipientError &&
    !amountError &&
    (walletMode === "sim" || canBroadcastLive);

  const simulateReady = !recipientError && safeAmount > 0;

  // Other vaults stored inside QUO for 1-click safe internal transfers
  const otherOwnVaults = useMemo(() => {
    return wallets
      .filter((w) => w.id !== activeId)
      .map((w) => ({
        id: w.id,
        name: w.name,
        address: (w.customVaultAddress ??
          w.cachedAddress ??
          privateKeyToAccount(w.relayerKey).address) as Address,
      }));
  }, [wallets, activeId]);

  // Clear human-readable reason when Live Send button cannot light up yet
  const liveSendBlocker = useMemo(() => {
    if (walletMode !== "live" || canBroadcastLive) return null;
    if (isKeyRevoked) {
      return {
        text: "OLD KEY REVOKED ON-CHAIN — This seed was rotated/rescued. Read-only (0 QMS spendable).",
        action: null as null | "copyGas" | "vault",
      };
    }
    if (!sessionConnected) {
      return {
        text: "Wallet disconnected — reconnect in the top switcher to send live.",
        action: null as null | "copyGas" | "vault",
      };
    }
    if (!vaultAddress) {
      return {
        text: "Syncing your Vault address on QMS Testnet...",
        action: null as null | "copyGas" | "vault",
      };
    }
    if (vaultBalanceWei === 0n) {
      return {
        text: "Vault balance is 0 QMS — fund this Vault first, or use Simulate PQ Send below.",
        action: "vault" as const,
      };
    }
    if (!hasGasSponsor) {
      return {
        text: `Gas Payer (${shortAddr(relayerAccount?.address ?? zeroAddress)}) has 0 QMS — needs ~0.001 QMS to broadcast PQ tx.`,
        action: "copyGas" as const,
      };
    }
    return null;
  }, [
    walletMode,
    canBroadcastLive,
    isKeyRevoked,
    sessionConnected,
    vaultAddress,
    vaultBalanceWei,
    hasGasSponsor,
    relayerAccount,
  ]);

  const otherVaultsKey = useMemo(
    () => otherOwnVaults.map((v) => `${v.name}:${v.address.toLowerCase()}`).join("|"),
    [otherOwnVaults]
  );

  // Instant (<200ms) Recipient Safety Pre-Check whenever a valid 0x address is entered
  useEffect(() => {
    const trimmed = recipient.trim();
    if (!trimmed || !isAddress(trimmed)) {
      setRecipientCheck({ status: "idle", title: "" });
      return;
    }

    const lower = trimmed.toLowerCase();
    if (lower === zeroAddress.toLowerCase()) {
      setRecipientCheck({
        status: "danger",
        title: "Burn address (0x000...0000)",
        detail: "Funds sent here are lost forever",
      });
      return;
    }
    if (activeAddress && lower === activeAddress.toLowerCase()) {
      setRecipientCheck({
        status: "warn",
        title: "Same as your active vault",
        detail: "Self-transfer",
      });
      return;
    }
    const matchedOwn = otherOwnVaults.find((v) => v.address.toLowerCase() === lower);
    if (matchedOwn) {
      setRecipientCheck({
        status: "safe",
        title: `Your QUO Wallet · ${matchedOwn.name}`,
        detail: "Verified internal vault",
      });
      return;
    }

    let cancelled = false;
    setRecipientCheck({ status: "checking", title: "Checking address on QMS..." });

    void (async () => {
      try {
        const target = trimmed as Address;
        const [bal, code, txCount] = await Promise.all([
          publicClient.getBalance({ address: target }).catch(() => 0n),
          publicClient.getCode({ address: target }).catch(() => undefined),
          publicClient.getTransactionCount({ address: target }).catch(() => 0),
        ]);
        if (cancelled) return;

        const balLabel = `${formatBalanceDisplay(Number(formatEther(bal)))} QMS`;
        const isContract = Boolean(code && code !== "0x");

        if (isContract) {
          const maybePqRoot = await publicClient
            .readContract({ address: target, abi: ACCOUNT_ABI, functionName: "pqRoot" })
            .catch(() => null);
          if (cancelled) return;
          if (maybePqRoot && maybePqRoot !== zeroHash) {
            setRecipientCheck({
              status: "safe",
              title: "Verified QUO PQ Vault",
              detail: balLabel,
            });
          } else {
            setRecipientCheck({
              status: "warn",
              title: "Smart Contract (Non-QUO)",
              detail: "Verify it accepts QMS",
            });
          }
          return;
        }

        if (bal === 0n && txCount === 0) {
          setRecipientCheck({
            status: "warn",
            title: "New / Empty Address (0 tx)",
            detail: "Double-check before sending",
          });
        } else {
          setRecipientCheck({
            status: "safe",
            title: "Active EOA on QMS",
            detail: balLabel,
          });
        }
      } catch {
        if (!cancelled) {
          setRecipientCheck({ status: "idle", title: "" });
        }
      }
    })();

    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [recipient, activeAddress, otherVaultsKey]);

  const showRecipientError = Boolean(recipientError && (touchedRecipient || submitAttempted));
  const showAmountError = Boolean(amountError && (touchedAmount || submitAttempted));

  async function copyText(id: string, text: string) {
    await navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1200);
  }

  function handleUnitToggle() {
    if (displayUnit === "QMS") {
      if (hasRefPrice) {
        setDisplayUnit("USD");
      } else {
        setTab("vault");
        setRefPriceDraft(refUsdPrice);
        setEditingRefPrice(true);
      }
    } else {
      setDisplayUnit("QMS");
    }
  }

  function commitRefPrice() {
    const trimmed = refPriceDraft.trim();
    const num = Number(trimmed);
    if (!trimmed || !Number.isFinite(num) || num <= 0) {
      setRefUsdPrice("");
      setDisplayUnit("QMS");
    } else {
      setRefUsdPrice(trimmed);
    }
    setEditingRefPrice(false);
  }

  function applyQuickAmount(pct: 0.25 | 0.5 | 1) {
    setTouchedAmount(true);
    setSubmitAttempted(false);
    const base = sendableBalanceQms > 0 ? sendableBalanceQms : 1;
    if (pct === 1) {
      const maxNeedsPQ = parsedLimit === 0 || base > remainingDaily;
      const maxGasQms = Number(formatEther(gasPriceWei * (maxNeedsPQ ? PQ_GAS_UNITS : ECDSA_GAS_UNITS)));
      setAmount(formatQuickAmount(Math.max(0, base - (walletMode === "sim" ? maxGasQms : 0))));
      return;
    }
    setAmount(formatQuickAmount(base * pct));
  }

  const quickPresets = useMemo(() => {
    const base = sendableBalanceQms > 0 ? sendableBalanceQms : 1;
    const maxNeedsPQ = parsedLimit === 0 || base > remainingDaily;
    const maxGasQms = Number(formatEther(gasPriceWei * (maxNeedsPQ ? PQ_GAS_UNITS : ECDSA_GAS_UNITS)));
    return {
      p25: formatQuickAmount(base * 0.25),
      p50: formatQuickAmount(base * 0.5),
      max: formatQuickAmount(Math.max(0, base - (walletMode === "sim" ? maxGasQms : 0))),
    };
  }, [sendableBalanceQms, parsedLimit, remainingDaily, gasPriceWei, walletMode]);

  function triggerShake() {
    if (shakeTimerRef.current !== null) {
      window.clearTimeout(shakeTimerRef.current);
    }
    setShaking(false);
    requestAnimationFrame(() => {
      setShaking(true);
      shakeTimerRef.current = window.setTimeout(() => setShaking(false), 340);
    });
  }

  async function handleFundVaultFromEoa() {
    if (!relayerAccount || !vaultAddress || relayerBalanceWei <= 0n) return;
    try {
      setBusy(true);
      setFeedback(null);
      const halfBal = relayerBalanceWei / 2n;
      const defaultChunk = parseEther("0.1");
      const transferWei = halfBal < defaultChunk ? halfBal : defaultChunk;
      if (transferWei <= 0n) {
        throw new Error("Insufficient EOA balance");
      }
      const wc = createWalletClient({
        account: relayerAccount,
        chain: qmsTestnet,
        transport: http(),
      });
      const hash = await wc.sendTransaction({
        to: vaultAddress,
        value: transferWei,
      });
      await publicClient.waitForTransactionReceipt({ hash });
      await syncChainState();
      setFeedback(`Funded Vault with ${formatBalanceDisplay(Number(formatEther(transferWei)))} QMS.`);
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      setBusy(false);
    }
  }

  async function handleSend(forceSimulate = false) {
    if (!activeWallet || !keyset || !relayerAccount) return;
    if (signingLockRef.current) return;

    if (recipientError || (!forceSimulate && amountError)) {
      setSubmitAttempted(true);
      setTouchedRecipient(true);
      setTouchedAmount(true);
      triggerShake();
      if (recipientError) {
        recipientRef.current?.focus();
      } else {
        amountRef.current?.focus();
      }
      return;
    }

    if (forceSimulate && (!amount.trim() || !Number.isFinite(parsedAmount) || parsedAmount <= 0)) {
      setSubmitAttempted(true);
      setTouchedAmount(true);
      triggerShake();
      amountRef.current?.focus();
      return;
    }

    const doLiveBroadcast = !forceSimulate && canBroadcastLive;
    signingLockRef.current = true;

    try {
      setBusy(true);
      setFeedback(null);
      const cleanRecipient = recipient.trim() as Address;
      const valueWei = parseEther(amount.trim());

      if (requiresPQ) {
        if (remainingKeys <= 1) {
          setFeedback("Rotate seals in Vault before sending.");
          setTab("vault");
          return;
        }

        // Stage 1: Sign 67 WOTS chains (instant, no artificial delay)
        setSigningPhase("wots");

        const digest = computePQDigest({
          chainId: 19480n,
          account: activeAddress,
          keyGeneration: activeWallet.keyGen,
          keyIndex: nextAvailableKey,
          pqNonce,
          to: cleanRecipient,
          value: valueWei,
          minCallGas: 50_000n,
        });

        const bundle = signWithXMSS(keyset, nextAvailableKey, digest);
        if (!verifyXMSSLocal(keyset.root, bundle)) {
          throw new Error("Local signature check failed");
        }

        // Stage 2: Merkle proof verified
        setSigningPhase("merkle");

        let txHash: Hex | undefined;
        let isConfirmingAsync = false;
        if (doLiveBroadcast && vaultAddress) {
          // Defense-in-depth: never deploy an undeployed legacy vault with deploySalt === pqSeed
          if (
            !isDeployed &&
            !activeWallet.customVaultAddress &&
            activeWallet.deploySalt.toLowerCase() === activeWallet.pqSeed.toLowerCase()
          ) {
            if (vaultBalanceWei === 0n) {
              const freshSalt: Hex = generateRandomSeed();
              updateActiveWallet((prev) => ({
                ...prev,
                deploySalt: freshSalt,
                cachedAddress: undefined,
              }));
            }
            throw new Error(
              "Legacy vault salt matched PQ seed and was blocked before deploy. Refresh to use the upgraded salt."
            );
          }

          // C-1: Burn & persist keyIndex BEFORE broadcasting signature to network
          await reserveAndPersistPQKey(bundle.keyIndex);

          if (relayerBalanceWei > 0n) {
            const wc = createWalletClient({
              account: relayerAccount,
              chain: qmsTestnet,
              transport: http(),
            });

            if (!isDeployed) {
              setSigningPhase("deploy");
              const deployHash = await wc.writeContract({
                address: FACTORY_ADDRESS,
                abi: FACTORY_ABI,
                functionName: "createAccount",
                args: [activeWallet.deployRoot, zeroAddress, 0n, activeWallet.deploySalt],
              });
              await publicClient.waitForTransactionReceipt({
                hash: deployHash,
                pollingInterval: 1000,
              });
              setIsDeployed(true);
            }

            setSigningPhase("broadcast");
            txHash = await wc.writeContract({
              address: vaultAddress,
              abi: ACCOUNT_ABI,
              functionName: "executeWithPQ",
              args: [
                cleanRecipient,
                valueWei,
                "0x",
                50_000n,
                BigInt(bundle.keyIndex),
                bundle.sig,
                bundle.merkleProof,
              ],
              gas: 380_000n,
            });
            isConfirmingAsync = true;
          } else {
            // Gasless Sponsored Relay: returns txHash immediately (~1s) once simulated & accepted
            setSigningPhase(isDeployed ? "broadcast" : "deploy");
            const relayed = await relayExecuteWithPQ({
              vaultAddress,
              needsDeploy: !isDeployed,
              deploySpec: !isDeployed
                ? {
                    accountOwner: relayerAccount.address,
                    pqRoot: activeWallet.deployRoot,
                    guardian: zeroAddress,
                    ecdsaDailyLimit: "0",
                    salt: activeWallet.deploySalt,
                  }
                : undefined,
              to: cleanRecipient,
              value: valueWei.toString(),
              data: "0x",
              minCallGas: "50000",
              keyIndex: bundle.keyIndex,
              sig: bundle.sig,
              merkleProof: bundle.merkleProof,
            });
            txHash = relayed.txHash;
            if (!isDeployed) setIsDeployed(true);
            isConfirmingAsync = true;
          }
        } else {
          // Simulation stays strictly local without permanently burning live wallet keys
          if (walletMode === "sim") {
            setSimBalanceQms((b) => Math.max(0, b - safeAmount - estGasFeeQmsNum));
          }
        }

        const entryId = `${Date.now()}`;
        setLastBurnedKey(bundle.keyIndex);
        setActivity((prev) => {
          const next: ActivityEntry[] = [
            {
              id: entryId,
              to: cleanRecipient,
              amount: amount.trim(),
              mode: "PQ",
              simulated: !doLiveBroadcast,
              confirming: isConfirmingAsync,
              timeLabel: nowTimeLabel(),
              keyIndex: bundle.keyIndex,
              signTimeMs: bundle.signTimeMs,
              txHash,
              digest: bundle.digest,
              root: keyset.root,
            },
            ...prev,
          ];
          if (!doLiveBroadcast) {
            saveSimActivity(activeWallet.id, next);
          }
          return next;
        });
        setTxReceipt({
          mode: "PQ",
          simulated: !doLiveBroadcast,
          confirming: isConfirmingAsync,
          to: cleanRecipient,
          amount: amount.trim(),
          gasUnits: PQ_GAS_UNITS,
          gasFeeQms: estGasFeeDisplay,
          keyIndex: bundle.keyIndex,
          signTimeMs: bundle.signTimeMs,
          txHash,
          proof: {
            digest: bundle.digest,
            root: keyset.root,
            keyIndex: bundle.keyIndex,
          },
        });

        // Confirm in background & verify receipt.status === "success" (H-1)
        if (isConfirmingAsync && txHash) {
          const pendingHash = txHash;
          void publicClient
            .waitForTransactionReceipt({ hash: pendingHash, pollingInterval: 2000 })
            .then((receipt) => {
              const ok = receipt.status === "success";
              if (!ok) {
                setFeedback("Transaction reverted on-chain. Check QMSScan for details.");
              }
              setActivity((prev) =>
                prev.map((a) => (a.id === entryId ? { ...a, confirming: false } : a))
              );
              setTxReceipt((curr) =>
                curr && curr.txHash === pendingHash ? { ...curr, confirming: false } : curr
              );
              void syncChainState();
            })
            .catch(() => {
              void syncChainState();
            });
        }
      } else {
        let txHash: Hex | undefined;
        if (doLiveBroadcast && vaultAddress && isDeployed) {
          setSigningPhase("broadcast");
          const wc = createWalletClient({
            account: relayerAccount,
            chain: qmsTestnet,
            transport: http(),
          });
          txHash = await wc.writeContract({
            address: vaultAddress,
            abi: ACCOUNT_ABI,
            functionName: "executeStandard",
            args: [cleanRecipient, valueWei],
          });
          await publicClient.waitForTransactionReceipt({ hash: txHash });
          await syncChainState();
        } else {
          setSpentToday((s) => s + safeAmount);
          if (walletMode === "sim") {
            setSimBalanceQms((b) => Math.max(0, b - safeAmount - estGasFeeQmsNum));
          }
        }

        setActivity((prev) => {
          const next: ActivityEntry[] = [
            {
              id: `${Date.now()}`,
              to: cleanRecipient,
              amount: amount.trim(),
              mode: "ECDSA",
              simulated: !doLiveBroadcast,
              timeLabel: nowTimeLabel(),
              txHash,
            },
            ...prev,
          ];
          if (!doLiveBroadcast) {
            saveSimActivity(activeWallet.id, next);
          }
          return next;
        });
        setTxReceipt({
          mode: "ECDSA",
          simulated: !doLiveBroadcast,
          to: cleanRecipient,
          amount: amount.trim(),
          gasUnits: ECDSA_GAS_UNITS,
          gasFeeQms: estGasFeeDisplay,
          txHash,
        });
      }
      setSubmitAttempted(false);
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      signingLockRef.current = false;
      setSigningPhase(null);
      setBusy(false);
    }
  }

  async function handleRotateKeys() {
    if (!activeWallet || !keyset || !relayerAccount) return;
    if (signingLockRef.current) return;
    if (isKeyRevoked) {
      setFeedback("This old key is already revoked on-chain and cannot rotate.");
      return;
    }
    // C-6: NEVER mutate real pqSeed in Preview (sim) mode!
    if (walletMode !== "live") {
      setFeedback("Preview mode: switch to Live (QMS 19480) to rotate seals on-chain.");
      return;
    }

    signingLockRef.current = true;
    try {
      setBusy(true);
      setFeedback(null);
      const nextSeed = generateRandomSeed();
      const nextSet = deriveXMSSKeyset(nextSeed);

      if (!sessionConnected || !vaultAddress) {
        throw new Error("Connect to QMS Testnet first to rotate seals on-chain.");
      }
      if (!hasGasSponsor) {
        throw new Error(
          "Cannot rotate on-chain: Gas Payer has 0 QMS and Gasless Relayer is offline."
        );
      }
      if (nextAvailableKey < 0) {
        throw new Error("All 16 seals used. Use Guardian recovery.");
      }

      const rotateCalldata = encodeFunctionData({
        abi: ACCOUNT_ABI,
        functionName: "rotatePQRoot",
        args: [nextSet.root],
      });
      const digest = computePQDigest({
        chainId: 19480n,
        account: vaultAddress,
        keyGeneration: activeWallet.keyGen,
        keyIndex: nextAvailableKey,
        pqNonce,
        to: vaultAddress,
        value: 0n,
        minCallGas: 100_000n,
        data: rotateCalldata,
      });
      const bundle = signWithXMSS(keyset, nextAvailableKey, digest);

      // C-1: Burn & persist keyIndex BEFORE broadcasting signature
      await reserveAndPersistPQKey(bundle.keyIndex);

      let rotateTxHash: Hex;
      if (relayerBalanceWei > 0n) {
        const wc = createWalletClient({
          account: relayerAccount,
          chain: qmsTestnet,
          transport: http(),
        });
        if (!isDeployed) {
          const deployHash = await wc.writeContract({
            address: FACTORY_ADDRESS,
            abi: FACTORY_ABI,
            functionName: "createAccount",
            args: [activeWallet.deployRoot, zeroAddress, 0n, activeWallet.deploySalt],
          });
          await publicClient.waitForTransactionReceipt({
            hash: deployHash,
            pollingInterval: 1000,
          });
          setIsDeployed(true);
        }
        rotateTxHash = await wc.writeContract({
          address: vaultAddress,
          abi: ACCOUNT_ABI,
          functionName: "executeWithPQ",
          args: [
            vaultAddress,
            0n,
            rotateCalldata,
            100_000n,
            BigInt(bundle.keyIndex),
            bundle.sig,
            bundle.merkleProof,
          ],
          gas: 380_000n,
        });
      } else {
        const relayed = await relayExecuteWithPQ({
          vaultAddress,
          needsDeploy: !isDeployed,
          deploySpec: !isDeployed
            ? {
                accountOwner: relayerAccount.address,
                pqRoot: activeWallet.deployRoot,
                guardian: zeroAddress,
                ecdsaDailyLimit: "0",
                salt: activeWallet.deploySalt,
              }
            : undefined,
          to: vaultAddress,
          value: "0",
          data: rotateCalldata,
          minCallGas: "100000",
          keyIndex: bundle.keyIndex,
          sig: bundle.sig,
          merkleProof: bundle.merkleProof,
        });
        rotateTxHash = relayed.txHash;
        if (!isDeployed) setIsDeployed(true);
      }

      // H-1: Wait for confirmed receipt AND verify receipt.status === "success" before replacing pqSeed!
      setFeedback("Confirming rotation on QMS Testnet (~20s)...");
      const receipt = await publicClient.waitForTransactionReceipt({
        hash: rotateTxHash,
        pollingInterval: 1500,
      });
      if (receipt.status !== "success") {
        throw new Error("On-chain rotation reverted — keeping existing seed safely.");
      }

      const nextWallets = wallets.map((w) =>
        w.id === activeId
          ? {
              ...w,
              pqSeed: nextSeed,
              keyGen: w.keyGen + 1,
              usedKeys: [],
              pqNonce: (BigInt(w.pqNonce) + 1n).toString(),
            }
          : w
      );
      setWallets(nextWallets);
      setOnChainPqRoot(nextSet.root);
      setLastBurnedKey(null);

      // Strictly await fresh encryption & auto-download updated .quo backup (zero race condition!)
      const session = sessionCryptoRef.current;
      if (session) {
        const freshBlob = await encryptVaultPayload(
          {
            version: 1,
            activeId,
            sessionConnected,
            wallets: nextWallets,
          },
          session
        );
        await saveEncryptedBlob(freshBlob, chromeSyncEnabled);
        setEncBlob(freshBlob);
        downloadEncryptedQuoBackup(freshBlob);
        setBackupDownloaded(true);
      } else {
        setBackupDownloadedFlag(false);
        setBackupDownloaded(false);
      }

      setFeedback("Rotated ON-CHAIN! Old key is dead & fresh .quo backup auto-downloaded.");
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 150));
    } finally {
      signingLockRef.current = false;
      setBusy(false);
    }
  }

  async function handleToggleChromeSync() {
    if (!chromeSyncSupported) {
      setFeedback("Chrome Encrypted Sync is automatic inside the QUO Chrome Extension.");
      return;
    }
    const next = !chromeSyncEnabled;
    setChromeSyncEnabled(next);
    setChromeSyncEnabledPref(next);
    if (next && encBlob) {
      const res = await saveEncryptedBlob(encBlob, true);
      setFeedback(
        res.syncedToChrome
          ? "Encrypted vault synced to your Chrome profile."
          : res.syncError || "Could not sync to Chrome."
      );
    } else if (!next) {
      await clearChromeSyncBlob();
      setFeedback("Chrome Sync turned off and cleared from cloud.");
    }
  }

  async function handleDownloadEncryptedBackup() {
    const session = sessionCryptoRef.current;
    if (session && wallets.length > 0) {
      // Always encrypt the latest in-memory wallets fresh (eliminates stale encBlob race condition)
      const freshBlob = await encryptVaultPayload(
        {
          version: 1,
          activeId,
          sessionConnected,
          wallets,
        },
        session
      );
      await saveEncryptedBlob(freshBlob, chromeSyncEnabled);
      setEncBlob(freshBlob);
      downloadEncryptedQuoBackup(freshBlob);
      setBackupDownloaded(true);
      setFeedback("Fresh encrypted .quo backup downloaded. Safe for Google Drive or USB.");
      return;
    }
    if (!encBlob) {
      setFeedback("Unlock your vault first to download an encrypted backup.");
      return;
    }
    downloadEncryptedQuoBackup(encBlob);
    setBackupDownloaded(true);
    setFeedback("Encrypted .quo backup downloaded. Safe for Google Drive or USB.");
  }

  async function handleSaveGuardianOnChain() {
    if (!activeWallet || !keyset || !relayerAccount) return;
    const raw = activeWallet.guardian.trim();
    const targetGuardian: Address = raw === "" ? zeroAddress : (raw as Address);
    if (raw !== "" && !isAddress(raw)) {
      setFeedback("Enter a valid 0x Guardian address (or leave blank to remove).");
      return;
    }
    if (
      !sessionConnected ||
      walletMode !== "live" ||
      !vaultAddress ||
      !hasGasSponsor
    ) {
      setFeedback(
        "Guardian saved locally. Fund Gas Payer or enable Gasless Relayer to anchor on-chain."
      );
      return;
    }
    if (isKeyRevoked) {
      setFeedback("This old key is revoked on-chain and cannot update Guardian.");
      return;
    }
    if (nextAvailableKey < 0 || remainingKeys <= 1) {
      setFeedback("Rotate seals first before updating Guardian on-chain.");
      return;
    }

    if (signingLockRef.current) return;
    signingLockRef.current = true;
    try {
      setBusy(true);
      setFeedback(null);
      const calldata = encodeFunctionData({
        abi: ACCOUNT_ABI,
        functionName: "setGuardian",
        args: [targetGuardian],
      });
      const digest = computePQDigest({
        chainId: 19480n,
        account: vaultAddress,
        keyGeneration: activeWallet.keyGen,
        keyIndex: nextAvailableKey,
        pqNonce,
        to: vaultAddress,
        value: 0n,
        minCallGas: 80_000n,
        data: calldata,
      });
      const bundle = signWithXMSS(keyset, nextAvailableKey, digest);

      // C-1: Burn & persist keyIndex BEFORE broadcasting signature
      await reserveAndPersistPQKey(bundle.keyIndex);

      let guardianTxHash: Hex;
      if (relayerBalanceWei > 0n) {
        const wc = createWalletClient({
          account: relayerAccount,
          chain: qmsTestnet,
          transport: http(),
        });

        if (!isDeployed) {
          const deployHash = await wc.writeContract({
            address: FACTORY_ADDRESS,
            abi: FACTORY_ABI,
            functionName: "createAccount",
            args: [activeWallet.deployRoot, zeroAddress, 0n, activeWallet.deploySalt],
          });
          await publicClient.waitForTransactionReceipt({ hash: deployHash, pollingInterval: 1000 });
          setIsDeployed(true);
        }

        guardianTxHash = await wc.writeContract({
          address: vaultAddress,
          abi: ACCOUNT_ABI,
          functionName: "executeWithPQ",
          args: [
            vaultAddress,
            0n,
            calldata,
            80_000n,
            BigInt(bundle.keyIndex),
            bundle.sig,
            bundle.merkleProof,
          ],
          gas: 380_000n,
        });
      } else {
        const relayed = await relayExecuteWithPQ({
          vaultAddress,
          needsDeploy: !isDeployed,
          deploySpec: !isDeployed
            ? {
                accountOwner: relayerAccount.address,
                pqRoot: activeWallet.deployRoot,
                guardian: zeroAddress,
                ecdsaDailyLimit: "0",
                salt: activeWallet.deploySalt,
              }
            : undefined,
          to: vaultAddress,
          value: "0",
          data: calldata,
          minCallGas: "80000",
          keyIndex: bundle.keyIndex,
          sig: bundle.sig,
          merkleProof: bundle.merkleProof,
        });
        guardianTxHash = relayed.txHash;
        if (!isDeployed) setIsDeployed(true);
      }

      setFeedback("Guardian update broadcasted — confirming on QMS (~20s)...");
      void publicClient
        .waitForTransactionReceipt({ hash: guardianTxHash, pollingInterval: 2000 })
        .then((receipt) => {
          if (receipt.status === "success") {
            setFeedback(
              targetGuardian === zeroAddress
                ? "Guardian removed on-chain."
                : `Guardian ${shortAddr(targetGuardian)} confirmed on-chain (48h timelock).`
            );
          } else {
            setFeedback("Guardian update reverted on-chain.");
          }
          void syncChainState();
        })
        .catch(() => void syncChainState());
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      signingLockRef.current = false;
      setBusy(false);
    }
  }

  async function handleCancelPendingRecovery() {
    if (!activeWallet || !keyset || !relayerAccount || !vaultAddress) return;
    if (signingLockRef.current) return;
    if (nextAvailableKey < 0 || remainingKeys <= 1) {
      setFeedback("Rotate seals first or check remaining keys.");
      return;
    }
    signingLockRef.current = true;
    try {
      setBusy(true);
      setFeedback(null);
      const calldata = encodeFunctionData({
        abi: ACCOUNT_ABI,
        functionName: "cancelRecovery",
      });
      const digest = computePQDigest({
        chainId: 19480n,
        account: vaultAddress,
        keyGeneration: activeWallet.keyGen,
        keyIndex: nextAvailableKey,
        pqNonce,
        to: vaultAddress,
        value: 0n,
        minCallGas: 80_000n,
        data: calldata,
      });
      const bundle = signWithXMSS(keyset, nextAvailableKey, digest);

      // C-1: Burn & persist keyIndex BEFORE broadcasting signature
      await reserveAndPersistPQKey(bundle.keyIndex);

      if (relayerBalanceWei > 0n) {
        const wc = createWalletClient({
          account: relayerAccount,
          chain: qmsTestnet,
          transport: http(),
        });
        const hash = await wc.writeContract({
          address: vaultAddress,
          abi: ACCOUNT_ABI,
          functionName: "executeWithPQ",
          args: [
            vaultAddress,
            0n,
            calldata,
            80_000n,
            BigInt(bundle.keyIndex),
            bundle.sig,
            bundle.merkleProof,
          ],
          gas: 380_000n,
        });
        await publicClient.waitForTransactionReceipt({ hash, pollingInterval: 1500 });
      } else if (relayerAvailable) {
        const { txHash } = await relayExecuteWithPQ({
          vaultAddress,
          needsDeploy: false,
          to: vaultAddress,
          value: "0",
          data: calldata,
          minCallGas: "80000",
          keyIndex: bundle.keyIndex,
          sig: bundle.sig,
          merkleProof: bundle.merkleProof,
        });
        setPendingRecoveryRoot(null);
        setRecoveryExecuteAfter(0n);
        setFeedback("Cancel Recovery broadcasted via Gasless Relayer! Confirming on QMS...");
        void publicClient
          .waitForTransactionReceipt({ hash: txHash, pollingInterval: 2000 })
          .then(() => syncChainState())
          .catch(() => syncChainState());
        return;
      } else {
        throw new Error("Gas Payer has 0 QMS and Gasless Relayer is offline.");
      }
      await syncChainState();
      setFeedback("Pending Guardian recovery cancelled on-chain.");
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      signingLockRef.current = false;
      setBusy(false);
    }
  }

  async function handleScanGuardianVaults() {
    try {
      setScanningVaults(true);
      setFeedback(null);
      let gAddr: Address;
      if (rescueMode === "browser") {
        const res = await connectInjectedWalletOnQms(publicClient);
        gAddr = res.address;
      } else {
        const norm = normalizeHex32(rescueGuardianKey);
        if (!norm) {
          setFeedback("Enter a valid 64-hex Guardian private key.");
          return;
        }
        gAddr = privateKeyToAccount(norm).address;
      }
      setRescueGuardianAddr(gAddr);
      const found = await scanProtectedVaultsForGuardian(publicClient, gAddr);
      setDiscoveredVaults(found);
      if (found.length > 0) {
        setRescueTargetVault(found[0].address);
        if (!rescueNewRoot && keyset) {
          setRescueNewRoot(keyset.root);
        }
        setFeedback(`Found ${found.length} QUO vault(s) protected by ${shortAddr(gAddr)}.`);
      } else {
        setFeedback(`No on-chain QUO vaults found for Guardian ${shortAddr(gAddr)}.`);
      }
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      setScanningVaults(false);
    }
  }

  async function handleGuardianRecoveryAction(action: "propose" | "execute") {
    const target = rescueTargetVault.trim();
    if (!isAddress(target)) {
      setFeedback("Select or enter the old QUO Vault address first.");
      return;
    }
    const rootToSet = (rescueNewRoot.trim() || keyset?.root || "") as string;
    const normalizedRoot = normalizeHex32(rootToSet);
    if (action === "propose" && !normalizedRoot) {
      setFeedback("Enter a valid 32-byte newRoot (64 hex chars).");
      return;
    }

    try {
      setBusy(true);
      setFeedback(null);
      const calldata =
        action === "propose"
          ? encodeFunctionData({
              abi: ACCOUNT_ABI,
              functionName: "proposeRecovery",
              args: [normalizedRoot!],
            })
          : encodeFunctionData({
              abi: ACCOUNT_ABI,
              functionName: "executeRecovery",
            });

      let hash: Hex;
      if (rescueMode === "browser") {
        const eth = getInjectedEthereum();
        if (!eth) throw new Error("No browser wallet detected.");
        const { address: from } = await connectInjectedWalletOnQms(publicClient);
        hash = (await eth.request({
          method: "eth_sendTransaction",
          params: [{ from, to: target, data: calldata }],
        })) as Hex;
        await publicClient.waitForTransactionReceipt({ hash });
      } else {
        const norm = normalizeHex32(rescueGuardianKey);
        if (!norm) throw new Error("Enter a valid 64-hex Guardian private key.");
        const account = privateKeyToAccount(norm);
        const wc = createWalletClient({
          account,
          chain: qmsTestnet,
          transport: http(),
        });
        hash = await wc.sendTransaction({
          to: target as Address,
          data: calldata,
        });
        await publicClient.waitForTransactionReceipt({ hash });
      }

      if (action === "propose") {
        setFeedback("48h recovery timelock started! Return after 48h to execute.");
      } else {
        setFeedback("Recovery executed on-chain! Click 'Attach Old Vault' to control it now.");
      }
      if (rescueGuardianAddr) {
        const refreshed = await scanProtectedVaultsForGuardian(publicClient, rescueGuardianAddr);
        setDiscoveredVaults(refreshed);
      }
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      setBusy(false);
    }
  }

  async function handleAttachRescuedVault() {
    const target = rescueTargetVault.trim();
    if (!isAddress(target)) {
      setFeedback("Enter the rescued old QUO Vault 0x address to attach.");
      return;
    }
    if (!keyset || !activeWallet) return;

    // C-3: Never reuse a pqSeed that has already signed on another vault (prevents WOTS double-sign)
    if (activeWallet.usedKeys.length > 0) {
      setFeedback(
        "Create a fresh unused Vault (+ Add Wallet) before attaching a rescued vault to prevent key reuse."
      );
      return;
    }

    try {
      setBusy(true);
      setFeedback(null);
      const [liveRoot, fromFactory] = await Promise.all([
        publicClient
          .readContract({
            address: target as Address,
            abi: ACCOUNT_ABI,
            functionName: "pqRoot",
          })
          .catch(() => null),
        isFactoryDeployedVault(target as Address),
      ]);

      if (!fromFactory || !liveRoot || liveRoot === zeroHash) {
        setFeedback(
          "This address is NOT a verified QuovFactory QUO Vault (cannot attach untrusted contract)."
        );
        return;
      }
      if (liveRoot.toLowerCase() !== keyset.root.toLowerCase()) {
        setFeedback(
          "Cannot attach yet: on-chain PQ Root does not match this browser. Run 'Execute (48h+)' first!"
        );
        return;
      }

      updateActiveWallet((prev) => ({
        ...prev,
        customVaultAddress: target as Address,
        cachedAddress: target as Address,
      }));
      setVaultAddress(target as Address);
      setRescueGuardianKey("");
      setShowRescueKey(false);
      setTab("home");
      setFeedback(`Verified & attached rescued vault ${shortAddr(target)} to this browser.`);
    } finally {
      setBusy(false);
    }
  }

  function handleDetachCustomVault() {
    updateActiveWallet((prev) => ({
      ...prev,
      customVaultAddress: undefined,
      cachedAddress: undefined,
    }));
    setVaultAddress(null);
    setTab("home");
    setFeedback("Restored original QUO Vault address for this wallet.");
  }

  async function handleConnectInjectedForMigration() {
    try {
      setBusy(true);
      setFeedback(null);
      setLastMigrateTx(null);
      const res = await connectInjectedWalletOnQms(publicClient);
      setInjectedAddr(res.address);
      setInjectedBalWei(res.balanceWei);
      setFeedback(
        `Connected ${shortAddr(res.address)} (${formatBalanceDisplay(Number(formatEther(res.balanceWei)))} QMS).`
      );
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      setBusy(false);
    }
  }

  async function handleCheckEoaForMigration(keyOverride?: string) {
    const norm = normalizeHex32(keyOverride ?? migrateEoaKey);
    if (!norm) {
      setFeedback("Enter a valid 64-hex EOA private key.");
      return;
    }
    try {
      setBusy(true);
      setFeedback(null);
      setLastMigrateTx(null);
      const addr = privateKeyToAccount(norm).address;
      const bal = await publicClient.getBalance({ address: addr });
      setMigrateEoaAddr(addr);
      setMigrateEoaBalWei(bal);
      setFeedback(
        `Scanned ${shortAddr(addr)}: ${formatBalanceDisplay(Number(formatEther(bal)))} QMS ready.`
      );
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      setBusy(false);
    }
  }

  async function handleExecuteMigration() {
    if (!vaultAddress) {
      setFeedback("Vault address not ready yet. Refresh balance first.");
      return;
    }
    try {
      setBusy(true);
      setFeedback(null);
      setLastMigrateTx(null);
      const liveGas = await publicClient.getGasPrice().catch(() => FALLBACK_GAS_PRICE_WEI);
      const txFeeBuffer = liveGas * 25_000n;
      const gasReserve = keepGasReserve ? parseEther("0.002") : 0n;

      if (migrateSource === "browser") {
        if (!injectedAddr) throw new Error("Connect your browser wallet first.");
        const freshBal = await publicClient.getBalance({ address: injectedAddr });
        const sendWei = freshBal - txFeeBuffer - gasReserve;
        if (sendWei <= 0n) {
          throw new Error("Balance too low after gas buffer (try unchecking gas reserve).");
        }
        const hash = await migrateFromInjectedWallet(
          publicClient,
          injectedAddr,
          vaultAddress,
          sendWei
        );
        setLastMigrateTx(hash);
        const afterBal = await publicClient.getBalance({ address: injectedAddr }).catch(() => 0n);
        setInjectedBalWei(afterBal);
        await syncChainState();
        setFeedback(
          `Migrated ${formatBalanceDisplay(Number(formatEther(sendWei)))} QMS into your QUO PQ Vault!`
        );
      } else {
        const norm = normalizeHex32(migrateEoaKey);
        if (!norm) throw new Error("Enter a valid 64-hex EOA private key.");
        const addr = privateKeyToAccount(norm).address;
        const freshBal = await publicClient.getBalance({ address: addr });
        const sendWei = freshBal - txFeeBuffer - gasReserve;
        if (sendWei <= 0n) {
          throw new Error("Balance too low after gas buffer (try unchecking gas reserve).");
        }
        const { txHash, migratedQms } = await migrateFromEoaPrivateKey(
          publicClient,
          norm,
          vaultAddress,
          sendWei
        );
        setLastMigrateTx(txHash);
        // H-4: Immediately wipe raw EOA private key from React state after migration
        setMigrateEoaKey("");
        setShowMigrateKey(false);
        const afterBal = await publicClient.getBalance({ address: addr }).catch(() => 0n);
        setMigrateEoaBalWei(afterBal);
        await syncChainState();
        setFeedback(
          `Migrated ${formatBalanceDisplay(Number(migratedQms))} QMS into your QUO PQ Vault!`
        );
      }
    } catch (err) {
      setFeedback((err as Error).message.slice(0, 140));
    } finally {
      setBusy(false);
    }
  }

  const protectionScore =
    (chromeSyncSupported && chromeSyncEnabled ? 1 : 0) +
    (backupDownloaded ? 1 : 0) +
    (onChainGuardian || Boolean(activeWallet?.guardian?.trim()) ? 1 : 0);

  const pendingCountdown = useMemo(
    () => formatCountdown(recoveryExecuteAfter),
    [recoveryExecuteAfter]
  );

  useEffect(() => {
    if (!feedback) return;
    const t = window.setTimeout(() => setFeedback(null), 4500);
    return () => window.clearTimeout(t);
  }, [feedback]);

  const signingScale =
    signingPhase === "wots"
      ? 0.55
      : signingPhase === "merkle" || signingPhase === "deploy" || signingPhase === "broadcast"
        ? 1
        : 0;

  const signingLabel =
    signingPhase === "wots"
      ? "Signing 67 WOTS chains"
      : signingPhase === "merkle"
        ? "Merkle proof verified"
        : signingPhase === "deploy"
          ? "Activating vault on-chain"
          : "Broadcasting transaction";

  return (
    <main
      ref={surfaceRef}
      className="wallet-surface"
      onPointerMove={handleSurfacePointerMove}
    >
      <div className="liquid-backdrop" aria-hidden="true">
        <span className="liquid-orb orb-crimson" />
        <span className="liquid-orb orb-indigo" />
        <span className="liquid-orb orb-rose" />
      </div>
      <div className="liquid-cursor-glow" aria-hidden="true" />
      <div className="grain-overlay" aria-hidden="true" />

      <div className="wallet-fg">
        {authView === "setup" && (
          <section className={`auth-screen ${unlocking ? "unlocking" : ""}`}>
            <div className={`auth-hero ${setupMode === "restore" ? "compact" : ""}`}>
              <div className="hero-grid-stage">
                <div className="hero-grid-bg" aria-hidden="true" />
                <div className="hero-mark-wrap">
                  <QuoImperialMark size={setupMode === "restore" ? 64 : 88} />
                </div>
              </div>
              <div className="auth-brand roman">QUO</div>
              <div className="auth-sub">Post-Quantum One-Time Vault</div>
            </div>

            <div className="seg-bar" role="tablist" aria-label="Wallet setup">
              <button
                type="button"
                role="tab"
                aria-selected={setupMode === "create"}
                className={`seg-btn ${setupMode === "create" ? "active" : ""}`}
                onClick={() => {
                  if (setupMode !== "create") {
                    setSetupMode("create");
                    setPasswordInput("");
                    setConfirmInput("");
                    setShowPass(false);
                    setShowConfirm(false);
                    setAuthError(null);
                  }
                }}
              >
                Create
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={setupMode === "restore"}
                className={`seg-btn ${setupMode === "restore" ? "active" : ""}`}
                onClick={() => {
                  if (setupMode !== "restore") {
                    setSetupMode("restore");
                    setPasswordInput("");
                    setConfirmInput("");
                    setShowPass(false);
                    setShowConfirm(false);
                    setAuthError(null);
                  }
                }}
              >
                Restore .quo
              </button>
            </div>

            <form className="auth-form" onSubmit={handleSetupVault} noValidate>
              <div className="auth-fields">
                {setupMode === "restore" && (
                  <div>
                    <input
                      ref={restoreFileInputRef}
                      type="file"
                      accept=".quo,.json,application/json"
                      style={{ display: "none" }}
                      onChange={(e) => void handleQuoFilePicked(e, "setup")}
                    />
                    <button
                      type="button"
                      className={`file-drop-btn ${restoreFileBlob ? "loaded" : ""}`}
                      onClick={() => restoreFileInputRef.current?.click()}
                      disabled={authBusy}
                    >
                      <Upload size={15} />
                      <span>
                        {restoreFileBlob
                          ? `${restoreFileName} (${restoreFileBlob.vaultCount} vault)`
                          : "Select encrypted .quo backup file"}
                      </span>
                    </button>
                  </div>
                )}

                <div
                  className={`secret-field ${
                    authError ? `invalid${authShaking ? " input-shake" : ""}` : ""
                  }`}
                >
                  <input
                    ref={authInputRef}
                    id="setup-pass"
                    type={showPass ? "text" : "password"}
                    className="secret-input"
                    value={passwordInput}
                    onChange={(e) => {
                      setPasswordInput(e.target.value);
                      if (authError) setAuthError(null);
                    }}
                    placeholder={
                      isFileRestore
                        ? "Enter password for this .quo backup"
                        : "Create password (min 6 characters)"
                    }
                    autoComplete={isFileRestore ? "current-password" : "new-password"}
                    aria-invalid={authError ? "true" : "false"}
                    aria-describedby={authError ? "setup-error" : undefined}
                    disabled={authBusy}
                  />
                  <button
                    type="button"
                    className="eye-btn"
                    onClick={() => setShowPass((s) => !s)}
                    aria-label={showPass ? "Hide password" : "Show password"}
                  >
                    {showPass ? (
                      <EyeOff size={16} strokeWidth={1.75} />
                    ) : (
                      <Eye size={16} strokeWidth={1.75} />
                    )}
                  </button>
                </div>

                {!isFileRestore && (
                  <div
                    className={`secret-field ${
                      authError ? `invalid${authShaking ? " input-shake" : ""}` : ""
                    }`}
                  >
                    <input
                      id="setup-confirm"
                      type={showConfirm ? "text" : "password"}
                      className="secret-input"
                      value={confirmInput}
                      onChange={(e) => {
                        setConfirmInput(e.target.value);
                        if (authError) setAuthError(null);
                      }}
                      placeholder="Confirm password"
                      autoComplete="new-password"
                      aria-invalid={authError ? "true" : "false"}
                      aria-describedby={authError ? "setup-error" : undefined}
                      disabled={authBusy}
                    />
                    <button
                      type="button"
                      className="eye-btn"
                      onClick={() => setShowConfirm((s) => !s)}
                      aria-label={showConfirm ? "Hide confirm password" : "Show confirm password"}
                    >
                      {showConfirm ? (
                        <EyeOff size={16} strokeWidth={1.75} />
                      ) : (
                        <Eye size={16} strokeWidth={1.75} />
                      )}
                    </button>
                  </div>
                )}

                {setupMode === "create" && (
                  <div className="reinstall-note">
                    {chromeSyncSupported ? (
                      <>
                        <strong>Switch devices or reset browser? 0s wait.</strong> Your encrypted
                        vault auto-syncs to Chrome — sign in &amp; enter this password on any
                        device.
                      </>
                    ) : (
                      <>
                        <strong>No seed phrase to write down.</strong> Download an encrypted{" "}
                        <span className="mono">.quo</span> backup after setup to restore on any
                        device in 0s.
                      </>
                    )}
                  </div>
                )}

                {authError && (
                  <div id="setup-error" className="field-error" style={{ marginTop: 0 }}>
                    {authError}
                  </div>
                )}
              </div>

              <div className="auth-footer">
                <button
                  type="submit"
                  className={`btn-cta ${setupReady ? "ready" : ""}`}
                  disabled={authBusy}
                >
                  {authBusy
                    ? isFileRestore
                      ? "Restoring..."
                      : "Setting up..."
                    : isFileRestore
                      ? "Restore Vault (0s Wait)"
                      : "Create Vault"}
                </button>
              </div>
            </form>
          </section>
        )}

        {authView === "locked" && (
          <section className={`auth-screen ${unlocking ? "unlocking" : ""}`}>
            <div className="auth-hero">
              <div className="hero-grid-stage">
                <div className="hero-grid-bg" aria-hidden="true" />
                <div className="hero-mark-wrap">
                  <QuoImperialMark size={88} />
                </div>
              </div>
              <div className="auth-brand roman">QUO</div>
              <div className="auth-sub">Post-Quantum One-Time Vault</div>
            </div>

            <form className="auth-form" onSubmit={handleUnlock} noValidate>
              {restoredFromChromeSync && (
                <div className="sync-banner">
                  <Cloud size={15} color="var(--red)" style={{ flexShrink: 0 }} />
                  <span>
                    <strong>Synced from Chrome.</strong> Enter your password to restore immediately
                    (0s wait).
                  </span>
                </div>
              )}

              <div className="auth-fields">
                <div
                  className={`secret-field ${
                    authError ? `invalid${authShaking ? " input-shake" : ""}` : ""
                  }`}
                >
                  <input
                    ref={authInputRef}
                    id="unlock-pass"
                    type={showPass ? "text" : "password"}
                    className="secret-input"
                    value={passwordInput}
                    onChange={(e) => {
                      setPasswordInput(e.target.value);
                      if (authError) setAuthError(null);
                    }}
                    placeholder="Enter your password"
                    autoComplete="current-password"
                    aria-invalid={authError ? "true" : "false"}
                    aria-describedby={authError ? "unlock-error" : undefined}
                    disabled={authBusy}
                  />
                  <button
                    type="button"
                    className="eye-btn"
                    onClick={() => setShowPass((s) => !s)}
                    aria-label={showPass ? "Hide password" : "Show password"}
                  >
                    {showPass ? (
                      <EyeOff size={16} strokeWidth={1.75} />
                    ) : (
                      <Eye size={16} strokeWidth={1.75} />
                    )}
                  </button>
                </div>

                {authError && (
                  <div id="unlock-error" className="field-error" style={{ marginTop: 0 }}>
                    {authError}
                  </div>
                )}
              </div>

              <div className="auth-footer">
                {forgotOpen ? (
                  <div className="forgot-confirm">
                    <div className="forgot-text">
                      Forgot your password? Reset this browser to create a fresh vault with a{" "}
                      <strong>new password</strong>, then use{" "}
                      <strong>Guardian Rescue (48h)</strong> to recover your old vault.
                    </div>
                    <div className="forgot-actions">
                      <button
                        type="button"
                        className="btn"
                        style={{ height: 38, fontSize: "0.72rem" }}
                        onClick={() => setForgotOpen(false)}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ height: 38, fontSize: "0.72rem" }}
                        onClick={handleResetForNewVault}
                      >
                        New Vault (48h)
                      </button>
                    </div>
                  </div>
                ) : (
                  <>
                    <button
                      type="submit"
                      className={`btn-cta ${unlockReady ? "ready" : ""}`}
                      disabled={authBusy}
                    >
                      {authBusy ? "Unlocking..." : "Unlock"}
                    </button>
                    <div className="auth-footer-links">
                      <button
                        type="button"
                        className="forgot-btn"
                        onClick={() => {
                          setPasswordInput("");
                          setAuthError(null);
                          setForgotOpen(false);
                          setSetupMode("restore");
                          setAuthView("setup");
                        }}
                      >
                        Restore .quo file
                      </button>
                      <button
                        type="button"
                        className="forgot-btn"
                        onClick={() => setForgotOpen(true)}
                      >
                        Forgot password?
                      </button>
                    </div>
                  </>
                )}
              </div>
            </form>
          </section>
        )}

        {authView === "unlocked" && activeWallet && keyset && relayerAccount && (
          <>
            <header className="topbar">
              <div className="topbar-left">
                <QuoImperialMark size={22} />

                <button
                  ref={switcherBtnRef}
                  type="button"
                  className={`vault-switcher-btn ${drawerOpen ? "open" : ""}`}
                  onClick={() => {
                    setDrawerOpen((o) => !o);
                    setConfirmDeleteId(null);
                  }}
                  aria-expanded={drawerOpen}
                >
                  <span className={`status-dot ${sessionConnected ? "" : "offline"}`} />
                  <span>{activeWallet.name}</span>
                  <ChevronDown size={13} />
                </button>
              </div>

              <button
                type="button"
                className="icon-btn lock-btn"
                onClick={handleLockVault}
                title="Lock wallet"
                aria-label="Lock wallet"
              >
                <Lock size={13} />
              </button>
            </header>

            <div
              ref={drawerRef}
              className={`spring-collapse ${drawerOpen ? "open" : ""}`}
              aria-hidden={!drawerOpen}
            >
              <div className="spring-collapse-inner">
              <div className="account-drawer">
                <div className="drawer-list">
                  {wallets.map((w) => {
                    const isActive = w.id === activeWallet.id;
                    const addr = isActive
                      ? activeAddress
                      : w.customVaultAddress ??
                        w.cachedAddress ??
                        privateKeyToAccount(w.relayerKey).address;
                    return (
                      <div key={w.id} className="drawer-item-row">
                        <button
                          type="button"
                          className={`drawer-item ${isActive ? "active" : ""}`}
                          onClick={() => handleSelectWallet(w.id)}
                        >
                          <span className="drawer-item-left">
                            <span className="drawer-item-name">{w.name}</span>
                          </span>
                          <span className="drawer-item-meta mono">{shortAddr(addr)}</span>
                        </button>
                        <button
                          type="button"
                          className="drawer-del-btn"
                          onClick={() =>
                            setConfirmDeleteId((curr) => (curr === w.id ? null : w.id))
                          }
                          title={`Remove ${w.name}`}
                          aria-label={`Remove ${w.name}`}
                        >
                          <Trash2 size={13} />
                        </button>
                      </div>
                    );
                  })}
                </div>

                {confirmDeleteId && (
                  <div className="drawer-confirm-box" role="alert">
                    <div className="drawer-confirm-text">
                      Remove{" "}
                      <strong>
                        {wallets.find((w) => w.id === confirmDeleteId)?.name ?? "this vault"}
                      </strong>{" "}
                      from this device?{" "}
                      {wallets.length === 1
                        ? "This is your last vault — removing it returns to Setup so you can re-import."
                        : "Make sure you have a .quo backup or Guardian if it holds funds."}
                    </div>
                    <div className="layer-btn-row">
                      <button
                        type="button"
                        className="drawer-btn"
                        onClick={() => setConfirmDeleteId(null)}
                      >
                        Cancel
                      </button>
                      <button
                        type="button"
                        className="drawer-btn primary"
                        onClick={() => void handleRemoveWallet(confirmDeleteId)}
                      >
                        Remove Vault
                      </button>
                    </div>
                  </div>
                )}

                <div className="drawer-actions">
                  <button
                    type="button"
                    className="drawer-btn primary"
                    onClick={() => void handleAddWallet()}
                  >
                    <Plus size={13} />
                    Add Wallet
                  </button>
                  <button
                    type="button"
                    className="drawer-btn"
                    onClick={() => vaultRestoreFileInputRef.current?.click()}
                  >
                    <Upload size={13} />
                    Restore .quo
                  </button>
                </div>

                <div className="drawer-sub-actions">
                  <button
                    type="button"
                    className="drawer-link"
                    onClick={toggleSessionConnected}
                  >
                    <span className={`status-dot ${sessionConnected ? "" : "offline"}`} />
                    {sessionConnected ? "Disconnect" : "Connect"}
                  </button>
                  <a
                    className="drawer-link"
                    href={FAUCET_URL}
                    target="_blank"
                    rel="noreferrer"
                  >
                    Faucet
                    <ExternalLink size={11} />
                  </a>
                </div>
              </div>
              </div>
            </div>

            <nav
              className="tabs"
              aria-label="Wallet sections"
              style={{ "--tab-index": tabIndex } as CSSProperties}
            >
              <div className="tab-indicator" aria-hidden="true" />
              <button
                type="button"
                className={`tab ${tab === "home" ? "active" : ""}`}
                onClick={() => switchTab("home")}
              >
                Home
              </button>
              <button
                type="button"
                className={`tab ${tab === "send" ? "active" : ""}`}
                onClick={() => switchTab("send")}
              >
                Send
              </button>
              <button
                type="button"
                className={`tab ${tab === "vault" ? "active" : ""}`}
                onClick={() => switchTab("vault")}
              >
                Vault
              </button>
            </nav>

            <div className="tab-stage">
              {tab === "home" && (
                <div key="home" className={`tab-panel slide-${tabDir}`}>
                  {isKeyRevoked && (
                    <div className="recovery-alert" role="alert">
                      <div className="recovery-alert-head">
                        <span className="recovery-alert-title">
                          <ShieldAlert size={14} />
                          Old Key Revoked On-Chain
                        </span>
                        <span className="mono">READ-ONLY</span>
                      </div>
                      <div className="recovery-alert-body">
                        This seed no longer matches the vault&apos;s on-chain PQ Root (it was
                        rotated or rescued). Balances are public to view, but{" "}
                        <strong>0 QMS can be spent with this key</strong>. Restore your latest{" "}
                        <span className="mono">.quo</span> backup to spend.
                      </div>
                    </div>
                  )}

                  {hasPendingRecovery(pendingRecoveryRoot) && (
                    <div className="recovery-alert" role="alert">
                      <div className="recovery-alert-head">
                        <span className="recovery-alert-title">
                          <ShieldAlert size={14} />
                          Guardian Recovery Pending
                        </span>
                        <span className="mono">{pendingCountdown.label}</span>
                      </div>
                      <div className="recovery-alert-body">
                        A Guardian proposed replacing this vault&apos;s PQ lock. If this wasn&apos;t
                        you, cancel now to block takeover.
                      </div>
                      <button
                        type="button"
                        className="btn btn-primary"
                        style={{ height: 36 }}
                        onClick={() => void handleCancelPendingRecovery()}
                        disabled={busy}
                      >
                        Cancel Recovery (PQ Sign)
                      </button>
                    </div>
                  )}

                  <section className="home-hero">
                    <div className="home-top-row">
                      <button
                        type="button"
                        className="address-pill mono"
                        onClick={() => copyText("addr", activeAddress)}
                        title="Copy address"
                      >
                        {shortAddr(activeAddress)}
                        {copiedId === "addr" ? (
                          <Check size={12} color="var(--red)" />
                        ) : (
                          <Copy size={12} />
                        )}
                      </button>

                      <div className="home-top-right">
                        <button
                          type="button"
                          className="icon-btn"
                          onClick={() => void syncChainState()}
                          disabled={syncing || !sessionConnected}
                          title="Refresh balance"
                          aria-label="Refresh balance"
                        >
                          <RefreshCw size={12} className={syncing ? "spin" : ""} />
                        </button>
                        <button
                          type="button"
                          className={`unit-toggle mono ${displayUnit === "USD" ? "active" : ""}`}
                          onClick={handleUnitToggle}
                          title="Toggle QMS / USD"
                        >
                          <ArrowLeftRight size={11} />
                          QMS ⇄ USD
                        </button>
                      </div>
                    </div>

                    <div className="balance-main mono">
                      <OdometerBalance
                        className="balance-value"
                        value={
                          displayUnit === "USD" && usdBalance !== null
                            ? `$${usdBalance.toFixed(2)}`
                            : heroBalanceDisplay
                        }
                      />
                      <span className="balance-unit">{displayUnit}</span>
                    </div>

                    <div className="balance-sub mono">
                      {hasRefPrice && usdBalance !== null
                        ? displayUnit === "USD"
                          ? `${heroBalanceDisplay} QMS`
                          : `≈ $${usdBalance.toFixed(2)} USD`
                        : walletMode === "sim"
                          ? "Preview balance"
                          : isEoaImported && vaultBalanceWei === 0n
                            ? "EOA balance"
                            : "QMS Testnet"}
                    </div>

                    {walletMode === "live" && (isEoaImported || relayerBalanceWei > 0n) && (
                      <div className="eoa-pair-strip">
                        <div className="row">
                          <span className="label">PQ Vault ({shortAddr(activeAddress)})</span>
                          <span className="value mono">
                            {formatBalanceDisplay(liveVaultQms)} QMS
                          </span>
                        </div>
                        <div className="row">
                          <span className="label">
                            EOA Gas ({shortAddr(relayerAccount.address)})
                          </span>
                          <span className="value mono">
                            {formatBalanceDisplay(liveRelayerQms)} QMS
                          </span>
                        </div>
                      </div>
                    )}

                    <div className="home-actions">
                      <button
                        type="button"
                        className="btn btn-primary"
                        onClick={() => {
                          setReceiveOpen(false);
                          setTab("send");
                        }}
                      >
                        <ArrowUpRight size={15} />
                        Send
                      </button>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => setReceiveOpen((o) => !o)}
                      >
                        <ArrowDownLeft size={15} />
                        Receive
                      </button>
                    </div>

                    <div className={`spring-collapse ${receiveOpen ? "open" : ""}`} aria-hidden={!receiveOpen}>
                      <div className="spring-collapse-inner">
                      <div className="receive-drawer">
                        <div className="row">
                          <span className="label">Your QMS Address</span>
                          <button
                            type="button"
                            className="ref-close"
                            onClick={() => setReceiveOpen(false)}
                            aria-label="Close"
                          >
                            ×
                          </button>
                        </div>
                        <div className="receive-addr mono">{activeAddress}</div>
                        <div className="receive-footer">
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => copyText("recv", activeAddress)}
                          >
                            {copiedId === "recv" ? (
                              <>
                                <Check size={12} color="var(--red)" /> Copied
                              </>
                            ) : (
                              <>
                                <Copy size={12} /> Copy
                              </>
                            )}
                          </button>
                          <a
                            className="proof-link"
                            href={FAUCET_URL}
                            target="_blank"
                            rel="noreferrer"
                          >
                            Get testnet QMS
                            <ExternalLink size={11} />
                          </a>
                        </div>
                        {protectionScore < 2 && (
                          <div className="receive-nudge">
                            <span>
                              Before funding: save a <span className="mono">.quo</span> backup so
                              switching devices or resetting your browser never loses access.
                            </span>
                            <button
                              type="button"
                              className="nudge-link"
                              onClick={() => {
                                setReceiveOpen(false);
                                setTab("vault");
                              }}
                            >
                              Backup →
                            </button>
                          </div>
                        )}
                      </div>
                      </div>
                    </div>

                    <button
                      type="button"
                      className="safety-strip choreo-2"
                      onClick={() => switchTab("vault")}
                      title="Manage 3-layer recovery & migration"
                    >
                      <div className="safety-left">
                        {protectionScore >= 2 ? (
                          <ShieldCheck size={15} color="var(--red)" />
                        ) : (
                          <Shield size={15} color="var(--muted)" />
                        )}
                        <div>
                          <div className="safety-label">
                            Protection {protectionScore}/3{" "}
                            <span className="safety-sub">
                              ·{" "}
                              {protectionScore === 3
                                ? "Device Backup + 48h Rescue"
                                : protectionScore >= 1
                                  ? "Add backup or Guardian"
                                  : "Set up device recovery"}
                            </span>
                          </div>
                        </div>
                      </div>
                      <div className="safety-bars" aria-hidden="true">
                        <span className={`safety-bar ${protectionScore >= 1 ? "on" : ""}`} />
                        <span className={`safety-bar ${protectionScore >= 2 ? "on" : ""}`} />
                        <span className={`safety-bar ${protectionScore >= 3 ? "on" : ""}`} />
                      </div>
                    </button>
                  </section>

                  <section className="section stagger-2">
                    <div className="section-title">
                      <span>Activity</span>
                      {activity.length > 0 && (
                        <span className="label mono">{activity.length} recent</span>
                      )}
                    </div>

                    {activity.length === 0 ? (
                      <div className="empty-state-card">
                        <Shield size={16} color="var(--muted)" />
                        <div className="empty-state-title">No transactions yet</div>
                        <div className="empty-state-sub">
                          Send QMS or run Simulate PQ Send to inspect an on-chain WOTS proof card.
                        </div>
                      </div>
                    ) : (
                      <div className="activity-list">
                        {activity.slice(0, 5).map((item) => (
                          <details key={item.id} className="tx-card">
                            <summary>
                              <div className="tx-card-left">
                                <span
                                  className={`tx-mode-tag mono ${
                                    item.mode !== "PQ" ? "ecdsa" : ""
                                  }`}
                                >
                                  {item.mode === "PQ"
                                    ? `PQ #${item.keyIndex ?? 0}`
                                    : item.mode === "IN"
                                      ? "IN"
                                      : "ECDSA"}
                                </span>
                                <div className="tx-card-meta">
                                  <span className="activity-amt mono">
                                    {item.direction === "in" ? "+" : "-"}
                                    {item.amount} QMS
                                  </span>
                                  <span className="activity-to mono">
                                    {item.direction === "in" ? "From" : "To"} {shortAddr(item.to)}
                                  </span>
                                </div>
                              </div>

                              <div className="tx-card-right">
                                <div className="activity-right">
                                  <span className="activity-status">
                                    {item.confirming ? (
                                      <ShimmerText>Confirming...</ShimmerText>
                                    ) : item.txHash ? (
                                      "Confirmed"
                                    ) : item.simulated ? (
                                      "Simulated"
                                    ) : (
                                      "Sent"
                                    )}
                                  </span>
                                  <span className="activity-time mono">
                                    {item.signTimeMs !== undefined
                                      ? `${item.signTimeMs}ms · ${item.timeLabel}`
                                      : item.timeLabel}
                                  </span>
                                </div>
                                <ChevronDown size={13} className="tx-card-chevron" />
                              </div>
                            </summary>

                            <div className="tx-card-body">
                              <div className="tx-proof-row">
                                <span className="label">Recipient</span>
                                <button
                                  type="button"
                                  className="address-pill mono"
                                  onClick={() => copyText(`act-${item.id}`, item.to)}
                                >
                                  {shortAddr(item.to)}
                                  {copiedId === `act-${item.id}` ? (
                                    <Check size={11} color="var(--red)" />
                                  ) : (
                                    <Copy size={11} />
                                  )}
                                </button>
                              </div>

                              {item.mode === "PQ" && (
                                <div className="tx-proof-row">
                                  <span className="label">Signature</span>
                                  <span className="value mono">
                                    WOTS {WOTS_LEN} chains · Depth {TREE_HEIGHT}
                                  </span>
                                </div>
                              )}

                              {item.digest && (
                                <div className="tx-proof-row">
                                  <span className="label">Digest</span>
                                  <span className="value mono">{shortAddr(item.digest)}</span>
                                </div>
                              )}

                              {item.root && (
                                <div className="tx-proof-row">
                                  <span className="label">PQ Root</span>
                                  <span className="value mono">{shortAddr(item.root)}</span>
                                </div>
                              )}

                              {item.txHash && (
                                <div className="tx-proof-row">
                                  <span className="label">Explorer</span>
                                  <a
                                    className="proof-link mono"
                                    href={`${SCAN_URL}/tx/${item.txHash}`}
                                    target="_blank"
                                    rel="noreferrer"
                                  >
                                    {shortAddr(item.txHash)}
                                    <ExternalLink size={11} />
                                  </a>
                                </div>
                              )}
                            </div>
                          </details>
                        ))}
                      </div>
                    )}
                  </section>
                </div>
              )}

              {tab === "send" && (
                <div key="send" className={`tab-panel slide-${tabDir}`}>
                  {txReceipt ? (
                    <div className="receipt-card" role="status" aria-live="polite">
                      <div className="receipt-head">
                        <div className="receipt-status">
                          <span className="receipt-check" aria-hidden="true">
                            <Check size={13} strokeWidth={2.5} />
                          </span>
                          {txReceipt.simulated
                            ? "Signature Verified"
                            : txReceipt.confirming
                              ? "Broadcasted · Confirming"
                              : "Transaction Confirmed"}
                        </div>
                        <span className="label mono">
                          {txReceipt.mode === "PQ" ? `Seal #${txReceipt.keyIndex}` : "Daily Limit"}
                        </span>
                      </div>

                      <div className="receipt-amount-block mono">
                        <span className="receipt-amount">-{txReceipt.amount} QMS</span>
                        {hasRefPrice && (
                          <span className="label">
                            ≈ ${(Number(txReceipt.amount) * refPriceNum).toFixed(2)}
                          </span>
                        )}
                      </div>

                      <div className="receipt-rows">
                        <div className="row">
                          <span className="label">To</span>
                          <button
                            type="button"
                            className="address-pill mono"
                            onClick={() => copyText("rcpt", txReceipt.to)}
                          >
                            {shortAddr(txReceipt.to)}
                            {copiedId === "rcpt" ? (
                              <Check size={11} color="var(--red)" />
                            ) : (
                              <Copy size={11} />
                            )}
                          </button>
                        </div>

                        {txReceipt.signTimeMs !== undefined && (
                          <div className="row">
                            <span className="label">Signing Time</span>
                            <span className="value mono">{txReceipt.signTimeMs} ms</span>
                          </div>
                        )}

                        <div className="row">
                          <span className="label">Network Fee</span>
                          <span className="value mono">~{txReceipt.gasFeeQms} QMS</span>
                        </div>

                        {txReceipt.txHash && (
                          <div className="row">
                            <span className="label">Explorer</span>
                            <a
                              className="proof-link mono"
                              href={`${SCAN_URL}/tx/${txReceipt.txHash}`}
                              target="_blank"
                              rel="noreferrer"
                            >
                              {shortAddr(txReceipt.txHash)}
                              <ExternalLink size={11} />
                            </a>
                          </div>
                        )}
                      </div>

                      {txReceipt.proof && (
                        <details className="proof-details">
                          <summary>Proof</summary>
                          <div className="proof-grid mono">
                            <div>Digest: {shortAddr(txReceipt.proof.digest)}</div>
                            <div>Root: {shortAddr(txReceipt.proof.root)}</div>
                            <div>
                              WOTS {WOTS_LEN} chains · Merkle depth {TREE_HEIGHT} · Seal #
                              {txReceipt.proof.keyIndex}
                            </div>
                          </div>
                        </details>
                      )}

                      <div className="send-footer">
                        <button
                          type="button"
                          className="btn"
                          onClick={() => {
                            setTxReceipt(null);
                            setSubmitAttempted(false);
                          }}
                        >
                          Done
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div className="send-pane">
                      <div className="field">
                        <div className="field-head">
                          <label htmlFor="recipient" className="field-label">
                            Recipient
                          </label>
                        </div>
                        <input
                          ref={recipientRef}
                          id="recipient"
                          type="text"
                          className={`input mono ${
                            showRecipientError
                              ? `input-invalid${shaking ? " input-shake" : ""}`
                              : ""
                          }`}
                          value={recipient}
                          onChange={(e) => setRecipient(e.target.value)}
                          onBlur={() => setTouchedRecipient(true)}
                          placeholder="0x..."
                          autoComplete="off"
                          spellCheck={false}
                          aria-invalid={showRecipientError ? "true" : "false"}
                          aria-describedby={showRecipientError ? "recipient-error" : undefined}
                          disabled={busy}
                        />
                        {showRecipientError && (
                          <div id="recipient-error" className="field-error">
                            {recipientError}
                          </div>
                        )}

                        {otherOwnVaults.length > 0 && (
                          <div className="vault-quick-pick" aria-label="Your QUO vaults">
                            <span className="vault-pick-label">Your vaults:</span>
                            {otherOwnVaults.map((v) => {
                              const isPicked =
                                recipient.trim().toLowerCase() === v.address.toLowerCase();
                              return (
                                <button
                                  key={v.id}
                                  type="button"
                                  className={`vault-pick-chip mono ${isPicked ? "active" : ""}`}
                                  onClick={() => {
                                    setRecipient(v.address);
                                    setTouchedRecipient(true);
                                  }}
                                  disabled={busy}
                                >
                                  <span>{v.name}</span>
                                  <span style={{ color: "var(--muted)" }}>
                                    {shortAddr(v.address)}
                                  </span>
                                </button>
                              );
                            })}
                          </div>
                        )}

                        {recipientCheck.status !== "idle" && (
                          <div
                            className={`recipient-check ${
                              recipientCheck.status === "checking" ? "" : recipientCheck.status
                            }`}
                            role="status"
                            aria-live="polite"
                          >
                            <span>
                              {recipientCheck.status === "checking" ? (
                                <ShimmerText>{recipientCheck.title}</ShimmerText>
                              ) : (
                                recipientCheck.title
                              )}
                            </span>
                            {recipientCheck.detail && (
                              <span className="mono">{recipientCheck.detail}</span>
                            )}
                          </div>
                        )}
                      </div>

                      <div className="field">
                        <div className="field-head">
                          <label htmlFor="amount" className="field-label">
                            Amount
                          </label>
                          <div className="quick-amounts">
                            <button
                              type="button"
                              className={`quick-btn mono ${
                                amount === quickPresets.p25 ? "active" : ""
                              }`}
                              onClick={() => applyQuickAmount(0.25)}
                              disabled={busy}
                            >
                              25%
                            </button>
                            <button
                              type="button"
                              className={`quick-btn mono ${
                                amount === quickPresets.p50 ? "active" : ""
                              }`}
                              onClick={() => applyQuickAmount(0.5)}
                              disabled={busy}
                            >
                              50%
                            </button>
                            <button
                              type="button"
                              className={`quick-btn mono ${
                                amount === quickPresets.max ? "active" : ""
                              }`}
                              onClick={() => applyQuickAmount(1)}
                              disabled={busy}
                            >
                              MAX
                            </button>
                          </div>
                        </div>
                        <input
                          ref={amountRef}
                          id="amount"
                          type="number"
                          inputMode="decimal"
                          min="0"
                          step="0.05"
                          className={`input mono ${
                            showAmountError
                              ? `input-invalid${shaking ? " input-shake" : ""}`
                              : ""
                          }`}
                          value={amount}
                          onChange={(e) => setAmount(e.target.value)}
                          onBlur={() => setTouchedAmount(true)}
                          placeholder="0.00"
                          aria-invalid={showAmountError ? "true" : "false"}
                          aria-describedby={showAmountError ? "amount-error" : undefined}
                          disabled={busy}
                        />
                        {showAmountError && (
                          <div id="amount-error" className="field-error">
                            {amountError}
                          </div>
                        )}
                      </div>

                      <div className="tx-summary">
                        <div className="summary-row">
                          <span className="summary-key">Protection</span>
                          <span className="summary-val">
                            {requiresPQ
                              ? remainingKeys <= 1
                                ? "Rotate seals required"
                                : `Post-Quantum (Seal #${nextAvailableKey})`
                              : `Daily Limit (≤ ${remainingDaily.toFixed(2)} QMS)`}
                          </span>
                        </div>

                        <div className="summary-row">
                          <span className="summary-key">Network Fee</span>
                          <span className="summary-val mono">
                            {walletMode === "live" && relayerBalanceWei === 0n && relayerAvailable ? (
                              <span style={{ color: "var(--ice)" }}>Sponsored · 0 QMS</span>
                            ) : (
                              <>
                                ~{estGasFeeDisplay} QMS
                                {hasRefPrice && safeAmount > 0 && (
                                  <span className="label">
                                    {" "}
                                    (≈ ${((safeAmount + estGasFeeQmsNum) * refPriceNum).toFixed(2)})
                                  </span>
                                )}
                              </>
                            )}
                          </span>
                        </div>
                      </div>

                      {signingPhase && (
                        <PhaseWorkingPill
                          label={signingLabel}
                          stepText={signingPhase === "wots" ? "1/2" : "2/2"}
                          progress={signingScale}
                        />
                      )}

                      <div className="send-footer">
                        {liveSendBlocker && (
                          <div className="send-blocker-hint" role="status">
                            <span>{liveSendBlocker.text}</span>
                            {liveSendBlocker.action === "copyGas" && relayerAccount && (
                              <span style={{ display: "inline-flex", gap: 8, flexShrink: 0 }}>
                                <button
                                  type="button"
                                  className="nudge-link"
                                  onClick={() => copyText("gas-hint", relayerAccount.address)}
                                >
                                  {copiedId === "gas-hint" ? "Copied" : "Copy Gas"}
                                </button>
                                <a
                                  className="nudge-link"
                                  href={FAUCET_URL}
                                  target="_blank"
                                  rel="noreferrer"
                                >
                                  Faucet ↗
                                </a>
                              </span>
                            )}
                            {liveSendBlocker.action === "vault" && (
                              <button
                                type="button"
                                className="nudge-link"
                                onClick={() => setTab("vault")}
                              >
                                Migrate →
                              </button>
                            )}
                          </div>
                        )}

                        {walletMode === "live" &&
                          !canBroadcastLive &&
                          relayerBalanceWei > 0n &&
                          vaultBalanceWei === 0n && (
                            <button
                              type="button"
                              className="btn"
                              onClick={() => void handleFundVaultFromEoa()}
                              disabled={busy}
                            >
                              Fund Vault from EOA
                            </button>
                          )}

                        <button
                          type="button"
                          className={`btn-cta ${sendReady ? "ready" : ""}`}
                          onClick={() => void handleSend(false)}
                          disabled={busy || (walletMode === "live" && !canBroadcastLive)}
                        >
                          {signingPhase ? signingLabel : "Send"}
                        </button>

                        {walletMode === "live" && !canBroadcastLive && (
                          <button
                            type="button"
                            className={`btn ${simulateReady ? "btn-primary" : ""}`}
                            onClick={() => void handleSend(true)}
                            disabled={busy}
                          >
                            {signingPhase ? signingLabel : "Simulate PQ Send"}
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {tab === "vault" && (
                <div key="vault" className={`tab-panel slide-${tabDir}`}>
                  <section className="section">
                    <div className="row">
                      <span className="label">WOTS Merkle Seals</span>
                      <span className="value mono">
                        {remainingKeys} / {MAX_KEYS} left
                      </span>
                    </div>

                    <div className="key-dots" aria-label="16 One-Time WOTS Merkle Seals">
                      {Array.from({ length: MAX_KEYS }, (_, i) => {
                        const isUsed = activeWallet.usedKeys.includes(i);
                        const isNext = !isUsed && i === nextAvailableKey;
                        const isRot = i === MAX_KEYS - 1 && !isUsed;
                        const isFreshBurn = isUsed && i === lastBurnedKey;
                        return (
                          <div
                            key={i}
                            className={`key-dot mono ${
                              isUsed
                                ? `used${isFreshBurn ? " burned-fresh" : ""}`
                                : isNext
                                  ? "next"
                                  : isRot
                                    ? "rot"
                                    : ""
                            }`}
                          >
                            {isRot ? "ROT" : i}
                          </div>
                        );
                      })}
                    </div>

                    <div className="vault-btn-row">
                      <button
                        type="button"
                        className="btn"
                        style={{ height: 38 }}
                        onClick={() => void handleRotateKeys()}
                        disabled={busy}
                      >
                        <RefreshCw size={13} />
                        Rotate Seals
                      </button>
                    </div>
                  </section>

                  <section className="section">
                    <div className="section-title">
                      <span>3-Layer Recovery (No Seed Phrase)</span>
                      <span className="label mono">{protectionScore}/3 Active</span>
                    </div>

                    <ProtectionProgressBar
                      layers={[
                        {
                          label: "Chrome Sync",
                          active: chromeSyncSupported && chromeSyncEnabled,
                        },
                        {
                          label: ".quo File",
                          active: backupDownloaded,
                        },
                        {
                          label: "Guardian 48h",
                          active: Boolean(onChainGuardian || activeWallet.guardian.trim()),
                        },
                      ]}
                    />

                    <div className="layer-list">
                      <div className="layer-card">
                        <div className="layer-card-head">
                          <span className="layer-title">
                            <Cloud size={13} color="var(--red)" />
                            1. Chrome Encrypted Sync
                          </span>
                          <button
                            type="button"
                            className={`ref-pill ${
                              chromeSyncSupported && chromeSyncEnabled ? "has-value" : ""
                            }`}
                            onClick={() => void handleToggleChromeSync()}
                          >
                            {!chromeSyncSupported
                              ? "EXT ONLY"
                              : chromeSyncEnabled
                                ? "ON · 0s"
                                : "OFF"}
                          </button>
                        </div>
                        <div className="layer-desc">
                          New device or browser reset → sign into Chrome + enter your QUO password
                          to unlock immediately (0s wait). Only AES-256-GCM ciphertext syncs.
                        </div>
                      </div>

                      <div className="layer-card">
                        <div className="layer-card-head">
                          <span className="layer-title">
                            <Download size={13} color="var(--red)" />
                            2. Encrypted <span className="mono">.quo</span> Backup
                          </span>
                          <span className={`layer-badge ${backupDownloaded ? "active" : ""}`}>
                            {backupDownloaded ? "SAVED · 0s" : "RECOMMENDED"}
                          </span>
                        </div>
                        <div className="layer-desc">
                          Safe for Google Drive or USB — locked by your password, never reveals raw
                          keys. Restore on any device in 0s.
                        </div>
                        <input
                          ref={vaultRestoreFileInputRef}
                          type="file"
                          accept=".quo,.json,application/json"
                          style={{ display: "none" }}
                          onChange={(e) => void handleQuoFilePicked(e, "vault")}
                        />
                        <div className="layer-btn-row">
                          <button
                            type="button"
                            className="btn"
                            style={{ height: 34, fontSize: "0.72rem" }}
                            onClick={() => void handleDownloadEncryptedBackup()}
                          >
                            <Download size={12} />
                            Download .quo
                          </button>
                          <button
                            type="button"
                            className="btn"
                            style={{ height: 34, fontSize: "0.72rem" }}
                            onClick={() => vaultRestoreFileInputRef.current?.click()}
                          >
                            <Upload size={12} />
                            Restore .quo
                          </button>
                        </div>
                      </div>

                      <div className="layer-card">
                        <div className="layer-card-head">
                          <span className="layer-title">
                            <ShieldCheck size={13} color="var(--red)" />
                            3. Emergency Guardian (48h)
                          </span>
                          <span className={`layer-badge ${onChainGuardian ? "active" : ""}`}>
                            {onChainGuardian ? `ON-CHAIN` : "OPTIONAL"}
                          </span>
                        </div>
                        <div className="layer-desc">
                          Forgot password &amp; lost device? A Guardian on another device can
                          replace your lock after a 48h safety delay (you can cancel anytime).
                        </div>
                        <div className="inline-input-row">
                          <input
                            id="guardian"
                            type="text"
                            className="input mono"
                            style={{ height: 36, fontSize: "0.75rem" }}
                            value={activeWallet.guardian}
                            onChange={(e) =>
                              updateActiveWallet((prev) => ({
                                ...prev,
                                guardian: e.target.value,
                              }))
                            }
                            placeholder="0x... Guardian address"
                            autoComplete="off"
                            spellCheck={false}
                            disabled={busy}
                          />
                          <button
                            type="button"
                            className="btn btn-sm"
                            style={{ height: 36 }}
                            onClick={() => void handleSaveGuardianOnChain()}
                            disabled={busy}
                          >
                            Save
                          </button>
                        </div>
                        {onChainGuardian && (
                          <div className="label mono">
                            On-chain Guardian: {shortAddr(onChainGuardian)}
                          </div>
                        )}
                      </div>
                    </div>
                  </section>

                  <section className="section">
                    <div className="section-title">
                      <span>Tools: Rescue &amp; Migrate</span>
                    </div>

                    <details className="vault-accordion" name="vault-tools">
                      <summary>
                        <span className="layer-title">
                          <Search size={13} color="var(--red)" />
                          Rescue a Lost Vault (Guardian 48h)
                        </span>
                        <ChevronDown size={13} />
                      </summary>
                      <div className="vault-accordion-body">
                        <div className="layer-desc">
                          Lost your <span className="mono">.quo</span> file &amp; password on a new
                          browser? Your Guardian wallet replaces the old vault&apos;s lock with this
                          browser&apos;s new vault in 3 steps.
                        </div>

                        <div className="step-badge">
                          <span className="step-num mono">1</span>
                          <span>Find your old vault via Guardian</span>
                        </div>

                        <div className="seg-bar compact" role="tablist" aria-label="Guardian signer">
                          <button
                            type="button"
                            role="tab"
                            aria-selected={rescueMode === "browser"}
                            className={`seg-btn ${rescueMode === "browser" ? "active" : ""}`}
                            onClick={() => setRescueMode("browser")}
                          >
                            Browser Wallet
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={rescueMode === "key"}
                            className={`seg-btn ${rescueMode === "key" ? "active" : ""}`}
                            onClick={() => setRescueMode("key")}
                          >
                            Guardian Key
                          </button>
                        </div>

                        {rescueMode === "key" && (
                          <div className="secret-field" style={{ height: 38 }}>
                            <input
                              type={showRescueKey ? "text" : "password"}
                              className="secret-input mono"
                              style={{ fontSize: "0.75rem" }}
                              value={rescueGuardianKey}
                              onChange={(e) => setRescueGuardianKey(e.target.value)}
                              placeholder="Paste Guardian wallet private key"
                              autoComplete="off"
                              spellCheck={false}
                            />
                            <button
                              type="button"
                              className="eye-btn"
                              onClick={() => setShowRescueKey((s) => !s)}
                              aria-label={showRescueKey ? "Hide key" : "Show key"}
                            >
                              {showRescueKey ? <EyeOff size={14} /> : <Eye size={14} />}
                            </button>
                          </div>
                        )}

                        <button
                          type="button"
                          className="btn"
                          style={{ height: 36, fontSize: "0.74rem" }}
                          onClick={() => void handleScanGuardianVaults()}
                          disabled={scanningVaults || busy}
                        >
                          <Search size={13} />
                          {scanningVaults
                            ? "Scanning QMS blockchain..."
                            : "Auto-Scan Protected Old Vaults"}
                        </button>

                        {discoveredVaults.length > 0 && (
                          <div className="discovered-list">
                            {discoveredVaults.map((v) => {
                              const pending = hasPendingRecovery(v.pendingRecoveryRoot);
                              const cd = formatCountdown(v.recoveryExecuteAfter);
                              const selected =
                                rescueTargetVault.toLowerCase() === v.address.toLowerCase();
                              return (
                                <button
                                  key={v.address}
                                  type="button"
                                  className={`discovered-item ${selected ? "selected" : ""}`}
                                  onClick={() => {
                                    setRescueTargetVault(v.address);
                                    if (!rescueNewRoot) setRescueNewRoot(keyset.root);
                                  }}
                                >
                                  <div className="discovered-meta">
                                    <span className="mono">{shortAddr(v.address)}</span>
                                    <span className="label">
                                      {pending ? `Pending · ${cd.label}` : "Protected · Ready"}
                                    </span>
                                  </div>
                                  <div className="discovered-bal mono">
                                    {formatBalanceDisplay(Number(formatEther(v.balanceWei)))} QMS
                                  </div>
                                </button>
                              );
                            })}
                          </div>
                        )}

                        <div className="step-badge">
                          <span className="step-num mono">2</span>
                          <span>Start 48h lock swap to this browser</span>
                        </div>

                        <input
                          id="rescue-old-addr"
                          type="text"
                          className="input mono"
                          style={{ height: 36, fontSize: "0.75rem" }}
                          value={rescueTargetVault}
                          onChange={(e) => setRescueTargetVault(e.target.value)}
                          placeholder="Old QUO Vault 0x... (auto-filled by scan)"
                          aria-label="Old QUO Vault address"
                          autoComplete="off"
                          spellCheck={false}
                        />

                        <div className="layer-btn-row">
                          <button
                            type="button"
                            className="btn btn-primary"
                            style={{ height: 36, fontSize: "0.72rem" }}
                            onClick={() => void handleGuardianRecoveryAction("propose")}
                            disabled={busy}
                          >
                            Start 48h Rescue
                          </button>
                          <button
                            type="button"
                            className="btn"
                            style={{ height: 36, fontSize: "0.72rem" }}
                            onClick={() => void handleGuardianRecoveryAction("execute")}
                            disabled={busy}
                          >
                            Execute (48h+)
                          </button>
                        </div>

                        <div className="step-badge">
                          <span className="step-num mono">3</span>
                          <span>Attach rescued vault after 48h executes</span>
                        </div>

                        <button
                          type="button"
                          className="btn"
                          style={{ height: 36, fontSize: "0.72rem" }}
                          onClick={() => void handleAttachRescuedVault()}
                          disabled={busy || !isAddress(rescueTargetVault.trim())}
                        >
                          Attach Rescued Vault to This Browser
                        </button>

                        {activeWallet.customVaultAddress && (
                          <button
                            type="button"
                            className="btn"
                            style={{ height: 34, fontSize: "0.71rem", borderColor: "var(--red-border)" }}
                            onClick={handleDetachCustomVault}
                            disabled={busy}
                          >
                            Detach &amp; Restore Original Vault Address
                          </button>
                        )}

                        <details className="proof-details">
                          <summary>Advanced: Custom Target PQ Root</summary>
                          <div style={{ display: "grid", gap: 8, marginTop: 8 }}>
                            <div className="row">
                              <span className="label">This Browser&apos;s PQ Root</span>
                              <button
                                type="button"
                                className="address-pill mono"
                                onClick={() => copyText("newroot", keyset.root)}
                              >
                                {shortAddr(keyset.root)}
                                {copiedId === "newroot" ? (
                                  <Check size={11} color="var(--red)" />
                                ) : (
                                  <Copy size={11} />
                                )}
                              </button>
                            </div>
                            <input
                              id="rescue-new-root"
                              type="text"
                              className="input mono"
                              style={{ height: 34, fontSize: "0.72rem" }}
                              value={rescueNewRoot}
                              onChange={(e) => setRescueNewRoot(e.target.value)}
                              placeholder="Defaults to this browser's PQ Root"
                              aria-label="Custom target PQ Root"
                              autoComplete="off"
                              spellCheck={false}
                            />
                          </div>
                        </details>
                      </div>
                    </details>

                    <details className="vault-accordion" name="vault-tools">
                      <summary>
                        <span className="layer-title">
                          <ArrowRight size={13} color="var(--red)" />
                          1-Click Migrate from MetaMask / Old Wallet
                        </span>
                        <ChevronDown size={13} />
                      </summary>
                      <div className="vault-accordion-body">
                        <div className="layer-desc">
                          Sweep QMS from an old ECDSA wallet into your standalone{" "}
                          <strong>CREATE2 QUO Vault</strong>. Zero ECDSA key can drain it afterward.
                        </div>

                        <div className="seg-bar compact" role="tablist" aria-label="Migration source">
                          <button
                            type="button"
                            role="tab"
                            aria-selected={migrateSource === "browser"}
                            className={`seg-btn ${migrateSource === "browser" ? "active" : ""}`}
                            onClick={() => setMigrateSource("browser")}
                          >
                            MetaMask / Browser
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={migrateSource === "eoa"}
                            className={`seg-btn ${migrateSource === "eoa" ? "active" : ""}`}
                            onClick={() => setMigrateSource("eoa")}
                          >
                            EOA Private Key
                          </button>
                        </div>

                        {migrateSource === "browser" ? (
                          <>
                            <button
                              type="button"
                              className="btn"
                              style={{ height: 36, fontSize: "0.74rem" }}
                              onClick={() => void handleConnectInjectedForMigration()}
                              disabled={busy}
                            >
                              {injectedAddr
                                ? `Connected: ${shortAddr(injectedAddr)} · ${formatBalanceDisplay(
                                    Number(formatEther(injectedBalWei))
                                  )} QMS`
                                : "Connect Browser Wallet (QMS 19480)"}
                            </button>
                          </>
                        ) : (
                          <>
                            <div className="inline-input-row">
                              <div className="secret-field" style={{ height: 36, padding: "0 6px 0 10px" }}>
                                <input
                                  type={showMigrateKey ? "text" : "password"}
                                  className="secret-input mono"
                                  style={{ fontSize: "0.74rem" }}
                                  value={migrateEoaKey}
                                  onChange={(e) => setMigrateEoaKey(e.target.value)}
                                  placeholder="Paste old EOA private key"
                                  autoComplete="off"
                                  spellCheck={false}
                                />
                                <button
                                  type="button"
                                  className="eye-btn"
                                  onClick={() => setShowMigrateKey((s) => !s)}
                                  aria-label={showMigrateKey ? "Hide key" : "Show key"}
                                >
                                  {showMigrateKey ? <EyeOff size={14} /> : <Eye size={14} />}
                                </button>
                              </div>
                              <button
                                type="button"
                                className="btn btn-sm"
                                style={{ height: 36 }}
                                onClick={() => void handleCheckEoaForMigration()}
                                disabled={busy}
                              >
                                Scan
                              </button>
                            </div>
                            {migrateEoaAddr && (
                              <div className="row">
                                <span className="label mono">{shortAddr(migrateEoaAddr)}</span>
                                <span className="value mono">
                                  {formatBalanceDisplay(Number(formatEther(migrateEoaBalWei)))} QMS
                                </span>
                              </div>
                            )}
                          </>
                        )}

                        <label className="checkbox-row">
                          <input
                            type="checkbox"
                            checked={keepGasReserve}
                            onChange={(e) => setKeepGasReserve(e.target.checked)}
                          />
                          <span>Keep 0.002 QMS on old wallet for future gas</span>
                        </label>

                        <button
                          type="button"
                          className="btn btn-primary"
                          style={{ height: 38, fontSize: "0.75rem" }}
                          onClick={() => void handleExecuteMigration()}
                          disabled={
                            busy ||
                            isKeyRevoked ||
                            !vaultAddress ||
                            (migrateSource === "browser"
                              ? !injectedAddr || injectedBalWei === 0n
                              : !migrateEoaKey.trim())
                          }
                        >
                          <ArrowRight size={14} />
                          Migrate MAX to QUO PQ Vault
                        </button>

                        {lastMigrateTx && (
                          <div className="row">
                            <span className="label">Migration Proof</span>
                            <a
                              className="proof-link mono"
                              href={`${SCAN_URL}/tx/${lastMigrateTx}`}
                              target="_blank"
                              rel="noreferrer"
                            >
                              {shortAddr(lastMigrateTx)}
                              <ExternalLink size={11} />
                            </a>
                          </div>
                        )}
                      </div>
                    </details>
                    <details className="vault-accordion" name="vault-tools">
                      <summary>
                        <span className="layer-title">
                          <Shield size={13} color="var(--red)" />
                          Limits, Gas Payer &amp; QMSScan Proof
                        </span>
                        <ChevronDown size={13} />
                      </summary>
                      <div className="vault-accordion-body">
                        <div className="field">
                          <div className="field-head">
                            <label htmlFor="spend-limit" className="field-label">
                              Daily ECDSA Limit
                            </label>
                            <span className="label mono">0 QMS = PQ Only</span>
                          </div>
                          <input
                            id="spend-limit"
                            type="number"
                            inputMode="decimal"
                            min="0"
                            step="0.05"
                            className="input mono"
                            value={activeWallet.ecdsaLimit}
                            onChange={(e) =>
                              updateActiveWallet((prev) => ({
                                ...prev,
                                ecdsaLimit: e.target.value,
                              }))
                            }
                          />
                        </div>

                        <div className="row">
                          <span className="label">Wallet Mode</span>
                          <button
                            type="button"
                            className={`ref-pill ${walletMode === "sim" ? "has-value" : ""}`}
                            onClick={() =>
                              setWalletMode((m) => (m === "live" ? "sim" : "live"))
                            }
                          >
                            {walletMode === "live" ? "Live (QMS 19480)" : "Preview"}
                          </button>
                        </div>

                        <div className={`price-bar ${editingRefPrice ? "editing" : ""}`}>
                          {editingRefPrice ? (
                            <>
                              <div className="ref-editor-head">
                                <span className="label">Set USD price per 1 QMS</span>
                                <button
                                  type="button"
                                  className="ref-close"
                                  aria-label="Close"
                                  onClick={() => setEditingRefPrice(false)}
                                >
                                  ×
                                </button>
                              </div>

                              <div className="ref-editor-row">
                                <div className="ref-input-wrap">
                                  <span className="ref-prefix" aria-hidden="true">
                                    $
                                  </span>
                                  <input
                                    ref={refInputRef}
                                    type="number"
                                    inputMode="decimal"
                                    min="0"
                                    step="0.01"
                                    className="ref-input mono"
                                    value={refPriceDraft}
                                    placeholder="0.00"
                                    aria-label="USD price per 1 QMS"
                                    onChange={(e) => setRefPriceDraft(e.target.value)}
                                    onKeyDown={(e) => {
                                      if (e.key === "Enter") commitRefPrice();
                                      if (e.key === "Escape") setEditingRefPrice(false);
                                    }}
                                  />
                                </div>

                                <div className="ref-presets">
                                  {(["0.5", "1", "5"] as const).map((preset) => (
                                    <button
                                      key={preset}
                                      type="button"
                                      className={`ref-preset-btn mono ${
                                        refPriceDraft === preset ? "active" : ""
                                      }`}
                                      onClick={() => {
                                        setRefPriceDraft(preset);
                                        refInputRef.current?.focus();
                                      }}
                                    >
                                      ${preset}
                                    </button>
                                  ))}
                                </div>

                                <button
                                  type="button"
                                  className="ref-apply"
                                  onClick={commitRefPrice}
                                >
                                  Apply
                                </button>
                              </div>
                            </>
                          ) : (
                            <>
                              <span className="value mono">
                                {hasRefPrice ? `$${refPriceNum.toFixed(2)} / QMS` : "Ref Price: Not set"}
                              </span>
                              <button
                                type="button"
                                className={`ref-pill ${hasRefPrice ? "has-value" : ""}`}
                                onClick={() => {
                                  setRefPriceDraft(refUsdPrice);
                                  setEditingRefPrice(true);
                                }}
                              >
                                {hasRefPrice ? "Edit" : "Set price"}
                              </button>
                            </>
                          )}
                        </div>

                        <div className="row">
                          <span className="label">Gas Payer</span>
                          <button
                            type="button"
                            className="address-pill mono"
                            onClick={() => copyText("relayer", relayerAccount.address)}
                            title={
                              relayerBalanceWei === 0n && relayerAvailable
                                ? `Sponsored gasless relayer active. Click to copy local fallback (${relayerAccount.address}).`
                                : "Click to copy local Gas Payer address"
                            }
                          >
                            {relayerBalanceWei === 0n && relayerAvailable ? (
                              <span style={{ color: "var(--ice)" }}>Sponsored · 0 QMS</span>
                            ) : (
                              <>
                                {shortAddr(relayerAccount.address)} ·{" "}
                                {formatBalanceDisplay(liveRelayerQms)}
                              </>
                            )}
                            {copiedId === "relayer" ? (
                              <Check size={11} color="var(--red)" />
                            ) : (
                              <Copy size={11} />
                            )}
                          </button>
                        </div>

                        <div className="row">
                          <span className="label">Verified Factory</span>
                          <a
                            className="proof-link mono"
                            href={`${SCAN_URL}/address/${FACTORY_ADDRESS}`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {shortAddr(FACTORY_ADDRESS)}
                            <ExternalLink size={11} />
                          </a>
                        </div>

                        <div className="row">
                          <span className="label">Live PQ Proof</span>
                          <a
                            className="proof-link mono"
                            href={`${SCAN_URL}/tx/${LIVE_PROOF_TX}`}
                            target="_blank"
                            rel="noreferrer"
                          >
                            {shortAddr(LIVE_PROOF_TX)}
                            <ExternalLink size={11} />
                          </a>
                        </div>
                      </div>
                    </details>
                  </section>
                </div>
              )}
            </div>

            {feedback && (
              <div
                className="liquid-toast"
                role="status"
                aria-live="polite"
                onClick={() => setFeedback(null)}
                title="Click to dismiss"
              >
                <span className="status-dot" />
                <span>{feedback}</span>
              </div>
            )}
          </>
        )}
      </div>
    </main>
  );
}
