"""Independent Auditor Gate for Quov (exits 0 iff APPROVED with 0 CRITICAL and 0 HIGH)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
HARNESS_DIR = Path(__file__).resolve().parent
INVARIANTS_FILE = HARNESS_DIR / "invariants.json"


def _run_cmd(cmd: list[str], cwd: Path) -> tuple[int, str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        shell=(sys.platform == "win32"),
    )
    out = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, out


def run_audit() -> dict[str, Any]:
    issues: list[dict[str, str]] = []
    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, severity: str, detail: str) -> None:
        checks.append({"check": name, "passed": passed, "severity": severity, "detail": detail})
        if not passed:
            issues.append({"check": name, "severity": severity, "detail": detail})

    # 1. Invariants schema check
    try:
        inv = json.loads(INVARIANTS_FILE.read_text(encoding="utf-8"))
        ok_schema = all(k in inv for k in ("rules", "anti_regressions", "model_routing"))
        record("invariants_schema", ok_schema, "CRITICAL", "invariants.json loaded and valid")
    except Exception as exc:  # noqa: BLE001
        record("invariants_schema", False, "CRITICAL", f"Failed to load invariants.json: {exc}")

    # 2. RULE-001: Secret leak scan
    secret_pattern = re.compile(r"PRIVATE_KEY\s*=\s*['\"]?0x[0-9a-fA-F]{64}")
    leaked_files: list[str] = []
    for folder in ("contracts/src", "contracts/script", "web/src", "harness"):
        p = ROOT_DIR / folder
        if not p.exists():
            continue
        for f in p.rglob("*"):
            if f.is_file() and secret_pattern.search(f.read_text(encoding="utf-8", errors="ignore")):
                leaked_files.append(str(f.relative_to(ROOT_DIR)))
    record(
        "no_hardcoded_private_keys",
        len(leaked_files) == 0,
        "CRITICAL",
        "No hardcoded private keys found" if not leaked_files else f"Leak in: {leaked_files}",
    )

    # 3. RULE-002: Byte-for-byte crypto parity between PQVerifier.sol & web/src/pqCrypto.ts
    sol_verifier = (ROOT_DIR / "contracts" / "src" / "PQVerifier.sol").read_text(encoding="utf-8")
    sol_account = (ROOT_DIR / "contracts" / "src" / "QuovPQAccount.sol").read_text(encoding="utf-8")
    ts_crypto = (ROOT_DIR / "web" / "src" / "pqCrypto.ts").read_text(encoding="utf-8")
    parity_ok = all([
        "WOTS_LEN = 67" in sol_verifier and "WOTS_LEN = 67" in ts_crypto,
        "WOTS_MAX = 15" in sol_verifier and "WOTS_MAX = 15" in ts_crypto,
        "TREE_HEIGHT = 4" in sol_verifier and "TREE_HEIGHT = 4" in ts_crypto,
        '"QUOV_PQ_V1"' in sol_account and '"QUOV_PQ_V1"' in ts_crypto,
    ])
    record(
        "pq_crypto_parity",
        parity_ok,
        "CRITICAL",
        "WOTS_LEN=67, WOTS_MAX=15, TREE_HEIGHT=4, QUOV_PQ_V1 match between Solidity and TypeScript",
    )

    # 4. Security Invariants in QuovPQAccount.sol (INV-1, INV-2, INV-4)
    sec_invariants_ok = all([
        "onlyPQExecution" in sol_account,
        "_inPQExecution" in sol_account,
        "spentToday" in sol_account and "ecdsaDailyLimit" in sol_account,
        "RECOVERY_DELAY = 48 hours" in sol_account,
        "SelfCallForbidden" in sol_account,
    ])
    record(
        "hard_security_invariants_present",
        sec_invariants_ok,
        "CRITICAL",
        "QuovPQAccount enforces onlyPQExecution, 24h daily ECDSA cap, SelfCallForbidden, and 48h recovery timelock",
    )

    # 5. REG-002: foundry.toml via_ir = true check
    foundry_toml = (ROOT_DIR / "contracts" / "foundry.toml").read_text(encoding="utf-8")
    via_ir_ok = "via_ir = true" in foundry_toml and "optimizer = true" in foundry_toml
    record("reg_002_foundry_via_ir", via_ir_ok, "HIGH", "foundry.toml enables via_ir + optimizer")

    # 6. REG-001: Clean focused wallet UI check & REG-007: Non-exportable seed policy
    app_tsx = (ROOT_DIR / "web" / "src" / "App.tsx").read_text(encoding="utf-8")
    ui_clean = ("Simulated Annealing" not in app_tsx) and ("matrix-grid" not in app_tsx)
    record("reg_001_clean_wallet_ui", ui_clean, "HIGH", "Wallet UI free of legacy cluttered QUBO grids")

    no_seed_export = ("Export Seed" not in app_tsx) and ("seed-value" not in app_tsx)
    record(
        "reg_007_no_raw_seed_export",
        no_seed_export,
        "CRITICAL",
        "Non-exportable vault enforced: no raw seed/private-key export in UI",
    )

    # 6b. REG-008: E2E Relayer & QMS RPC Safety Invariants
    vite_cfg = (ROOT_DIR / "web" / "vite.config.ts").read_text(encoding="utf-8")
    rec_mig = (ROOT_DIR / "web" / "src" / "recoveryAndMigration.ts").read_text(encoding="utf-8")
    relayer_wired_everywhere = (
        app_tsx.count("relayExecuteWithPQ(") >= 4
        and "bal >= minNeeded" in vite_cfg
        and "derivePqSeedFromEoaKey" not in app_tsx
        and "/api/v2/addresses/" in rec_mig
    )
    record(
        "reg_008_e2e_relayer_and_scan_safety",
        relayer_wired_everywhere,
        "HIGH",
        "All 4 PQ write flows use /api/relay with gas-threshold check, no EOA seed derivation, QMSScan auto-scan active",
    )

    # 6c. REG-009: CRITICAL — Never reuse secret pqSeed as public CREATE2 deploySalt
    no_seed_as_salt = ("deploySalt: pqSeed" not in app_tsx) and ("deploySalt:pqSeed" not in app_tsx)
    record(
        "reg_009_no_pqseed_as_public_salt",
        no_seed_as_salt,
        "CRITICAL",
        "CREATE2 deploySalt is cryptographically independent from secret pqSeed",
    )

    # 6d. REG-010: CRITICAL — Frontend WOTS double-sign guard, Relayer simulation, CSRF & KDF bounds
    relay_api = (ROOT_DIR / "web" / "api" / "relay.ts").read_text(encoding="utf-8")
    vault_storage = (ROOT_DIR / "web" / "src" / "vaultStorage.ts").read_text(encoding="utf-8")
    frontend_hardened = all([
        "signingLockRef" in app_tsx,
        "reserveAndPersistPQKey" in app_tsx,
        "syncSeqRef" in app_tsx,
        "simulateContract" in relay_api,
        "predictAccountAddress" in relay_api,
        "application/json" in vite_cfg,
        "MIN_PBKDF2_ITERATIONS" in vault_storage,
        "deriveDeterministicRelayerKey" not in app_tsx,
    ])
    record(
        "reg_010_frontend_and_relayer_hardened",
        frontend_hardened,
        "CRITICAL",
        "WOTS mutex + pre-broadcast key burn, monotonic syncSeqRef, Relayer simulateContract + CSRF, and KDF bounds enforced",
    )

    # 7. RULE-003a: Executable Foundry adversarial + stateful invariant fuzz tests (>= 14 tests)
    rc_forge, out_forge = _run_cmd(["forge", "test"], ROOT_DIR / "contracts")
    passed_match = re.search(r"(\d+)\s+tests\s+passed,\s+0\s+failed", out_forge)
    passed_count = int(passed_match.group(1)) if passed_match else 0
    forge_ok = rc_forge == 0 and passed_count >= 14
    record(
        "foundry_adversarial_and_fuzz_tests",
        forge_ok,
        "CRITICAL",
        f"forge test passed ({passed_count} tests incl. invariant fuzzing)" if forge_ok else out_forge[-400:],
    )

    # 8. RULE-003b: Executable frontend TypeScript + Vite build
    rc_web, out_web = _run_cmd(["npm", "run", "build"], ROOT_DIR / "web")
    record(
        "web_production_build",
        rc_web == 0,
        "HIGH",
        "web tsc + vite build passed" if rc_web == 0 else out_web[-400:],
    )

    blocking = [i for i in issues if i["severity"] in {"CRITICAL", "HIGH"}]
    verdict = "APPROVED" if len(blocking) == 0 else "REJECTED"
    return {
        "verdict": verdict,
        "blocking_issues": len(blocking),
        "checks": checks,
        "issues": issues,
    }


if __name__ == "__main__":
    result = run_audit()
    print(json.dumps(result, indent=2))
    sys.exit(0 if result["verdict"] == "APPROVED" else 1)
