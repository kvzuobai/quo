"""Observer: Collects 100% live ground-truth telemetry for Quov (never fabricates state)."""

from __future__ import annotations

import json
import shutil
import urllib.request
from pathlib import Path
from typing import Any

ROOT_DIR = Path(__file__).resolve().parent.parent
RPC_URL = "https://rpc.testnet.qms.finance"


def _rpc_call(method: str, params: list[Any] | None = None, timeout: int = 6) -> dict[str, Any]:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or []}).encode()
    req = urllib.request.Request(
        RPC_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "QuovHarness/1.0"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def observe() -> dict[str, Any]:
    rpc_status: dict[str, Any] = {"reachable": False, "chain_id": None, "block_number": None, "error": None}
    try:
        cid = _rpc_call("eth_chainId")
        blk = _rpc_call("eth_blockNumber")
        rpc_status["reachable"] = True
        rpc_status["chain_id"] = int(cid["result"], 16)
        rpc_status["block_number"] = int(blk["result"], 16)
    except Exception as exc:  # noqa: BLE001
        rpc_status["error"] = str(exc)

    env_local = ROOT_DIR / "web" / ".env.local"
    factory_configured = False
    if env_local.exists():
        content = env_local.read_text(encoding="utf-8")
        for line in content.splitlines():
            if line.startswith("VITE_FACTORY_ADDRESS=") and len(line.split("=", 1)[1].strip()) == 42:
                factory_configured = True

    return {
        "tools": {
            "forge": bool(shutil.which("forge")),
            "node": bool(shutil.which("node")),
            "npm": bool(shutil.which("npm")),
            "git": bool(shutil.which("git")),
        },
        "files": {
            "pq_verifier": (ROOT_DIR / "contracts" / "src" / "PQVerifier.sol").exists(),
            "pq_account": (ROOT_DIR / "contracts" / "src" / "QuovPQAccount.sol").exists(),
            "pq_factory": (ROOT_DIR / "contracts" / "src" / "QuovFactory.sol").exists(),
            "pq_crypto_ts": (ROOT_DIR / "web" / "src" / "pqCrypto.ts").exists(),
            "web_dist": (ROOT_DIR / "web" / "dist" / "index.html").exists(),
            "application_kit": (ROOT_DIR / "docs" / "APPLICATION.md").exists(),
        },
        "deployment": {
            "env_local_exists": env_local.exists(),
            "factory_configured": factory_configured,
        },
        "qms_testnet_rpc": rpc_status,
    }


if __name__ == "__main__":
    print(json.dumps(observe(), indent=2))
