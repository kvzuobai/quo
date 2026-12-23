"""Diagnoser: Pure deterministic classifier mapping telemetry to findings and safe actions."""

from __future__ import annotations

from typing import Any


def diagnose(telemetry: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []

    for tool, present in telemetry.get("tools", {}).items():
        if not present:
            findings.append({
                "severity": "CRITICAL",
                "code": f"MISSING_TOOL_{tool.upper()}",
                "message": f"Required CLI tool '{tool}' is not installed on PATH.",
                "action": f"Install {tool} before building or deploying.",
            })

    for name, exists in telemetry.get("files", {}).items():
        if not exists:
            sev = "MEDIUM" if name == "web_dist" else "HIGH"
            findings.append({
                "severity": sev,
                "code": f"MISSING_FILE_{name.upper()}",
                "message": f"Expected project artifact '{name}' is missing.",
                "action": "Run build or restore missing source file.",
            })

    rpc = telemetry.get("qms_testnet_rpc", {})
    if not rpc.get("reachable"):
        findings.append({
            "severity": "MEDIUM",
            "code": "QMS_RPC_UNREACHABLE",
            "message": f"QMS Testnet RPC unreachable: {rpc.get('error')}",
            "action": "Check network/RPC status at https://status.testnet.qms.finance.",
        })
    elif rpc.get("chain_id") != 19480:
        findings.append({
            "severity": "CRITICAL",
            "code": "QMS_CHAIN_ID_MISMATCH",
            "message": f"Expected QMS Testnet chain_id 19480, got {rpc.get('chain_id')}.",
            "action": "Verify RPC endpoint configuration.",
        })

    dep = telemetry.get("deployment", {})
    if not dep.get("factory_configured"):
        findings.append({
            "severity": "INFO",
            "code": "NOT_DEPLOYED_YET",
            "message": "QuovFactory is not yet configured in web/.env.local (app runs in local preview mode).",
            "action": "Fund a testnet wallet via https://faucet.testnet.qms.finance and run DeployQuovPQ.s.sol.",
        })

    blockers = [f for f in findings if f["severity"] in {"CRITICAL", "HIGH"}]
    return {
        "healthy": len(blockers) == 0,
        "blocker_count": len(blockers),
        "findings": findings,
    }
