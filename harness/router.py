"""Deterministic Tiered Model & Role Routing Policy for Quov Agent Harness."""

from typing import Literal

Complexity = Literal["trivial", "simple", "heavy"]

ROUTING_TABLE = {
    "trivial": "tier-1-fast",
    "simple": "tier-2-balanced",
    "heavy": "tier-3-reasoning",
}

HEAVY_TASKS = {
    "architecture",
    "cryptography",
    "smart_contract",
    "security_audit",
    "ui_ux_design",
    "wallet_ui",
    "debugging",
    "refactor",
    "incident_recovery",
}

UI_UX_TASKS = {
    "ui_ux_design",
    "wallet_ui",
    "frontend_redesign",
    "motion_polish",
    "design_system",
}

TRIVIAL_TASKS = {
    "status",
    "telemetry",
    "rpc_check",
    "balance_lookup",
    "log_read",
}


def route_model(task_type: str, complexity: Complexity | None = None) -> str:
    """Return the configured model tier for a given task type or explicit complexity."""
    if complexity in ROUTING_TABLE:
        return ROUTING_TABLE[complexity]

    normalized = task_type.strip().lower()
    if normalized in HEAVY_TASKS or normalized in UI_UX_TASKS:
        return ROUTING_TABLE["heavy"]
    if normalized in TRIVIAL_TASKS:
        return ROUTING_TABLE["trivial"]
    return ROUTING_TABLE["simple"]


def route_role(task_type: str) -> dict[str, str]:
    """Automatically assign specialist role + model tier (RULE-004: UI/UX tasks -> UI/UX Designer)."""
    normalized = task_type.strip().lower()
    if normalized in UI_UX_TASKS:
        return {"role": "UI/UX Designer", "model": ROUTING_TABLE["heavy"]}
    if normalized in {"security_audit", "cryptography"}:
        return {"role": "Independent Red-Team Auditor", "model": ROUTING_TABLE["heavy"]}
    if normalized in TRIVIAL_TASKS:
        return {"role": "Observer", "model": ROUTING_TABLE["trivial"]}
    return {"role": "Implementer", "model": route_model(normalized)}


if __name__ == "__main__":
    for sample in ("rpc_check", "wallet_ui", "smart_contract", "security_audit"):
        print(f"{sample:16s} -> {route_role(sample)}")
