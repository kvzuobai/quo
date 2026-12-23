"""Quov Autonomous Agent Harness Orchestrator CLI (--audit, --once, --status)."""

from __future__ import annotations

import argparse
import json
import sys

from auditor import run_audit
from diagnoser import diagnose
from memory import CYCLES_FILE, LESSONS_FILE, read_jsonl, record_cycle
from observer import observe
from router import route_model


def main() -> int:
    parser = argparse.ArgumentParser(description="Quov Autonomous Agent Harness")
    parser.add_argument("--audit", action="store_true", help="Run Independent Auditor gate only")
    parser.add_argument("--once", action="store_true", help="Run full Observe -> Diagnose -> Audit -> Record cycle")
    parser.add_argument("--status", action="store_true", help="Show latest cycle, lessons count, and routing table")
    args = parser.parse_args()

    if args.audit:
        res = run_audit()
        print(json.dumps(res, indent=2))
        return 0 if res["verdict"] == "APPROVED" else 1

    if args.status:
        cycles = read_jsonl(CYCLES_FILE)
        lessons = read_jsonl(LESSONS_FILE)
        summary = {
            "lessons_recorded": len(lessons),
            "cycles_recorded": len(cycles),
            "latest_cycle": cycles[-1] if cycles else None,
            "model_routing": {
                "rpc_check": route_model("rpc_check"),
                "readme_edit": route_model("readme_edit"),
                "security_audit": route_model("security_audit"),
            },
        }
        print(json.dumps(summary, indent=2))
        return 0

    # Default / --once: full Observe -> Diagnose -> Audit -> Record loop
    telemetry = observe()
    diagnosis = diagnose(telemetry)
    audit = run_audit()

    cycle_report = {
        "telemetry": telemetry,
        "diagnosis": diagnosis,
        "audit_verdict": audit["verdict"],
        "blocking_issues": audit["blocking_issues"],
    }
    record_cycle(cycle_report)
    print(json.dumps(cycle_report, indent=2))
    return 0 if audit["verdict"] == "APPROVED" else 1


if __name__ == "__main__":
    sys.exit(main())
