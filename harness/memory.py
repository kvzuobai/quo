"""Persistent Anti-Regression Memory & Action Circuit Breaker for Quov Harness."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

HARNESS_DIR = Path(__file__).resolve().parent
STATE_DIR = HARNESS_DIR / "state"
LESSONS_FILE = STATE_DIR / "lessons.jsonl"
CYCLES_FILE = STATE_DIR / "cycles.jsonl"
BREAKER_FILE = STATE_DIR / "circuit_breaker.json"


def _ensure_state_dir() -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)


def append_lesson(
    lesson_id: str,
    category: str,
    root_cause: str,
    fix_applied: str,
    regression_guard: str,
) -> None:
    _ensure_state_dir()
    record = {
        "ts": int(time.time()),
        "id": lesson_id,
        "category": category,
        "root_cause": root_cause,
        "fix_applied": fix_applied,
        "regression_guard": regression_guard,
    }
    with LESSONS_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, ensure_ascii=False) + "\n")


def record_cycle(cycle: dict[str, Any]) -> None:
    _ensure_state_dir()
    entry = {"ts": int(time.time()), **cycle}
    with CYCLES_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            rows.append(json.loads(line))
    return rows


class CircuitBreaker:
    """Prevents repeated failing remediations from burning tokens, gas, or quota."""

    def __init__(self, max_consecutive_fails: int = 2, cooldown_seconds: int = 1800) -> None:
        self.max_consecutive_fails = max_consecutive_fails
        self.cooldown_seconds = cooldown_seconds
        _ensure_state_dir()
        self._state: dict[str, dict[str, Any]] = self._load()

    def _load(self) -> dict[str, dict[str, Any]]:
        if not BREAKER_FILE.exists():
            return {}
        return json.loads(BREAKER_FILE.read_text(encoding="utf-8"))

    def _save(self) -> None:
        BREAKER_FILE.write_text(json.dumps(self._state, indent=2), encoding="utf-8")

    def is_tripped(self, fingerprint: str) -> bool:
        rec = self._state.get(fingerprint)
        if not rec:
            return False
        if rec.get("fails", 0) < self.max_consecutive_fails:
            return False
        elapsed = time.time() - rec.get("last_fail_ts", 0)
        return elapsed < self.cooldown_seconds

    def record_failure(self, fingerprint: str, reason: str) -> bool:
        rec = self._state.get(fingerprint, {"fails": 0})
        rec["fails"] = rec.get("fails", 0) + 1
        rec["last_fail_ts"] = time.time()
        rec["last_reason"] = reason
        self._state[fingerprint] = rec
        self._save()
        return rec["fails"] >= self.max_consecutive_fails

    def record_success(self, fingerprint: str) -> None:
        if fingerprint in self._state:
            del self._state[fingerprint]
            self._save()
