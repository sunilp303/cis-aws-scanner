from __future__ import annotations
import json
import os
from dataclasses import asdict
from datetime import datetime
from checks.base import CheckResult


def write(results: list[CheckResult], output_dir: str, metadata: dict) -> str:
    counts = _count(results)
    payload = {
        "scan_metadata": metadata,
        "summary": counts,
        "findings": [asdict(r) for r in results],
    }
    path = os.path.join(output_dir, "report.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, default=str)
    return path


def _count(results: list[CheckResult]) -> dict:
    counts: dict[str, int] = {"PASS": 0, "FAIL": 0, "ERROR": 0, "NOT_APPLICABLE": 0}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    return counts
