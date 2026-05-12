from __future__ import annotations
import csv
import os
from checks.base import CheckResult

COLUMNS = [
    "control_id", "title", "severity", "status",
    "region", "affected_resource", "details", "remediation",
]


def write(results: list[CheckResult], output_dir: str) -> str:
    path = os.path.join(output_dir, "report.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=COLUMNS)
        writer.writeheader()
        for r in results:
            if r.affected_resources:
                for resource in r.affected_resources:
                    writer.writerow(_row(r, resource))
            else:
                writer.writerow(_row(r, ""))
    return path


def _row(r: CheckResult, resource: str) -> dict:
    return {
        "control_id": r.control_id,
        "title": r.title,
        "severity": r.severity,
        "status": r.status,
        "region": r.region,
        "affected_resource": resource,
        "details": r.details,
        "remediation": r.remediation,
    }
