from __future__ import annotations
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    results = []
    for region in regions:
        results.append(_kms4(session, region))
    return results


def _kms4(session: boto3.Session, region: str) -> CheckResult:
    """Key rotation should be enabled for all customer-managed CMKs."""
    kms = client(session, "kms", region)
    try:
        paginator = kms.get_paginator("list_keys")
        failing = []
        for page in paginator.paginate():
            for key in page["Keys"]:
                key_id = key["KeyId"]
                try:
                    meta = kms.describe_key(KeyId=key_id)["KeyMetadata"]
                except Exception:
                    continue
                # Skip AWS-managed keys and asymmetric keys
                if meta.get("KeyManager") == "AWS":
                    continue
                if meta.get("KeyState") not in ("Enabled",):
                    continue
                if meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT":
                    continue
                try:
                    rotation = kms.get_key_rotation_status(KeyId=key_id)
                    if not rotation.get("KeyRotationEnabled"):
                        failing.append(key_id)
                except Exception:
                    failing.append(key_id)
    except Exception as e:
        return CheckResult(control_id="KMS.4", title="AWS KMS key rotation should be enabled",
                           status="ERROR", severity="MEDIUM", region=region, details=str(e))

    if not failing:
        return CheckResult(control_id="KMS.4", title="AWS KMS key rotation should be enabled",
                           status="PASS", severity="MEDIUM", region=region,
                           details="All enabled customer-managed symmetric CMKs have rotation enabled.")
    return CheckResult(
        control_id="KMS.4", title="AWS KMS key rotation should be enabled",
        status="FAIL", severity="MEDIUM", region=region,
        affected_resources=failing,
        details=f"{len(failing)} CMK(s) do not have rotation enabled.",
        remediation=(
            "Enable annual key rotation for each failing CMK:\n"
            "aws kms enable-key-rotation --key-id <key-id>\n\n"
            "Or configure a custom rotation period (90-2560 days):\n"
            "aws kms enable-key-rotation --key-id <key-id> --rotation-period-in-days 365"
        ),
    )
