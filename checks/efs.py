from __future__ import annotations
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    results = []
    for region in regions:
        efs = client(session, "efs", region)
        results += [_efs1(efs, region), _efs8(efs, region)]
    return results


def _list_filesystems(efs) -> list[dict]:
    filesystems = []
    marker = None
    while True:
        kwargs = {}
        if marker:
            kwargs["Marker"] = marker
        resp = efs.describe_file_systems(**kwargs)
        filesystems.extend(resp.get("FileSystems", []))
        marker = resp.get("NextMarker")
        if not marker:
            break
    return filesystems


def _efs1(efs, region: str) -> CheckResult:
    """EFS encrypted with customer-managed KMS key."""
    try:
        filesystems = _list_filesystems(efs)
    except Exception as e:
        return CheckResult(control_id="EFS.1",
                           title="Elastic File System should be configured to encrypt file data at-rest using AWS KMS",
                           status="ERROR", severity="HIGH", region=region, details=str(e))

    if not filesystems:
        return CheckResult(control_id="EFS.1",
                           title="Elastic File System should be configured to encrypt file data at-rest using AWS KMS",
                           status="NOT_APPLICABLE", severity="HIGH", region=region,
                           details="No EFS file systems found.")

    failing = [fs["FileSystemId"] for fs in filesystems if not fs.get("KmsKeyId")]
    if not failing:
        return CheckResult(control_id="EFS.1",
                           title="Elastic File System should be configured to encrypt file data at-rest using AWS KMS",
                           status="PASS", severity="HIGH", region=region,
                           details="All EFS file systems use a customer KMS key.")
    return CheckResult(
        control_id="EFS.1",
        title="Elastic File System should be configured to encrypt file data at-rest using AWS KMS",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} EFS file system(s) without a customer-managed KMS key.",
        remediation=(
            "EFS encryption cannot be changed after creation. Create a new file system with a KMS key:\n"
            "aws efs create-file-system \\\n"
            "  --encrypted \\\n"
            "  --kms-key-id <kms-key-arn>\n\n"
            "Migrate data to the new file system and delete the unencrypted one."
        ),
    )


def _efs8(efs, region: str) -> CheckResult:
    """EFS file systems must be encrypted at rest."""
    try:
        filesystems = _list_filesystems(efs)
    except Exception as e:
        return CheckResult(control_id="EFS.8",
                           title="EFS file systems should be encrypted at rest",
                           status="ERROR", severity="HIGH", region=region, details=str(e))

    if not filesystems:
        return CheckResult(control_id="EFS.8",
                           title="EFS file systems should be encrypted at rest",
                           status="NOT_APPLICABLE", severity="HIGH", region=region,
                           details="No EFS file systems found.")

    failing = [fs["FileSystemId"] for fs in filesystems if not fs.get("Encrypted")]
    if not failing:
        return CheckResult(control_id="EFS.8",
                           title="EFS file systems should be encrypted at rest",
                           status="PASS", severity="HIGH", region=region,
                           details="All EFS file systems are encrypted at rest.")
    return CheckResult(
        control_id="EFS.8",
        title="EFS file systems should be encrypted at rest",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} EFS file system(s) are not encrypted at rest.",
        remediation=(
            "EFS encryption at rest cannot be enabled after creation. Create a new encrypted file system:\n"
            "aws efs create-file-system --encrypted\n\n"
            "Migrate data from the unencrypted file system and delete it."
        ),
    )
