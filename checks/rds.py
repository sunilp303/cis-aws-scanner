from __future__ import annotations
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    results = []
    for region in regions:
        rds = client(session, "rds", region)
        instances = _list_instances(rds)
        clusters = _list_clusters(rds)
        results += [
            _rds2(instances, region),
            _rds3(instances, region),
            _rds5(instances, region),
            _rds13(instances, region),
            _rds15(clusters, region),
        ]
    return results


def _list_instances(rds) -> list[dict]:
    items = []
    paginator = rds.get_paginator("describe_db_instances")
    for page in paginator.paginate():
        items.extend(page["DBInstances"])
    return items


def _list_clusters(rds) -> list[dict]:
    items = []
    paginator = rds.get_paginator("describe_db_clusters")
    for page in paginator.paginate():
        items.extend(page["DBClusters"])
    return items


def _rds2(instances: list, region: str) -> CheckResult:
    """RDS instances should not be publicly accessible."""
    failing = [i["DBInstanceIdentifier"] for i in instances if i.get("PubliclyAccessible")]
    if not failing:
        return CheckResult(control_id="RDS.2",
                           title="RDS DB Instances should prohibit public access, as determined by the PubliclyAccessible configuration",
                           status="PASS", severity="HIGH", region=region,
                           details="No publicly accessible RDS instances." if instances else "No RDS instances found.")
    return CheckResult(
        control_id="RDS.2",
        title="RDS DB Instances should prohibit public access, as determined by the PubliclyAccessible configuration",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} RDS instance(s) are publicly accessible.",
        remediation=(
            "Disable public accessibility:\n"
            "aws rds modify-db-instance \\\n"
            "  --db-instance-identifier <id> \\\n"
            "  --no-publicly-accessible \\\n"
            "  --apply-immediately"
        ),
    )


def _rds3(instances: list, region: str) -> CheckResult:
    """RDS instances should have encryption at rest enabled."""
    failing = [i["DBInstanceIdentifier"] for i in instances if not i.get("StorageEncrypted")]
    if not failing:
        return CheckResult(control_id="RDS.3",
                           title="RDS DB instances should have encryption at-rest enabled",
                           status="PASS", severity="HIGH", region=region,
                           details="All RDS instances have storage encryption enabled." if instances else "No RDS instances found.")
    return CheckResult(
        control_id="RDS.3",
        title="RDS DB instances should have encryption at-rest enabled",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} RDS instance(s) do not have storage encryption enabled.",
        remediation=(
            "RDS encryption cannot be enabled on existing unencrypted instances directly.\n"
            "1. Create a snapshot: aws rds create-db-snapshot --db-instance-identifier <id> --db-snapshot-identifier <snap>\n"
            "2. Copy the snapshot with encryption:\n"
            "   aws rds copy-db-snapshot --source-db-snapshot-identifier <snap> \\\n"
            "     --target-db-snapshot-identifier <snap-encrypted> --kms-key-id <key>\n"
            "3. Restore from the encrypted snapshot.\n"
            "4. Point your application to the new instance and delete the old one."
        ),
    )


def _rds5(instances: list, region: str) -> CheckResult:
    """RDS instances should be configured with multiple Availability Zones."""
    failing = [i["DBInstanceIdentifier"] for i in instances if not i.get("MultiAZ")]
    if not failing:
        return CheckResult(control_id="RDS.5",
                           title="RDS DB instances should be configured with multiple Availability Zones",
                           status="PASS", severity="MEDIUM", region=region,
                           details="All RDS instances are multi-AZ." if instances else "No RDS instances found.")
    return CheckResult(
        control_id="RDS.5",
        title="RDS DB instances should be configured with multiple Availability Zones",
        status="FAIL", severity="MEDIUM", region=region,
        affected_resources=failing,
        details=f"{len(failing)} RDS instance(s) are not multi-AZ.",
        remediation=(
            "Enable Multi-AZ:\n"
            "aws rds modify-db-instance \\\n"
            "  --db-instance-identifier <id> \\\n"
            "  --multi-az \\\n"
            "  --apply-immediately"
        ),
    )


def _rds13(instances: list, region: str) -> CheckResult:
    """RDS auto minor version upgrades should be enabled."""
    failing = [i["DBInstanceIdentifier"] for i in instances if not i.get("AutoMinorVersionUpgrade")]
    if not failing:
        return CheckResult(control_id="RDS.13",
                           title="RDS automatic minor version upgrades should be enabled",
                           status="PASS", severity="MEDIUM", region=region,
                           details="All RDS instances have auto minor version upgrade enabled." if instances else "No RDS instances found.")
    return CheckResult(
        control_id="RDS.13",
        title="RDS automatic minor version upgrades should be enabled",
        status="FAIL", severity="MEDIUM", region=region,
        affected_resources=failing,
        details=f"{len(failing)} RDS instance(s) do not have auto minor version upgrade enabled.",
        remediation=(
            "Enable auto minor version upgrade:\n"
            "aws rds modify-db-instance \\\n"
            "  --db-instance-identifier <id> \\\n"
            "  --auto-minor-version-upgrade \\\n"
            "  --apply-immediately"
        ),
    )


def _rds15(clusters: list, region: str) -> CheckResult:
    """RDS DB clusters should be configured for multiple Availability Zones."""
    failing = [c["DBClusterIdentifier"] for c in clusters if not c.get("MultiAZ")]
    if not failing:
        return CheckResult(control_id="RDS.15",
                           title="RDS DB clusters should be configured for multiple Availability Zones",
                           status="PASS", severity="MEDIUM", region=region,
                           details="All RDS clusters are multi-AZ." if clusters else "No RDS clusters found.")
    return CheckResult(
        control_id="RDS.15",
        title="RDS DB clusters should be configured for multiple Availability Zones",
        status="FAIL", severity="MEDIUM", region=region,
        affected_resources=failing,
        details=f"{len(failing)} RDS cluster(s) are not multi-AZ.",
        remediation=(
            "Enable Multi-AZ on the cluster:\n"
            "aws rds modify-db-cluster \\\n"
            "  --db-cluster-identifier <id> \\\n"
            "  --multi-az \\\n"
            "  --apply-immediately"
        ),
    )
