from __future__ import annotations
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    # CloudTrail trails are queried from us-east-1 (DescribeTrails returns all trails by default)
    ct = client(session, "cloudtrail", "us-east-1")
    s3 = client(session, "s3")
    try:
        trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    except Exception as e:
        error = CheckResult(
            control_id="CloudTrail.*",
            title="CloudTrail checks",
            status="ERROR",
            severity="CRITICAL",
            region="global",
            details=str(e),
        )
        return [error]

    results = [
        _ct1(ct, trails),
        _ct2(trails),
        _ct4(trails),
        _ct7(ct, s3, trails),
    ]
    return results


def _ct1(ct, trails: list) -> CheckResult:
    """At least one multi-region trail recording read+write management events."""
    qualifying = []
    for trail in trails:
        if not trail.get("IsMultiRegionTrail"):
            continue
        try:
            sel_resp = ct.get_event_selectors(TrailName=trail["TrailARN"])
        except Exception:
            continue
        # Classic event selectors
        for sel in sel_resp.get("EventSelectors", []):
            if sel.get("ReadWriteType") in ("All", "ReadOnly") or sel.get("ReadWriteType") == "All":
                pass
            if sel.get("ReadWriteType") == "All" and sel.get("IncludeManagementEvents", False):
                qualifying.append(trail["TrailARN"])
                break
        # Advanced event selectors
        for asel in sel_resp.get("AdvancedEventSelectors", []):
            field_selectors = {fs["Field"]: fs.get("Equals", []) for fs in asel.get("FieldSelectors", [])}
            category = field_selectors.get("eventCategory", [])
            if "Management" in category:
                qualifying.append(trail["TrailARN"])
                break

    if qualifying:
        return CheckResult(
            control_id="CloudTrail.1",
            title="CloudTrail should be enabled and configured with at least one multi-Region trail that includes read and write management events",
            status="PASS",
            severity="HIGH",
            region="global",
            details=f"Qualifying trail(s): {', '.join(qualifying)}",
        )
    return CheckResult(
        control_id="CloudTrail.1",
        title="CloudTrail should be enabled and configured with at least one multi-Region trail that includes read and write management events",
        status="FAIL",
        severity="HIGH",
        region="global",
        affected_resources=["aws::::account"],
        details="No multi-region trail with read+write management events found.",
        remediation=(
            "Create a multi-region trail:\n"
            "aws cloudtrail create-trail \\\n"
            "  --name my-cis-trail \\\n"
            "  --s3-bucket-name <your-bucket> \\\n"
            "  --is-multi-region-trail\n\n"
            "aws cloudtrail put-event-selectors \\\n"
            "  --trail-name my-cis-trail \\\n"
            "  --event-selectors '[{\"ReadWriteType\":\"All\",\"IncludeManagementEvents\":true}]'\n\n"
            "aws cloudtrail start-logging --name my-cis-trail"
        ),
    )


def _ct2(trails: list) -> CheckResult:
    """All trails must have KMS encryption."""
    failing = [t["TrailARN"] for t in trails if not t.get("KMSKeyId")]
    if not trails:
        return CheckResult(
            control_id="CloudTrail.2",
            title="CloudTrail should have encryption at-rest enabled",
            status="NOT_APPLICABLE",
            severity="MEDIUM",
            region="global",
            details="No CloudTrail trails found.",
        )
    if not failing:
        return CheckResult(
            control_id="CloudTrail.2",
            title="CloudTrail should have encryption at-rest enabled",
            status="PASS",
            severity="MEDIUM",
            region="global",
            details="All trails have KMS encryption enabled.",
        )
    return CheckResult(
        control_id="CloudTrail.2",
        title="CloudTrail should have encryption at-rest enabled",
        status="FAIL",
        severity="MEDIUM",
        region="global",
        affected_resources=failing,
        details=f"{len(failing)} trail(s) do not have KMS encryption.",
        remediation=(
            "Enable KMS encryption on each failing trail:\n"
            "aws cloudtrail update-trail \\\n"
            "  --name <trail-arn> \\\n"
            "  --kms-key-id <kms-key-arn>"
        ),
    )


def _ct4(trails: list) -> CheckResult:
    """Log file validation must be enabled."""
    failing = [t["TrailARN"] for t in trails if not t.get("LogFileValidationEnabled")]
    if not trails:
        return CheckResult(
            control_id="CloudTrail.4",
            title="CloudTrail log file validation should be enabled",
            status="NOT_APPLICABLE",
            severity="LOW",
            region="global",
            details="No CloudTrail trails found.",
        )
    if not failing:
        return CheckResult(
            control_id="CloudTrail.4",
            title="CloudTrail log file validation should be enabled",
            status="PASS",
            severity="LOW",
            region="global",
            details="All trails have log file validation enabled.",
        )
    return CheckResult(
        control_id="CloudTrail.4",
        title="CloudTrail log file validation should be enabled",
        status="FAIL",
        severity="LOW",
        region="global",
        affected_resources=failing,
        details=f"{len(failing)} trail(s) do not have log file validation.",
        remediation=(
            "Enable log file validation:\n"
            "aws cloudtrail update-trail \\\n"
            "  --name <trail-arn> \\\n"
            "  --enable-log-file-validation"
        ),
    )


def _ct7(ct, s3, trails: list) -> CheckResult:
    """S3 bucket access logging must be enabled on the CloudTrail bucket."""
    failing = []
    for trail in trails:
        bucket = trail.get("S3BucketName")
        if not bucket:
            continue
        try:
            resp = s3.get_bucket_logging(Bucket=bucket)
            if not resp.get("LoggingEnabled"):
                failing.append(bucket)
        except Exception:
            failing.append(bucket)

    if not trails:
        return CheckResult(
            control_id="CloudTrail.7",
            title="Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket",
            status="NOT_APPLICABLE",
            severity="LOW",
            region="global",
            details="No CloudTrail trails found.",
        )
    if not failing:
        return CheckResult(
            control_id="CloudTrail.7",
            title="Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket",
            status="PASS",
            severity="LOW",
            region="global",
            details="All CloudTrail S3 buckets have access logging enabled.",
        )
    return CheckResult(
        control_id="CloudTrail.7",
        title="Ensure S3 bucket access logging is enabled on the CloudTrail S3 bucket",
        status="FAIL",
        severity="LOW",
        region="global",
        affected_resources=failing,
        details=f"{len(failing)} CloudTrail S3 bucket(s) do not have access logging.",
        remediation=(
            "Enable access logging on the CloudTrail S3 bucket:\n"
            "aws s3api put-bucket-logging \\\n"
            "  --bucket <trail-bucket> \\\n"
            "  --bucket-logging-status '{"
            '"LoggingEnabled":{"TargetBucket":"<logging-bucket>","TargetPrefix":"cloudtrail-logs/"}'
            "}'"
        ),
    )
