from __future__ import annotations
import json
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    s3 = client(session, "s3")
    sts = client(session, "sts")
    account_id = sts.get_caller_identity()["Account"]
    s3control = client(session, "s3control", "us-east-1")

    try:
        buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
    except Exception as e:
        error = CheckResult(control_id="S3.*", title="S3 checks",
                            status="ERROR", severity="HIGH", region="global", details=str(e))
        return [error]

    # CloudTrail client to check data events (S3.22, S3.23)
    ct = client(session, "cloudtrail", "us-east-1")
    try:
        trails = ct.describe_trails(includeShadowTrails=False)["trailList"]
    except Exception:
        trails = []

    return [
        _s3_1(s3control, account_id),
        _s3_5(s3, buckets),
        _s3_8(s3, buckets),
        _s3_20(s3, buckets),
        _s3_22(ct, trails),
        _s3_23(ct, trails),
    ]


def _s3_1(s3control, account_id: str) -> CheckResult:
    """Account-level S3 Block Public Access — all 4 flags must be True."""
    try:
        config = s3control.get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
        flags = {
            "BlockPublicAcls": config.get("BlockPublicAcls", False),
            "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
            "BlockPublicPolicy": config.get("BlockPublicPolicy", False),
            "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
        }
        failing_flags = [k for k, v in flags.items() if not v]
    except s3control.exceptions.NoSuchPublicAccessBlockConfiguration:
        failing_flags = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
    except Exception as e:
        return CheckResult(control_id="S3.1",
                           title="S3 general purpose buckets should have block public access settings enabled",
                           status="ERROR", severity="HIGH", region="global", details=str(e))

    if not failing_flags:
        return CheckResult(control_id="S3.1",
                           title="S3 general purpose buckets should have block public access settings enabled",
                           status="PASS", severity="HIGH", region="global",
                           details="All account-level S3 Block Public Access flags are enabled.")
    return CheckResult(
        control_id="S3.1",
        title="S3 general purpose buckets should have block public access settings enabled",
        status="FAIL", severity="HIGH", region="global",
        affected_resources=[f"arn:aws:s3:::account/{account_id}"],
        details=f"Account-level Block Public Access missing flags: {', '.join(failing_flags)}",
        remediation=(
            "Enable all account-level Block Public Access settings:\n"
            f"aws s3control put-public-access-block \\\n"
            f"  --account-id {account_id} \\\n"
            f"  --public-access-block-configuration "
            f"BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
        ),
    )


def _s3_5(s3, buckets: list[str]) -> CheckResult:
    """All buckets must require SSL (deny HTTP)."""
    failing = []
    for bucket in buckets:
        try:
            policy_str = s3.get_bucket_policy(Bucket=bucket)["Policy"]
            policy = json.loads(policy_str)
            if not _has_ssl_deny(policy):
                failing.append(bucket)
        except s3.exceptions.from_code("NoSuchBucketPolicy"):
            failing.append(bucket)
        except Exception:
            failing.append(bucket)

    if not failing:
        return CheckResult(control_id="S3.5",
                           title="S3 general purpose buckets should require requests to use SSL",
                           status="PASS", severity="MEDIUM", region="global",
                           details="All buckets have a policy requiring SSL.")
    return CheckResult(
        control_id="S3.5",
        title="S3 general purpose buckets should require requests to use SSL",
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=failing,
        details=f"{len(failing)} bucket(s) do not enforce SSL.",
        remediation=(
            "Add a bucket policy to deny non-SSL requests:\n"
            'aws s3api put-bucket-policy --bucket <bucket> --policy \'{"Version":"2012-10-17","Statement":[{"Sid":"DenyNonSSL","Effect":"Deny","Principal":"*","Action":"s3:*","Resource":["arn:aws:s3:::<bucket>","arn:aws:s3:::<bucket>/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}}]}\''
        ),
    )


def _has_ssl_deny(policy: dict) -> bool:
    for stmt in policy.get("Statement", []):
        if stmt.get("Effect") != "Deny":
            continue
        conditions = stmt.get("Condition", {})
        bool_cond = conditions.get("Bool", {})
        secure = bool_cond.get("aws:SecureTransport") or bool_cond.get("aws:securetransport")
        if secure in ("false", False):
            return True
    return False


def _s3_8(s3, buckets: list[str]) -> CheckResult:
    """Per-bucket Block Public Access — all 4 flags."""
    failing = []
    for bucket in buckets:
        try:
            config = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
            if not all([
                config.get("BlockPublicAcls"),
                config.get("IgnorePublicAcls"),
                config.get("BlockPublicPolicy"),
                config.get("RestrictPublicBuckets"),
            ]):
                failing.append(bucket)
        except Exception:
            failing.append(bucket)

    if not failing:
        return CheckResult(control_id="S3.8",
                           title="S3 general purpose buckets should block public access",
                           status="PASS", severity="HIGH", region="global",
                           details="All buckets have Block Public Access fully enabled.")
    return CheckResult(
        control_id="S3.8",
        title="S3 general purpose buckets should block public access",
        status="FAIL", severity="HIGH", region="global",
        affected_resources=failing,
        details=f"{len(failing)} bucket(s) do not have all Block Public Access flags set.",
        remediation=(
            "Enable per-bucket Block Public Access:\n"
            "aws s3api put-public-access-block \\\n"
            "  --bucket <bucket> \\\n"
            "  --public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
        ),
    )


def _s3_20(s3, buckets: list[str]) -> CheckResult:
    """MFA Delete must be enabled on all buckets."""
    failing = []
    for bucket in buckets:
        try:
            versioning = s3.get_bucket_versioning(Bucket=bucket)
            if versioning.get("MFADelete") != "Enabled":
                failing.append(bucket)
        except Exception:
            failing.append(bucket)

    if not failing:
        return CheckResult(control_id="S3.20",
                           title="S3 general purpose buckets should have MFA delete enabled",
                           status="PASS", severity="LOW", region="global",
                           details="All buckets have MFA Delete enabled.")
    return CheckResult(
        control_id="S3.20",
        title="S3 general purpose buckets should have MFA delete enabled",
        status="FAIL", severity="LOW", region="global",
        affected_resources=failing,
        details=f"{len(failing)} bucket(s) do not have MFA Delete enabled.",
        remediation=(
            "Enable MFA Delete (requires root credentials):\n"
            "aws s3api put-bucket-versioning \\\n"
            "  --bucket <bucket> \\\n"
            "  --versioning-configuration Status=Enabled,MFADelete=Enabled \\\n"
            "  --mfa 'arn:aws:iam::<account-id>:mfa/root-account-mfa-device <otp-code>'\n\n"
            "Note: This operation requires root account credentials."
        ),
    )


def _s3_22(ct, trails: list) -> CheckResult:
    """Object-level write events must be logged via CloudTrail."""
    return _s3_data_event_check(ct, trails, "Write", "S3.22",
                                "S3 general purpose buckets should log object-level write events")


def _s3_23(ct, trails: list) -> CheckResult:
    """Object-level read events must be logged via CloudTrail."""
    return _s3_data_event_check(ct, trails, "ReadOnly", "S3.23",
                                "S3 general purpose buckets should log object-level read events")


def _s3_data_event_check(ct, trails: list, rw_type: str, control_id: str, title: str) -> CheckResult:
    found = False
    for trail in trails:
        try:
            resp = ct.get_event_selectors(TrailName=trail["TrailARN"])
        except Exception:
            continue
        for sel in resp.get("EventSelectors", []):
            if sel.get("ReadWriteType") not in (rw_type, "All"):
                continue
            for resource in sel.get("DataResources", []):
                if resource.get("Type") == "AWS::S3::Object" and "arn:aws:s3" in str(resource.get("Values", [])):
                    found = True
                    break
            if found:
                break
        # Advanced event selectors
        for asel in resp.get("AdvancedEventSelectors", []):
            field_selectors = {fs["Field"]: fs.get("Equals", []) for fs in asel.get("FieldSelectors", [])}
            if "AWS::S3::Object" in field_selectors.get("resources.type", []):
                found = True
                break
        if found:
            break

    if found:
        return CheckResult(control_id=control_id, title=title,
                           status="PASS", severity="MEDIUM", region="global",
                           details=f"S3 object-level {rw_type.lower()} events are logged via CloudTrail.")
    return CheckResult(
        control_id=control_id, title=title,
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=["aws::::s3-data-events"],
        details=f"No CloudTrail trail logs S3 object-level {rw_type.lower()} events.",
        remediation=(
            f"Enable S3 data event logging ({rw_type}) on a trail:\n"
            "aws cloudtrail put-event-selectors \\\n"
            "  --trail-name <trail-name> \\\n"
            f"  --event-selectors '[{{\"ReadWriteType\":\"{rw_type}\",\"IncludeManagementEvents\":true,"
            '"DataResources":[{"Type":"AWS::S3::Object","Values":["arn:aws:s3"]}]}]\''
        ),
    )
