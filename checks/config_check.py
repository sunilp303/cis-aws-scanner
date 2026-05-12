from __future__ import annotations
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    results = []
    for region in regions:
        results.append(_config1(session, region))
    return results


def _config1(session: boto3.Session, region: str) -> CheckResult:
    c = client(session, "config", region)
    try:
        recorders = c.describe_configuration_recorder_status()["ConfigurationRecordersStatus"]
        recorders_cfg = c.describe_configuration_recorders()["ConfigurationRecorders"]
    except Exception as e:
        return CheckResult(
            control_id="Config.1",
            title="AWS Config should be enabled and use the service-linked role for resource recording",
            status="ERROR",
            severity="MEDIUM",
            region=region,
            details=str(e),
        )

    if not recorders:
        return CheckResult(
            control_id="Config.1",
            title="AWS Config should be enabled and use the service-linked role for resource recording",
            status="FAIL",
            severity="MEDIUM",
            region=region,
            affected_resources=[f"arn:aws:config:{region}::::recorder"],
            details="No AWS Config recorder found in this region.",
            remediation=(
                "Enable AWS Config:\n"
                "aws configservice put-configuration-recorder \\\n"
                "  --configuration-recorder name=default,roleARN=arn:aws:iam::<account-id>:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig \\\n"
                "  --recording-group allSupported=true,includeGlobalResourceTypes=true\n\n"
                "aws configservice put-delivery-channel \\\n"
                "  --delivery-channel name=default,s3BucketName=<bucket>\n\n"
                "aws configservice start-configuration-recorder --configuration-recorder-name default"
            ),
        )

    failing = []
    for status in recorders:
        if not status.get("recording"):
            failing.append(status["name"])

    # Check that service-linked role is used
    svc_link_role = "AWSServiceRoleForConfig"
    for cfg in recorders_cfg:
        role_arn = cfg.get("roleARN", "")
        if svc_link_role not in role_arn:
            failing.append(f"{cfg['name']} (non-service-linked role)")

    if not failing:
        return CheckResult(
            control_id="Config.1",
            title="AWS Config should be enabled and use the service-linked role for resource recording",
            status="PASS",
            severity="MEDIUM",
            region=region,
            details="AWS Config is recording and uses the service-linked role.",
        )
    return CheckResult(
        control_id="Config.1",
        title="AWS Config should be enabled and use the service-linked role for resource recording",
        status="FAIL",
        severity="MEDIUM",
        region=region,
        affected_resources=failing,
        details=f"Config recorder issue(s): {', '.join(failing)}",
        remediation=(
            "Start the recorder and ensure it uses the service-linked role:\n"
            "aws configservice start-configuration-recorder --configuration-recorder-name default\n\n"
            "aws configservice put-configuration-recorder \\\n"
            "  --configuration-recorder name=default,roleARN=arn:aws:iam::<account-id>:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
        ),
    )
