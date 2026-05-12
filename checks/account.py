from __future__ import annotations
import boto3
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    return [_account_1(session)]


def _account_1(session: boto3.Session) -> CheckResult:
    c = client(session, "account", "us-east-1")
    try:
        resp = c.get_alternate_contact(AlternateContactType="SECURITY")
        contact = resp.get("AlternateContact", {})
        if contact.get("EmailAddress"):
            return CheckResult(
                control_id="Account.1",
                title="Security contact information should be provided for an AWS account",
                status="PASS",
                severity="MEDIUM",
                region="global",
                details="Security contact is configured.",
            )
        return _fail_account_1()
    except c.exceptions.ResourceNotFoundException:
        return _fail_account_1()
    except Exception as e:
        return CheckResult(
            control_id="Account.1",
            title="Security contact information should be provided for an AWS account",
            status="ERROR",
            severity="MEDIUM",
            region="global",
            details=str(e),
        )


def _fail_account_1() -> CheckResult:
    return CheckResult(
        control_id="Account.1",
        title="Security contact information should be provided for an AWS account",
        status="FAIL",
        severity="MEDIUM",
        region="global",
        affected_resources=["aws::::account"],
        details="No security contact is configured for this account.",
        remediation=(
            "Configure a security contact via the AWS Console (Account Settings > "
            "Alternate contacts > Security) or via CLI:\n"
            "aws account put-alternate-contact \\\n"
            "  --alternate-contact-type SECURITY \\\n"
            "  --name 'Security Team' \\\n"
            "  --email security@example.com \\\n"
            "  --phone-number '+1-555-0100' \\\n"
            "  --title 'Security Contact'"
        ),
    )
