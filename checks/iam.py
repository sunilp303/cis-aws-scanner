from __future__ import annotations
import csv
import io
import time
import boto3
from datetime import datetime, timezone
from .base import CheckResult, client


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    iam = client(session, "iam")
    aa_results = []
    for region in regions:
        aa = client(session, "accessanalyzer", region)
        aa_results.append(_iam28(aa, region))

    cred_report = _get_credential_report(iam)

    return [
        _iam2(iam),
        _iam3(iam),
        _iam4(iam),
        _iam5(cred_report),
        _iam6(iam),
        _iam9(cred_report),
        _iam15(iam),
        _iam16(iam),
        _iam18(iam),
        _iam22(iam, cred_report),
        _iam26(iam),
        _iam27(iam),
    ] + aa_results


def _get_credential_report(iam) -> list[dict] | None:
    for _ in range(6):
        try:
            resp = iam.generate_credential_report()
            if resp["State"] == "COMPLETE":
                break
            time.sleep(5)
        except Exception:
            return None
    try:
        report = iam.get_credential_report()
        content = report["Content"].decode("utf-8")
        reader = csv.DictReader(io.StringIO(content))
        return list(reader)
    except Exception:
        return None


def _paginate_iam(iam, method: str, key: str, **kwargs) -> list:
    items = []
    paginator = iam.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        items.extend(page[key])
    return items


def _iam2(iam) -> CheckResult:
    """IAM users should not have policies attached directly."""
    try:
        users = _paginate_iam(iam, "list_users", "Users")
        failing = []
        for user in users:
            name = user["UserName"]
            inline = _paginate_iam(iam, "list_user_policies", "PolicyNames", UserName=name)
            attached = _paginate_iam(iam, "list_attached_user_policies", "AttachedPolicies", UserName=name)
            if inline or attached:
                failing.append(name)
    except Exception as e:
        return CheckResult(control_id="IAM.2", title="IAM users should not have IAM policies attached",
                           status="ERROR", severity="HIGH", region="global", details=str(e))

    if not failing:
        return CheckResult(control_id="IAM.2", title="IAM users should not have IAM policies attached",
                           status="PASS", severity="HIGH", region="global",
                           details="No IAM users have policies attached directly.")
    return CheckResult(
        control_id="IAM.2", title="IAM users should not have IAM policies attached",
        status="FAIL", severity="HIGH", region="global",
        affected_resources=failing,
        details=f"{len(failing)} user(s) have policies attached directly.",
        remediation=(
            "Move user policies to IAM groups or roles:\n"
            "1. Create a group with the required policies.\n"
            "2. Add the user to the group.\n"
            "3. Detach/remove direct user policies:\n"
            "   aws iam detach-user-policy --user-name <user> --policy-arn <arn>\n"
            "   aws iam delete-user-policy --user-name <user> --policy-name <name>"
        ),
    )


def _iam3(iam) -> CheckResult:
    """Access keys should be rotated every 90 days."""
    try:
        users = _paginate_iam(iam, "list_users", "Users")
        now = datetime.now(timezone.utc)
        failing = []
        for user in users:
            keys = _paginate_iam(iam, "list_access_keys", "AccessKeyMetadata", UserName=user["UserName"])
            for key in keys:
                if key["Status"] != "Active":
                    continue
                age = (now - key["CreateDate"]).days
                if age > 90:
                    failing.append(f"{user['UserName']}/{key['AccessKeyId']} ({age}d old)")
    except Exception as e:
        return CheckResult(control_id="IAM.3", title="IAM users' access keys should be rotated every 90 days or less",
                           status="ERROR", severity="MEDIUM", region="global", details=str(e))

    if not failing:
        return CheckResult(control_id="IAM.3", title="IAM users' access keys should be rotated every 90 days or less",
                           status="PASS", severity="MEDIUM", region="global",
                           details="All active access keys are within the 90-day rotation window.")
    return CheckResult(
        control_id="IAM.3", title="IAM users' access keys should be rotated every 90 days or less",
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=failing,
        details=f"{len(failing)} access key(s) are older than 90 days.",
        remediation=(
            "Rotate old access keys:\n"
            "1. Create a new key: aws iam create-access-key --user-name <user>\n"
            "2. Update applications with the new key.\n"
            "3. Deactivate the old key: aws iam update-access-key --user-name <user> --access-key-id <old-key> --status Inactive\n"
            "4. Delete after confirming: aws iam delete-access-key --user-name <user> --access-key-id <old-key>"
        ),
    )


def _iam4(iam) -> CheckResult:
    """Root user should not have access keys."""
    try:
        summary = iam.get_account_summary()["SummaryMap"]
        has_keys = summary.get("AccountAccessKeysPresent", 0) > 0
    except Exception as e:
        return CheckResult(control_id="IAM.4", title="IAM root user access key should not exist",
                           status="ERROR", severity="CRITICAL", region="global", details=str(e))

    if not has_keys:
        return CheckResult(control_id="IAM.4", title="IAM root user access key should not exist",
                           status="PASS", severity="CRITICAL", region="global",
                           details="Root user has no access keys.")
    return CheckResult(
        control_id="IAM.4", title="IAM root user access key should not exist",
        status="FAIL", severity="CRITICAL", region="global",
        affected_resources=["root"],
        details="Root user has active access keys.",
        remediation=(
            "Delete root access keys via the AWS Console:\n"
            "My Security Credentials > Access keys > Delete\n\n"
            "Root access keys cannot be deleted via the CLI — use the console."
        ),
    )


def _iam5(cred_report: list[dict] | None) -> CheckResult:
    """MFA should be enabled for all IAM users with a console password."""
    if cred_report is None:
        return CheckResult(control_id="IAM.5",
                           title="MFA should be enabled for all IAM users that have a console password",
                           status="ERROR", severity="HIGH", region="global",
                           details="Could not retrieve credential report.")

    failing = []
    for row in cred_report:
        if row.get("user") == "<root_account>":
            continue
        if row.get("password_enabled", "false").lower() != "true":
            continue
        if row.get("mfa_active", "false").lower() != "true":
            failing.append(row["user"])

    if not failing:
        return CheckResult(control_id="IAM.5",
                           title="MFA should be enabled for all IAM users that have a console password",
                           status="PASS", severity="HIGH", region="global",
                           details="All console users have MFA enabled.")
    return CheckResult(
        control_id="IAM.5",
        title="MFA should be enabled for all IAM users that have a console password",
        status="FAIL", severity="HIGH", region="global",
        affected_resources=failing,
        details=f"{len(failing)} console user(s) do not have MFA enabled.",
        remediation=(
            "Enforce MFA for each failing user via the IAM console or:\n"
            "aws iam enable-mfa-device \\\n"
            "  --user-name <user> \\\n"
            "  --serial-number <mfa-serial> \\\n"
            "  --authentication-code1 <code1> \\\n"
            "  --authentication-code2 <code2>\n\n"
            "Consider using an IAM policy to deny access when MFA is not present."
        ),
    )


def _iam6(iam) -> CheckResult:
    """Hardware MFA should be enabled for the root user."""
    try:
        devices = _paginate_iam(iam, "list_virtual_mfa_devices", "VirtualMFADevices", AssignmentStatus="Assigned")
        root_has_virtual = any(
            "root" in d.get("User", {}).get("Arn", "") for d in devices
        )
    except Exception as e:
        return CheckResult(control_id="IAM.6", title="Hardware MFA should be enabled for the root user",
                           status="ERROR", severity="CRITICAL", region="global", details=str(e))

    if root_has_virtual:
        return CheckResult(
            control_id="IAM.6", title="Hardware MFA should be enabled for the root user",
            status="FAIL", severity="CRITICAL", region="global",
            affected_resources=["root"],
            details="Root user is using a virtual MFA device instead of a hardware MFA device.",
            remediation=(
                "Register a hardware MFA (e.g., YubiKey) for the root account:\n"
                "AWS Console > My Security Credentials > Multi-factor authentication (MFA) > Assign MFA device\n"
                "Select 'Hardware TOTP token' or 'FIDO security key'."
            ),
        )
    return CheckResult(
        control_id="IAM.6", title="Hardware MFA should be enabled for the root user",
        status="PASS", severity="CRITICAL", region="global",
        details="Root user does not have a virtual MFA device assigned (hardware MFA or no MFA).",
    )


def _iam9(cred_report: list[dict] | None) -> CheckResult:
    """MFA should be enabled for the root user."""
    if cred_report is None:
        return CheckResult(control_id="IAM.9", title="MFA should be enabled for the root user",
                           status="ERROR", severity="CRITICAL", region="global",
                           details="Could not retrieve credential report.")

    for row in cred_report:
        if row.get("user") == "<root_account>":
            if row.get("mfa_active", "false").lower() == "true":
                return CheckResult(control_id="IAM.9", title="MFA should be enabled for the root user",
                                   status="PASS", severity="CRITICAL", region="global",
                                   details="Root user has MFA enabled.")
            return CheckResult(
                control_id="IAM.9", title="MFA should be enabled for the root user",
                status="FAIL", severity="CRITICAL", region="global",
                affected_resources=["root"],
                details="Root user does not have MFA enabled.",
                remediation=(
                    "Enable MFA for the root account via the AWS Console:\n"
                    "My Security Credentials > Multi-factor authentication (MFA) > Assign MFA device"
                ),
            )

    return CheckResult(control_id="IAM.9", title="MFA should be enabled for the root user",
                       status="ERROR", severity="CRITICAL", region="global",
                       details="Root account row not found in credential report.")


def _iam15(iam) -> CheckResult:
    """Password policy minimum length >= 14."""
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        min_len = policy.get("MinimumPasswordLength", 0)
    except iam.exceptions.NoSuchEntityException:
        return CheckResult(control_id="IAM.15",
                           title="Ensure IAM password policy requires minimum password length of 14 or greater",
                           status="FAIL", severity="MEDIUM", region="global",
                           affected_resources=["aws::::iam-password-policy"],
                           details="No IAM password policy is set.",
                           remediation=(
                               "aws iam update-account-password-policy \\\n"
                               "  --minimum-password-length 14 \\\n"
                               "  --require-uppercase-characters \\\n"
                               "  --require-lowercase-characters \\\n"
                               "  --require-numbers \\\n"
                               "  --require-symbols"
                           ))
    except Exception as e:
        return CheckResult(control_id="IAM.15",
                           title="Ensure IAM password policy requires minimum password length of 14 or greater",
                           status="ERROR", severity="MEDIUM", region="global", details=str(e))

    if min_len >= 14:
        return CheckResult(control_id="IAM.15",
                           title="Ensure IAM password policy requires minimum password length of 14 or greater",
                           status="PASS", severity="MEDIUM", region="global",
                           details=f"Password minimum length is {min_len}.")
    return CheckResult(
        control_id="IAM.15",
        title="Ensure IAM password policy requires minimum password length of 14 or greater",
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=["aws::::iam-password-policy"],
        details=f"Password minimum length is {min_len} (required: 14).",
        remediation=(
            "aws iam update-account-password-policy --minimum-password-length 14"
        ),
    )


def _iam16(iam) -> CheckResult:
    """Password policy prevents reuse."""
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
        reuse = policy.get("PasswordReusePrevention", 0)
    except iam.exceptions.NoSuchEntityException:
        return CheckResult(control_id="IAM.16",
                           title="Ensure IAM password policy prevents password reuse",
                           status="FAIL", severity="LOW", region="global",
                           affected_resources=["aws::::iam-password-policy"],
                           details="No IAM password policy is set.",
                           remediation="aws iam update-account-password-policy --password-reuse-prevention 24")
    except Exception as e:
        return CheckResult(control_id="IAM.16", title="Ensure IAM password policy prevents password reuse",
                           status="ERROR", severity="LOW", region="global", details=str(e))

    if reuse >= 1:
        return CheckResult(control_id="IAM.16", title="Ensure IAM password policy prevents password reuse",
                           status="PASS", severity="LOW", region="global",
                           details=f"Password reuse prevention is set to {reuse} passwords.")
    return CheckResult(
        control_id="IAM.16", title="Ensure IAM password policy prevents password reuse",
        status="FAIL", severity="LOW", region="global",
        affected_resources=["aws::::iam-password-policy"],
        details="Password reuse prevention is not configured.",
        remediation="aws iam update-account-password-policy --password-reuse-prevention 24",
    )


def _iam18(iam) -> CheckResult:
    """A support role with AWSSupportAccess policy must exist."""
    aws_support_arn = "arn:aws:iam::aws:policy/AWSSupportAccess"
    try:
        roles = _paginate_iam(iam, "list_entities_for_policy", "PolicyRoles",
                              PolicyArn=aws_support_arn, EntityFilter="Role")
        groups = _paginate_iam(iam, "list_entities_for_policy", "PolicyGroups",
                               PolicyArn=aws_support_arn, EntityFilter="Group")
        users = _paginate_iam(iam, "list_entities_for_policy", "PolicyUsers",
                              PolicyArn=aws_support_arn, EntityFilter="User")
    except Exception as e:
        return CheckResult(control_id="IAM.18",
                           title="Ensure a support role has been created to manage incidents with AWS Support",
                           status="ERROR", severity="LOW", region="global", details=str(e))

    if roles or groups or users:
        return CheckResult(control_id="IAM.18",
                           title="Ensure a support role has been created to manage incidents with AWS Support",
                           status="PASS", severity="LOW", region="global",
                           details="AWSSupportAccess policy is attached to at least one identity.")
    return CheckResult(
        control_id="IAM.18",
        title="Ensure a support role has been created to manage incidents with AWS Support",
        status="FAIL", severity="LOW", region="global",
        affected_resources=["aws::::iam-support-role"],
        details="No IAM identity has the AWSSupportAccess policy attached.",
        remediation=(
            "Create a support role:\n"
            "aws iam create-role --role-name AWSSupportRole \\\n"
            "  --assume-role-policy-document '{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::<account-id>:root\"},\"Action\":\"sts:AssumeRole\"}]}'\n\n"
            "aws iam attach-role-policy --role-name AWSSupportRole \\\n"
            "  --policy-arn arn:aws:iam::aws:policy/AWSSupportAccess"
        ),
    )


def _iam22(iam, cred_report: list[dict] | None) -> CheckResult:
    """Credentials unused >= 45 days should be removed."""
    if cred_report is None:
        return CheckResult(control_id="IAM.22",
                           title="IAM user credentials unused for 45 days should be removed",
                           status="ERROR", severity="MEDIUM", region="global",
                           details="Could not retrieve credential report.")

    now = datetime.now(timezone.utc)
    failing = []
    for row in cred_report:
        user = row.get("user", "")
        if user == "<root_account>":
            continue
        # Check password
        if row.get("password_enabled", "false").lower() == "true":
            last_used = row.get("password_last_used", "no_information")
            if last_used not in ("no_information", "N/A", "not_supported"):
                try:
                    last_dt = datetime.fromisoformat(last_used.replace("Z", "+00:00"))
                    if (now - last_dt).days > 45:
                        failing.append(f"{user} (password unused {(now - last_dt).days}d)")
                except ValueError:
                    pass
        # Check access keys
        for key_num in ("1", "2"):
            if row.get(f"access_key_{key_num}_active", "false").lower() != "true":
                continue
            last_used = row.get(f"access_key_{key_num}_last_used_date", "N/A")
            if last_used in ("N/A", "no_information", ""):
                # Key exists but never used — check creation date
                create_date = row.get(f"access_key_{key_num}_last_rotated", "N/A")
                if create_date not in ("N/A", "no_information", ""):
                    try:
                        create_dt = datetime.fromisoformat(create_date.replace("Z", "+00:00"))
                        if (now - create_dt).days > 45:
                            failing.append(f"{user}/key{key_num} (never used, created {(now - create_dt).days}d ago)")
                    except ValueError:
                        pass
            else:
                try:
                    last_dt = datetime.fromisoformat(last_used.replace("Z", "+00:00"))
                    if (now - last_dt).days > 45:
                        failing.append(f"{user}/key{key_num} (unused {(now - last_dt).days}d)")
                except ValueError:
                    pass

    if not failing:
        return CheckResult(control_id="IAM.22",
                           title="IAM user credentials unused for 45 days should be removed",
                           status="PASS", severity="MEDIUM", region="global",
                           details="No credentials unused for 45+ days.")
    return CheckResult(
        control_id="IAM.22",
        title="IAM user credentials unused for 45 days should be removed",
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=failing,
        details=f"{len(failing)} credential(s) unused for 45+ days.",
        remediation=(
            "Remove or deactivate unused credentials:\n"
            "# Deactivate password (disable console access):\n"
            "aws iam update-login-profile --user-name <user> --password-reset-required\n"
            "# Or delete console access: aws iam delete-login-profile --user-name <user>\n\n"
            "# Deactivate access key:\n"
            "aws iam update-access-key --user-name <user> --access-key-id <key-id> --status Inactive\n"
            "# Delete after confirming: aws iam delete-access-key --user-name <user> --access-key-id <key-id>"
        ),
    )


def _iam26(iam) -> CheckResult:
    """No expired SSL/TLS certificates in IAM."""
    try:
        certs = _paginate_iam(iam, "list_server_certificates", "ServerCertificateMetadataList")
        now = datetime.now(timezone.utc)
        expired = [c["ServerCertificateName"] for c in certs
                   if c.get("Expiration") and c["Expiration"] < now]
    except Exception as e:
        return CheckResult(control_id="IAM.26",
                           title="Expired SSL/TLS certificates managed in IAM should be removed",
                           status="ERROR", severity="MEDIUM", region="global", details=str(e))

    if not expired:
        return CheckResult(control_id="IAM.26",
                           title="Expired SSL/TLS certificates managed in IAM should be removed",
                           status="PASS", severity="MEDIUM", region="global",
                           details="No expired SSL/TLS certificates in IAM.")
    return CheckResult(
        control_id="IAM.26",
        title="Expired SSL/TLS certificates managed in IAM should be removed",
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=expired,
        details=f"{len(expired)} expired certificate(s) found in IAM.",
        remediation=(
            "Delete expired certificates:\n"
            "aws iam delete-server-certificate --server-certificate-name <cert-name>"
        ),
    )


def _iam27(iam) -> CheckResult:
    """No IAM identity should have AWSCloudShellFullAccess attached."""
    policy_arn = "arn:aws:iam::aws:policy/AWSCloudShellFullAccess"
    try:
        roles = _paginate_iam(iam, "list_entities_for_policy", "PolicyRoles",
                              PolicyArn=policy_arn, EntityFilter="Role")
        groups = _paginate_iam(iam, "list_entities_for_policy", "PolicyGroups",
                               PolicyArn=policy_arn, EntityFilter="Group")
        users = _paginate_iam(iam, "list_entities_for_policy", "PolicyUsers",
                              PolicyArn=policy_arn, EntityFilter="User")
        failing = (
            [f"role/{r['RoleName']}" for r in roles]
            + [f"group/{g['GroupName']}" for g in groups]
            + [f"user/{u['UserName']}" for u in users]
        )
    except Exception as e:
        return CheckResult(control_id="IAM.27",
                           title="IAM identities should not have the AWSCloudShellFullAccess policy attached",
                           status="ERROR", severity="MEDIUM", region="global", details=str(e))

    if not failing:
        return CheckResult(control_id="IAM.27",
                           title="IAM identities should not have the AWSCloudShellFullAccess policy attached",
                           status="PASS", severity="MEDIUM", region="global",
                           details="No identities have AWSCloudShellFullAccess attached.")
    return CheckResult(
        control_id="IAM.27",
        title="IAM identities should not have the AWSCloudShellFullAccess policy attached",
        status="FAIL", severity="MEDIUM", region="global",
        affected_resources=failing,
        details=f"{len(failing)} identity/identities have AWSCloudShellFullAccess.",
        remediation=(
            "Detach AWSCloudShellFullAccess and use a scoped custom policy instead:\n"
            "aws iam detach-role-policy --role-name <role> --policy-arn arn:aws:iam::aws:policy/AWSCloudShellFullAccess\n"
            "aws iam detach-user-policy --user-name <user> --policy-arn arn:aws:iam::aws:policy/AWSCloudShellFullAccess\n"
            "aws iam detach-group-policy --group-name <group> --policy-arn arn:aws:iam::aws:policy/AWSCloudShellFullAccess"
        ),
    )


def _iam28(aa, region: str) -> CheckResult:
    """IAM Access Analyzer external access analyzer should be enabled."""
    try:
        analyzers = aa.list_analyzers(type="ACCOUNT")["analyzers"]
        active = [a for a in analyzers if a.get("status") == "ACTIVE"]
    except Exception as e:
        return CheckResult(control_id="IAM.28",
                           title="IAM Access Analyzer external access analyzer should be enabled",
                           status="ERROR", severity="HIGH", region=region, details=str(e))

    if active:
        return CheckResult(control_id="IAM.28",
                           title="IAM Access Analyzer external access analyzer should be enabled",
                           status="PASS", severity="HIGH", region=region,
                           details=f"Active external analyzer found: {active[0]['name']}")
    return CheckResult(
        control_id="IAM.28",
        title="IAM Access Analyzer external access analyzer should be enabled",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=[f"arn:aws:access-analyzer:{region}::::analyzer"],
        details="No active external access analyzer found in this region.",
        remediation=(
            f"Create an Access Analyzer in {region}:\n"
            f"aws accessanalyzer create-analyzer \\\n"
            f"  --analyzer-name cis-external-analyzer \\\n"
            f"  --type ACCOUNT \\\n"
            f"  --region {region}"
        ),
    )
