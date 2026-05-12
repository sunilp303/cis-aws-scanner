from __future__ import annotations
from dataclasses import dataclass, field
import boto3


@dataclass
class CheckResult:
    control_id: str
    title: str
    status: str          # PASS | FAIL | ERROR | NOT_APPLICABLE
    severity: str        # CRITICAL | HIGH | MEDIUM | LOW
    region: str          # "global" for IAM/S3 account-level/Account checks
    affected_resources: list[str] = field(default_factory=list)
    details: str = ""
    remediation: str = ""


def make_session(profile: str | None, region: str) -> boto3.Session:
    kwargs: dict = {"region_name": region}
    if profile:
        kwargs["profile_name"] = profile
    return boto3.Session(**kwargs)


def client(session: boto3.Session, service: str, region: str | None = None):
    if region:
        return session.client(service, region_name=region)
    return session.client(service)
