from __future__ import annotations
import boto3
from .base import CheckResult, client

# Ports considered remote administration ports for EC2.53 / EC2.54
ADMIN_PORTS = {22, 3389, 5900, 5985, 5986, 2375, 2376}


def run(session: boto3.Session, regions: list[str]) -> list[CheckResult]:
    results = []
    for region in regions:
        ec2 = client(session, "ec2", region)
        results += [
            _ec2_2(ec2, region),
            _ec2_6(ec2, region),
            _ec2_7(ec2, region),
            _ec2_8(ec2, region),
            _ec2_21(ec2, region),
            _ec2_53(ec2, region),
            _ec2_54(ec2, region),
        ]
    return results


def _ec2_2(ec2, region: str) -> CheckResult:
    """Default security groups should not allow any inbound or outbound traffic."""
    try:
        paginator = ec2.get_paginator("describe_security_groups")
        failing = []
        for page in paginator.paginate(Filters=[{"Name": "group-name", "Values": ["default"]}]):
            for sg in page["SecurityGroups"]:
                if sg.get("IpPermissions") or sg.get("IpPermissionsEgress"):
                    failing.append(sg["GroupId"])
    except Exception as e:
        return CheckResult(control_id="EC2.2", title="VPC default security groups should not allow inbound or outbound traffic",
                           status="ERROR", severity="HIGH", region=region, details=str(e))

    if not failing:
        return CheckResult(control_id="EC2.2", title="VPC default security groups should not allow inbound or outbound traffic",
                           status="PASS", severity="HIGH", region=region, details="All default SGs have no rules.")
    return CheckResult(
        control_id="EC2.2",
        title="VPC default security groups should not allow inbound or outbound traffic",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} default SG(s) have inbound or outbound rules.",
        remediation=(
            "Remove all rules from the default security group:\n"
            "aws ec2 revoke-security-group-ingress --group-id <sg-id> --ip-permissions file://ingress.json\n"
            "aws ec2 revoke-security-group-egress  --group-id <sg-id> --ip-permissions file://egress.json\n\n"
            "Use custom security groups for all resources instead of the default."
        ),
    )


def _ec2_6(ec2, region: str) -> CheckResult:
    """VPC flow logging should be enabled in all VPCs."""
    try:
        vpcs = [v["VpcId"] for page in ec2.get_paginator("describe_vpcs").paginate() for v in page["Vpcs"]]
        logged_vpcs: set[str] = set()
        for page in ec2.get_paginator("describe_flow_logs").paginate(
            Filters=[{"Name": "resource-type", "Values": ["VPC"]}]
        ):
            for fl in page["FlowLogs"]:
                if fl.get("FlowLogStatus") == "ACTIVE":
                    logged_vpcs.add(fl["ResourceId"])
        failing = [v for v in vpcs if v not in logged_vpcs]
    except Exception as e:
        return CheckResult(control_id="EC2.6", title="VPC flow logging should be enabled in all VPCs",
                           status="ERROR", severity="MEDIUM", region=region, details=str(e))

    if not failing:
        return CheckResult(control_id="EC2.6", title="VPC flow logging should be enabled in all VPCs",
                           status="PASS", severity="MEDIUM", region=region, details="All VPCs have flow logs enabled.")
    return CheckResult(
        control_id="EC2.6",
        title="VPC flow logging should be enabled in all VPCs",
        status="FAIL", severity="MEDIUM", region=region,
        affected_resources=failing,
        details=f"{len(failing)} VPC(s) without active flow logs.",
        remediation=(
            "Enable flow logs for each failing VPC:\n"
            "aws ec2 create-flow-logs \\\n"
            "  --resource-type VPC \\\n"
            "  --resource-ids <vpc-id> \\\n"
            "  --traffic-type ALL \\\n"
            "  --log-destination-type cloud-watch-logs \\\n"
            "  --log-group-name /aws/vpc/flowlogs \\\n"
            "  --deliver-logs-permission-arn arn:aws:iam::<account-id>:role/flowlogsRole"
        ),
    )


def _ec2_7(ec2, region: str) -> CheckResult:
    """EBS default encryption should be enabled."""
    try:
        resp = ec2.get_ebs_encryption_by_default()
        enabled = resp["EbsEncryptionByDefault"]
    except Exception as e:
        return CheckResult(control_id="EC2.7", title="EBS default encryption should be enabled",
                           status="ERROR", severity="MEDIUM", region=region, details=str(e))

    if enabled:
        return CheckResult(control_id="EC2.7", title="EBS default encryption should be enabled",
                           status="PASS", severity="MEDIUM", region=region, details="EBS default encryption is enabled.")
    return CheckResult(
        control_id="EC2.7",
        title="EBS default encryption should be enabled",
        status="FAIL", severity="MEDIUM", region=region,
        affected_resources=[f"arn:aws:ec2:{region}:::ebs-default-encryption"],
        details="EBS default encryption is not enabled in this region.",
        remediation=(
            "Enable EBS default encryption:\n"
            f"aws ec2 enable-ebs-encryption-by-default --region {region}"
        ),
    )


def _ec2_8(ec2, region: str) -> CheckResult:
    """EC2 instances should use IMDSv2."""
    try:
        failing = []
        for page in ec2.get_paginator("describe_instances").paginate():
            for res in page["Reservations"]:
                for inst in res["Instances"]:
                    if inst.get("State", {}).get("Name") not in ("running", "stopped"):
                        continue
                    opts = inst.get("MetadataOptions", {})
                    if opts.get("HttpTokens") != "required":
                        failing.append(inst["InstanceId"])
    except Exception as e:
        return CheckResult(control_id="EC2.8", title="EC2 instances should use IMDSv2",
                           status="ERROR", severity="HIGH", region=region, details=str(e))

    if not failing:
        return CheckResult(control_id="EC2.8", title="EC2 instances should use IMDSv2",
                           status="PASS", severity="HIGH", region=region, details="All instances use IMDSv2.")
    return CheckResult(
        control_id="EC2.8",
        title="EC2 instances should use IMDSv2",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} instance(s) do not enforce IMDSv2.",
        remediation=(
            "Enforce IMDSv2 on each failing instance:\n"
            "aws ec2 modify-instance-metadata-options \\\n"
            "  --instance-id <instance-id> \\\n"
            "  --http-tokens required \\\n"
            "  --http-endpoint enabled"
        ),
    )


def _ec2_21(ec2, region: str) -> CheckResult:
    """Network ACLs should not allow ingress from 0.0.0.0/0 to port 22 or 3389."""
    TARGET_PORTS = {22, 3389}
    try:
        failing = []
        for page in ec2.get_paginator("describe_network_acls").paginate():
            for nacl in page["NetworkAcls"]:
                for entry in nacl.get("Entries", []):
                    if entry.get("Egress"):
                        continue
                    if entry.get("RuleAction") != "allow":
                        continue
                    cidr = entry.get("CidrBlock", "")
                    ipv6_cidr = entry.get("Ipv6CidrBlock", "")
                    if cidr not in ("0.0.0.0/0",) and ipv6_cidr not in ("::/0",):
                        continue
                    port_range = entry.get("PortRange", {})
                    low = port_range.get("From", 0)
                    high = port_range.get("To", 65535)
                    if any(low <= p <= high for p in TARGET_PORTS):
                        failing.append(nacl["NetworkAclId"])
                        break
    except Exception as e:
        return CheckResult(control_id="EC2.21",
                           title="Network ACLs should not allow ingress from 0.0.0.0/0 to port 22 or port 3389",
                           status="ERROR", severity="HIGH", region=region, details=str(e))

    failing = list(set(failing))
    if not failing:
        return CheckResult(control_id="EC2.21",
                           title="Network ACLs should not allow ingress from 0.0.0.0/0 to port 22 or port 3389",
                           status="PASS", severity="HIGH", region=region,
                           details="No NACLs allow unrestricted access to SSH or RDP.")
    return CheckResult(
        control_id="EC2.21",
        title="Network ACLs should not allow ingress from 0.0.0.0/0 to port 22 or port 3389",
        status="FAIL", severity="HIGH", region=region,
        affected_resources=failing,
        details=f"{len(failing)} NACL(s) allow ingress from 0.0.0.0/0 to port 22 or 3389.",
        remediation=(
            "Remove or restrict NACL rules allowing SSH/RDP from 0.0.0.0/0:\n"
            "aws ec2 delete-network-acl-entry \\\n"
            "  --network-acl-id <nacl-id> \\\n"
            "  --rule-number <rule-number> \\\n"
            "  --ingress\n\n"
            "Replace with rules that restrict access to specific CIDR ranges."
        ),
    )


def _ec2_53(ec2, region: str) -> CheckResult:
    """No SG allows 0.0.0.0/0 ingress to remote admin ports."""
    return _admin_port_check(ec2, region, ipv6=False)


def _ec2_54(ec2, region: str) -> CheckResult:
    """No SG allows ::/0 ingress to remote admin ports."""
    return _admin_port_check(ec2, region, ipv6=True)


def _admin_port_check(ec2, region: str, ipv6: bool) -> CheckResult:
    ctrl = "EC2.54" if ipv6 else "EC2.53"
    cidr_key = "Ipv6Ranges" if ipv6 else "IpRanges"
    cidr_field = "CidrIpv6" if ipv6 else "CidrIp"
    open_cidr = "::/0" if ipv6 else "0.0.0.0/0"
    title_suffix = "::/0" if ipv6 else "0.0.0.0/0"
    title = f"EC2 security groups should not allow ingress from {title_suffix} to remote server administration ports"

    try:
        failing = []
        for page in ec2.get_paginator("describe_security_groups").paginate():
            for sg in page["SecurityGroups"]:
                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort", 0)
                    to_port = perm.get("ToPort", 65535)
                    # -1 means all traffic
                    if from_port == -1:
                        from_port, to_port = 0, 65535
                    if not any(from_port <= p <= to_port for p in ADMIN_PORTS):
                        continue
                    ranges = perm.get(cidr_key, [])
                    if any(r.get(cidr_field) == open_cidr for r in ranges):
                        failing.append(sg["GroupId"])
                        break
    except Exception as e:
        return CheckResult(control_id=ctrl, title=title, status="ERROR",
                           severity="CRITICAL", region=region, details=str(e))

    failing = list(set(failing))
    if not failing:
        return CheckResult(control_id=ctrl, title=title, status="PASS",
                           severity="CRITICAL", region=region,
                           details=f"No SGs allow unrestricted {open_cidr} ingress to admin ports.")
    return CheckResult(
        control_id=ctrl, title=title, status="FAIL", severity="CRITICAL", region=region,
        affected_resources=failing,
        details=f"{len(failing)} SG(s) allow {open_cidr} ingress to admin ports ({sorted(ADMIN_PORTS)}).",
        remediation=(
            f"Remove the permissive rule from each failing security group:\n"
            f"aws ec2 revoke-security-group-ingress \\\n"
            f"  --group-id <sg-id> \\\n"
            f"  --protocol tcp \\\n"
            f"  --port <port> \\\n"
            f"  --cidr {open_cidr}\n\n"
            "Replace with rules that restrict access to specific known IP ranges."
        ),
    )
