# HOW TO USE — CIS AWS Benchmark Scanner

## 1. Prerequisites

- Python 3.10+
- AWS credentials configured (CLI profile, environment variables, or EC2 instance role)
- IAM permissions (see section 4)

## 2. Installation

```bash
cd cis-aws-scanner
pip install -r requirements.txt
```

## 3. Running the Scanner

### Scan a single region (quickest)
```bash
python scanner.py --regions us-east-1
```

### Scan multiple regions
```bash
python scanner.py --regions us-east-1,eu-west-1,ap-southeast-1
```

### Use a named AWS CLI profile
```bash
python scanner.py --profile my-audit-profile --regions us-east-1
```

### Specify the output directory
```bash
python scanner.py --regions us-east-1 --output-dir ./reports/2026-05-12
```

### Run only specific controls
```bash
python scanner.py --checks IAM.4,IAM.9,EC2.7,S3.1
```

### Full example
```bash
python scanner.py \
  --profile prod-readonly \
  --regions us-east-1,us-west-2,eu-west-1 \
  --output-dir ./cis-reports/may-2026
```

## 4. IAM Permissions

### Option A — AWS Managed Policies (easiest)
Attach both of these to the IAM role/user running the scanner:
- `arn:aws:iam::aws:policy/SecurityAudit`
- `arn:aws:iam::aws:policy/ReadOnlyAccess`

### Option B — Minimal Custom Policy
Create and attach this inline policy for least-privilege access:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "account:GetAlternateContact",
        "access-analyzer:ListAnalyzers",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetEventSelectors",
        "config:DescribeConfigurationRecorderStatus",
        "config:DescribeConfigurationRecorders",
        "config:DescribeDeliveryChannels",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcs",
        "ec2:DescribeFlowLogs",
        "ec2:GetEbsEncryptionByDefault",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkAcls",
        "efs:DescribeFileSystems",
        "iam:GetAccountSummary",
        "iam:GetAccountPasswordPolicy",
        "iam:GenerateCredentialReport",
        "iam:GetCredentialReport",
        "iam:ListUsers",
        "iam:ListUserPolicies",
        "iam:ListAttachedUserPolicies",
        "iam:ListAccessKeys",
        "iam:GetAccessKeyLastUsed",
        "iam:ListVirtualMFADevices",
        "iam:ListEntitiesForPolicy",
        "iam:ListServerCertificates",
        "kms:ListKeys",
        "kms:DescribeKey",
        "kms:GetKeyRotationStatus",
        "rds:DescribeDBInstances",
        "rds:DescribeDBClusters",
        "s3:ListAllMyBuckets",
        "s3:GetBucketPolicy",
        "s3:GetPublicAccessBlock",
        "s3:GetBucketVersioning",
        "s3:GetBucketLogging",
        "s3:GetBucketLocation",
        "s3control:GetPublicAccessBlock",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

## 5. Understanding the Reports

### HTML Report
Open `report.html` in any browser — no server needed, it is fully self-contained.

- **Header** — account ID, scan time, regions scanned
- **Summary cards** — total checks, pass/fail/error counts, pass rate percentage
- **Donut chart** — visual pass/fail breakdown
- **Severity panel** — count of failing checks by CRITICAL / HIGH / MEDIUM / LOW
- **Findings table** — sortable/filterable; click any row to expand details and remediation steps

### JSON Report
Machine-readable. Useful for:
- Uploading to S3 for historical tracking
- Feeding into Jira/Slack notifications via a CI pipeline
- Diffing two scans to see what changed

Structure:
```json
{
  "scan_metadata": { "account_id": "...", "timestamp": "...", "regions": [...] },
  "summary": { "PASS": 28, "FAIL": 9, "ERROR": 0, "NOT_APPLICABLE": 3 },
  "findings": [ { "control_id": "EC2.7", "status": "FAIL", ... } ]
}
```

### CSV Report
One row per control per affected resource. Import into Excel or Google Sheets. Columns:

| Column | Description |
|---|---|
| `control_id` | e.g. `EC2.53` |
| `title` | Full CIS control title |
| `severity` | CRITICAL / HIGH / MEDIUM / LOW |
| `status` | PASS / FAIL / ERROR / NOT_APPLICABLE |
| `region` | AWS region or `global` |
| `affected_resource` | Resource ID or ARN |
| `details` | Human-readable finding summary |
| `remediation` | Step-by-step fix including CLI commands |

## 6. Exit Codes

| Code | When |
|---|---|
| `0` | Zero FAIL findings |
| `1` | One or more FAIL findings |

Use in CI/CD:
```bash
python scanner.py --regions us-east-1 || echo "CIS compliance failures detected"
```

## 7. Troubleshooting

| Problem | Solution |
|---|---|
| `NoCredentialError` | Run `aws configure` or set `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` env vars |
| `AccessDenied` on a check | Add the missing permission from the minimal policy in section 4 |
| `ERROR` status on a control | Check the `details` field — usually a missing permission or service not enabled in that region |
| Credential report timeout | IAM credential reports can take up to 30s to generate; re-run if this fails |
| Slow scan | Use `--regions` to limit to regions you actually use; run with fewer regions first |
| S3 bucket in wrong region | The scanner calls `s3:GetBucketLocation` — access denied errors on specific buckets appear as FAIL for those controls |

## 8. Running on a Schedule (CI/CD)

### GitHub Actions example
```yaml
name: CIS Scan
on:
  schedule:
    - cron: '0 6 * * 1'   # Every Monday at 06:00 UTC
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::ACCOUNT_ID:role/CISAuditRole
          aws-region: us-east-1
      - run: pip install -r cis-aws-scanner/requirements.txt
      - run: python cis-aws-scanner/scanner.py --regions us-east-1,eu-west-1 --output-dir ./report
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: cis-report
          path: report/
```
