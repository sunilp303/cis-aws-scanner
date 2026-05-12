# CIS AWS Foundations Benchmark Scanner

A dependency-light Python CLI that scans your AWS account against all **40 controls** from the CIS AWS Foundations Benchmark v5.0.0 and produces a self-contained HTML dashboard, JSON, and CSV report — no Security Hub required.

## Quick Start

```bash
pip install -r requirements.txt
python scanner.py --regions us-east-1
```

Open `cis-report-<timestamp>/report.html` in your browser.

## Inputs / Outputs

| Input | Description |
|---|---|
| `--regions` | Comma-separated AWS region list (default: `us-east-1`) |
| `--profile` | AWS CLI profile name (default: environment credentials) |
| `--output-dir` | Report directory (default: `./cis-report-<timestamp>`) |
| `--checks` | Comma-separated control IDs to run (default: all 40) |

| Output | Description |
|---|---|
| `report.html` | Interactive dashboard with donut chart, filters, and remediation steps |
| `report.json` | Full machine-readable findings |
| `report.csv` | One row per control × resource, for Excel/Sheets |

## Controls Covered (40 total)

| Service | Controls |
|---|---|
| Account | Account.1 |
| CloudTrail | CloudTrail.1, .2, .4, .7 |
| Config | Config.1 |
| EC2 | EC2.2, .6, .7, .8, .21, .53, .54 |
| EFS | EFS.1, .8 |
| IAM | IAM.2, .3, .4, .5, .6, .9, .15, .16, .18, .22, .26, .27, .28 |
| KMS | KMS.4 |
| RDS | RDS.2, .3, .5, .13, .15 |
| S3 | S3.1, .5, .8, .20, .22, .23 |

## Architecture

```
cis-aws-scanner/
├── scanner.py          # CLI entry point, parallel execution
├── checks/             # One module per AWS service
│   ├── base.py         # CheckResult dataclass
│   ├── account.py
│   ├── cloudtrail.py
│   ├── config_check.py
│   ├── ec2.py
│   ├── efs.py
│   ├── iam.py
│   ├── kms.py
│   ├── rds.py
│   └── s3.py
└── reporters/          # HTML, JSON, CSV report writers
    ├── html_reporter.py
    ├── json_reporter.py
    └── csv_reporter.py
```

## Required IAM Permissions

Attach `SecurityAudit` + `ReadOnlyAccess` AWS managed policies, or see [HOW-TO-USE.md](HOW-TO-USE.md) for the minimal custom policy.

## Exit Codes

| Code | Meaning |
|---|---|
| 0 | All checks passed (or only N/A/Error) |
| 1 | One or more FAIL findings |
