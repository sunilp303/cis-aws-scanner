#!/usr/bin/env python3
"""CIS AWS Foundations Benchmark v5.0.0 Scanner."""
from __future__ import annotations

import argparse
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

import boto3

from checks import account, cloudtrail, config_check, ec2, efs, iam, kms, rds, s3
from checks.base import CheckResult, make_session
from reporters import csv_reporter, html_reporter, json_reporter

ALL_CONTROLS = {
    "Account.1",
    "CloudTrail.1", "CloudTrail.2", "CloudTrail.4", "CloudTrail.7",
    "Config.1",
    "EC2.2", "EC2.6", "EC2.7", "EC2.8", "EC2.21", "EC2.53", "EC2.54",
    "EFS.1", "EFS.8",
    "IAM.2", "IAM.3", "IAM.4", "IAM.5", "IAM.6", "IAM.9",
    "IAM.15", "IAM.16", "IAM.18", "IAM.22", "IAM.26", "IAM.27", "IAM.28",
    "KMS.4",
    "RDS.2", "RDS.3", "RDS.5", "RDS.13", "RDS.15",
    "S3.1", "S3.5", "S3.8", "S3.20", "S3.22", "S3.23",
}

CHECK_MODULES = [account, cloudtrail, config_check, ec2, efs, iam, kms, rds, s3]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CIS AWS Foundations Benchmark v5.0.0 Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python scanner.py
  python scanner.py --regions us-east-1,eu-west-1
  python scanner.py --profile my-audit-profile --regions us-east-1
  python scanner.py --checks IAM.4,IAM.9,EC2.7
  python scanner.py --output-dir ./my-reports
        """,
    )
    parser.add_argument(
        "--regions",
        default="us-east-1",
        help="Comma-separated list of AWS regions to scan (default: us-east-1)",
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="AWS CLI profile name (default: uses environment/instance credentials)",
    )
    parser.add_argument(
        "--output-dir",
        default=None,
        help="Directory to write reports (default: ./cis-report-<timestamp>)",
    )
    parser.add_argument(
        "--checks",
        default=None,
        help="Comma-separated control IDs to run, e.g. IAM.4,IAM.9 (default: all)",
    )
    return parser.parse_args()


def filter_results(results: list[CheckResult], controls: set[str] | None) -> list[CheckResult]:
    if not controls:
        return results
    return [r for r in results if r.control_id in controls]


def print_summary(results: list[CheckResult]) -> None:
    from collections import defaultdict
    by_service: dict[str, dict[str, int]] = defaultdict(lambda: {"PASS": 0, "FAIL": 0, "ERROR": 0, "NOT_APPLICABLE": 0})
    for r in results:
        service = r.control_id.split(".")[0]
        by_service[service][r.status] += 1

    col_w = [10, 6, 6, 7, 15]
    header = f"{'Service':<{col_w[0]}} {'PASS':>{col_w[1]}} {'FAIL':>{col_w[2]}} {'ERROR':>{col_w[3]}} {'N/A':>{col_w[4]}}"
    sep = "-" * len(header)
    print("\n" + sep)
    print(header)
    print(sep)
    for service in sorted(by_service):
        c = by_service[service]
        print(f"{service:<{col_w[0]}} {c['PASS']:>{col_w[1]}} {c['FAIL']:>{col_w[2]}} {c['ERROR']:>{col_w[3]}} {c['NOT_APPLICABLE']:>{col_w[4]}}")
    print(sep)
    total_pass = sum(c["PASS"] for c in by_service.values())
    total_fail = sum(c["FAIL"] for c in by_service.values())
    total_err = sum(c["ERROR"] for c in by_service.values())
    total_na = sum(c["NOT_APPLICABLE"] for c in by_service.values())
    print(f"{'TOTAL':<{col_w[0]}} {total_pass:>{col_w[1]}} {total_fail:>{col_w[2]}} {total_err:>{col_w[3]}} {total_na:>{col_w[4]}}")
    print(sep + "\n")

    if total_fail:
        print("=== FAILING CONTROLS ===")
        for r in sorted(results, key=lambda x: x.control_id):
            if r.status == "FAIL":
                resources = f" [{', '.join(r.affected_resources[:3])}{'...' if len(r.affected_resources)>3 else ''}]" if r.affected_resources else ""
                print(f"  FAIL  {r.control_id:<15} [{r.severity:<8}] {r.region:<15} {resources}")
        print()


def get_account_id(session: boto3.Session) -> str:
    try:
        return session.client("sts").get_caller_identity()["Account"]
    except Exception:
        return "unknown"


def main() -> None:
    args = parse_args()
    regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    controls_filter: set[str] | None = None
    if args.checks:
        controls_filter = {c.strip() for c in args.checks.split(",") if c.strip()}
        unknown = controls_filter - ALL_CONTROLS
        if unknown:
            print(f"Warning: unknown control IDs will be ignored: {', '.join(sorted(unknown))}", file=sys.stderr)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output_dir = args.output_dir or f"cis-report-{timestamp}"
    os.makedirs(output_dir, exist_ok=True)

    # Build a base session (region doesn't matter — each check creates its own)
    session = make_session(args.profile, regions[0])
    account_id = get_account_id(session)

    print(f"\nCIS AWS Benchmark Scanner")
    print(f"  Account  : {account_id}")
    print(f"  Regions  : {', '.join(regions)}")
    print(f"  Output   : {output_dir}/")
    if controls_filter:
        print(f"  Controls : {', '.join(sorted(controls_filter))}")
    print()

    results: list[CheckResult] = []

    def run_module(mod):
        try:
            return mod.run(session, regions)
        except Exception as exc:
            print(f"  [ERROR] {mod.__name__}: {exc}", file=sys.stderr)
            return []

    print("Running checks...")
    with ThreadPoolExecutor(max_workers=min(len(CHECK_MODULES), 10)) as executor:
        futures = {executor.submit(run_module, mod): mod.__name__ for mod in CHECK_MODULES}
        for future in as_completed(futures):
            mod_name = futures[future]
            try:
                module_results = future.result()
                results.extend(module_results)
                service = mod_name.split(".")[-1]
                print(f"  [{service:>15}]  {len(module_results)} check(s) complete")
            except Exception as exc:
                print(f"  [ERROR] {mod_name}: {exc}", file=sys.stderr)

    if controls_filter:
        results = filter_results(results, controls_filter)

    metadata = {
        "account_id": account_id,
        "timestamp": timestamp,
        "regions": regions,
        "tool": "cis-aws-scanner",
        "benchmark": "CIS AWS Foundations Benchmark v5.0.0",
    }

    print("\nGenerating reports...")
    html_path = html_reporter.write(results, output_dir, metadata)
    json_path = json_reporter.write(results, output_dir, metadata)
    csv_path = csv_reporter.write(results, output_dir)

    print(f"  HTML : {html_path}")
    print(f"  JSON : {json_path}")
    print(f"  CSV  : {csv_path}")

    print_summary(results)

    fail_count = sum(1 for r in results if r.status == "FAIL")
    sys.exit(1 if fail_count else 0)


if __name__ == "__main__":
    main()
