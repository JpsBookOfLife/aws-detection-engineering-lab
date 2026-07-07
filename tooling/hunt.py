#!/usr/bin/env python3
"""Threat-hunting CLI over CloudTrail via Amazon Athena.

Hypothesis-driven hunting: each named hunt encodes a question a SOC analyst asks ("which
access keys are stale but still active?", "who assumed a role from an unusual IP?") as a
parameterized Athena SQL query, runs it against the CloudTrail table, and prints the results.

The SQL for each hunt lives in ../hunts/*.sql so the queries are reviewable and reusable
outside this tool. This CLI just parameterizes and executes them.

Examples:
  python tooling/hunt.py --list
  python tooling/hunt.py --hunt stale-access-keys --days 30
  python tooling/hunt.py --hunt role-assumption-anomaly --days 7 --dry-run
"""
from __future__ import annotations

import argparse
import pathlib
import sys
import time

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
HUNTS_DIR = REPO_ROOT / "hunts"

# Maps a friendly hunt name to its SQL file and a one-line description.
HUNTS = {
    "stale-access-keys": ("10-stale-access-keys.sql", "IAM access keys with no activity in N days but still enabled."),
    "role-assumption-anomaly": ("11-role-assumption-anomaly.sql", "AssumeRole calls from IPs not seen before for that role."),
    "failed-then-success": ("12-failed-then-success-login.sql", "Users with many failed logins followed by a success (brute-force success)."),
    "new-region-activity": ("13-new-region-activity.sql", "Mutating API activity in regions outside the approved list."),
    "s3-exposure-history": ("14-s3-exposure-history.sql", "Historical PutBucketPolicy/PutBucketAcl changes and who made them."),
}


def load_sql(sql_file: str) -> str:
    path = HUNTS_DIR / sql_file
    if not path.exists():
        sys.exit(f"error: hunt SQL not found: {path}")
    return path.read_text()


def run_athena(sql: str, database: str, workgroup: str, region: str) -> None:
    import boto3

    athena = boto3.client("athena", region_name=region)
    print(f"Submitting query to Athena workgroup '{workgroup}'...")
    start = athena.start_query_execution(
        QueryString=sql,
        QueryExecutionContext={"Database": database},
        WorkGroup=workgroup,
    )
    qid = start["QueryExecutionId"]

    # Poll for completion.
    while True:
        status = athena.get_query_execution(QueryExecutionId=qid)["QueryExecution"]["Status"]
        state = status["State"]
        if state in ("SUCCEEDED", "FAILED", "CANCELLED"):
            break
        time.sleep(2)

    if state != "SUCCEEDED":
        reason = status.get("StateChangeReason", "unknown")
        sys.exit(f"Athena query {state}: {reason}")

    results = athena.get_query_results(QueryExecutionId=qid, MaxResults=100)
    rows = results["ResultSet"]["Rows"]
    if not rows:
        print("No results.")
        return

    try:
        from tabulate import tabulate

        header = [c["VarCharValue"] for c in rows[0]["Data"]]
        body = [[c.get("VarCharValue", "") for c in r["Data"]] for r in rows[1:]]
        print(tabulate(body, headers=header, tablefmt="github"))
    except ImportError:
        for r in rows:
            print("\t".join(c.get("VarCharValue", "") for c in r["Data"]))

    print(f"\n{len(rows) - 1} row(s). Full results in the Athena workgroup's S3 output location.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--hunt", choices=sorted(HUNTS), help="Which hunt to run.")
    parser.add_argument("--list", action="store_true", help="List available hunts and exit.")
    parser.add_argument("--days", type=int, default=30, help="Look-back window in days (default 30).")
    parser.add_argument("--database", default="detlab_hunting", help="Athena database name.")
    parser.add_argument("--workgroup", default="detlab-hunting", help="Athena workgroup name.")
    parser.add_argument("--region", default="us-east-1", help="AWS region.")
    parser.add_argument("--dry-run", action="store_true", help="Print the rendered SQL and exit.")
    args = parser.parse_args(argv)

    if args.list or not args.hunt:
        print("Available hunts:\n")
        for name, (_, desc) in sorted(HUNTS.items()):
            print(f"  {name:26s} {desc}")
        print("\nRun one with: python tooling/hunt.py --hunt <name> --days N")
        return 0

    sql_file, desc = HUNTS[args.hunt]
    sql = load_sql(sql_file)
    # Parameterize the look-back window. Queries use the literal token {{DAYS}}.
    sql = sql.replace("{{DAYS}}", str(args.days))

    print(f"Hunt: {args.hunt} — {desc}")
    print(f"Look-back: {args.days} days\n")

    if args.dry_run:
        print("--- rendered SQL ---")
        print(sql)
        return 0

    run_athena(sql, args.database, args.workgroup, args.region)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
