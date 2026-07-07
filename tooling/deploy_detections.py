#!/usr/bin/env python3
"""Deploy detection-as-code YAML rules into AWS CloudWatch.

Each detection becomes a CloudWatch Logs **metric filter** on the CloudTrail log group plus a
CloudWatch **alarm** wired to the SNS alert topic Terraform provisioned. Detection *content*
(the YAML) is decoupled from detection *infrastructure* (Terraform) so rules can iterate fast.

Modes:
  --dry-run     Parse + validate + print the plan. No AWS calls, no credentials needed.
  --apply       Create/update the metric filters and alarms in AWS.
  --emit-navigator  Print a MITRE ATT&CK Navigator layer JSON to stdout and exit.

Examples:
  python tooling/deploy_detections.py --detections-dir detections/ --dry-run
  python tooling/deploy_detections.py --detections-dir detections/ --apply
  python tooling/deploy_detections.py --detections-dir detections/ --emit-navigator > docs/navigator-layer.json
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

from detections import (
    REPO_ROOT,
    load_detections,
    to_navigator_layer,
    validate_detections,
)

METRIC_NAMESPACE = "DetectionLab/Security"
PIPELINE_FILE = REPO_ROOT / "tooling" / ".pipeline.json"


def load_pipeline_context() -> dict[str, str]:
    """Read the SNS topic ARN + log group Terraform wrote to tooling/.pipeline.json."""
    if not PIPELINE_FILE.exists():
        sys.exit(
            f"error: {PIPELINE_FILE} not found. Run `terraform apply` first, or pass "
            "--log-group and --sns-topic-arn explicitly."
        )
    with PIPELINE_FILE.open() as fh:
        return json.load(fh)


def build_plan(detections, log_group: str, sns_topic_arn: str) -> list[dict]:
    """Return the list of metric-filter + alarm actions we intend to take."""
    plan = []
    for det in detections:
        if not det.enabled:
            continue
        d = det.data["detection"]
        plan.append(
            {
                "detection": str(det),
                "log_group": log_group,
                "metric_filter": {
                    "filterName": det.id,
                    "filterPattern": d["metric_filter_pattern"],
                    "metricName": det.metric_name,
                    "metricNamespace": METRIC_NAMESPACE,
                },
                "alarm": {
                    "alarmName": det.alarm_name,
                    "metricName": det.metric_name,
                    "namespace": METRIC_NAMESPACE,
                    "threshold": d["threshold"],
                    "comparisonOperator": d.get("comparison", "GreaterThanOrEqualToThreshold"),
                    "period": d["period_seconds"],
                    "evaluationPeriods": d["evaluation_periods"],
                    "alarmActions": [sns_topic_arn],
                    "alarmDescription": f"{det.id} ({det.severity}): {det.data['mitre']['technique_id']} "
                    f"{det.data['mitre']['technique_name']}",
                },
            }
        )
    return plan


def apply_plan(plan: list[dict], region: str) -> None:
    """Create/update the metric filters and alarms in AWS via boto3."""
    import boto3  # imported lazily so --dry-run needs no boto3/credentials

    logs = boto3.client("logs", region_name=region)
    cw = boto3.client("cloudwatch", region_name=region)

    for item in plan:
        mf = item["metric_filter"]
        print(f"  [metric-filter] {mf['filterName']} -> {item['log_group']}")
        logs.put_metric_filter(
            logGroupName=item["log_group"],
            filterName=mf["filterName"],
            filterPattern=mf["filterPattern"],
            metricTransformations=[
                {
                    "metricName": mf["metricName"],
                    "metricNamespace": mf["metricNamespace"],
                    "metricValue": "1",
                    "defaultValue": 0.0,
                }
            ],
        )

        al = item["alarm"]
        print(f"  [alarm]         {al['alarmName']}")
        cw.put_metric_alarm(
            AlarmName=al["alarmName"],
            AlarmDescription=al["alarmDescription"],
            MetricName=al["metricName"],
            Namespace=al["namespace"],
            Statistic="Sum",
            Period=al["period"],
            EvaluationPeriods=al["evaluationPeriods"],
            Threshold=float(al["threshold"]),
            ComparisonOperator=al["comparisonOperator"],
            TreatMissingData="notBreaching",
            AlarmActions=al["alarmActions"],
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--detections-dir", default=str(REPO_ROOT / "detections"), type=pathlib.Path)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Validate and print the plan; no AWS calls.")
    mode.add_argument("--apply", action="store_true", help="Create/update metric filters and alarms in AWS.")
    mode.add_argument("--emit-navigator", action="store_true", help="Print an ATT&CK Navigator layer and exit.")
    parser.add_argument("--log-group", help="Override the CloudWatch log group (else read from .pipeline.json).")
    parser.add_argument("--sns-topic-arn", help="Override the SNS topic ARN (else read from .pipeline.json).")
    parser.add_argument("--region", help="Override the AWS region (else read from .pipeline.json).")
    args = parser.parse_args(argv)

    detections = load_detections(args.detections_dir)
    if not detections:
        sys.exit(f"error: no detections found in {args.detections_dir}")

    errors = validate_detections(detections)
    if errors:
        print("Detection validation FAILED:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"Validated {len(detections)} detections OK.")

    if args.emit_navigator:
        print(json.dumps(to_navigator_layer(detections), indent=2))
        return 0

    # Resolve pipeline context (needed for the plan's SNS/log-group wiring).
    ctx = {}
    if not (args.log_group and args.sns_topic_arn and args.region):
        try:
            ctx = load_pipeline_context()
        except SystemExit:
            if not args.dry_run:
                raise
            ctx = {
                "sns_topic_arn": "arn:aws:sns:us-east-1:000000000000:detlab-security-alerts",
                "cloudwatch_log_group": "/detlab/cloudtrail",
                "region": "us-east-1",
            }
            print("(dry-run) no .pipeline.json found — using placeholder ARNs for the plan.")

    log_group = args.log_group or ctx["cloudwatch_log_group"]
    sns_topic_arn = args.sns_topic_arn or ctx["sns_topic_arn"]
    region = args.region or ctx.get("region", "us-east-1")

    plan = build_plan(detections, log_group, sns_topic_arn)
    enabled = len(plan)
    disabled = len(detections) - enabled
    print(f"\nPlan: {enabled} enabled detection(s) to deploy, {disabled} disabled/skipped.\n")
    for item in plan:
        print(f"  {item['detection']}")
        print(f"      pattern: {item['metric_filter']['filterPattern']}")
        print(f"      alarm  : {item['alarm']['alarmName']} "
              f"(>= {item['alarm']['threshold']} in {item['alarm']['period']}s)")

    if args.apply:
        print("\nApplying to AWS...")
        apply_plan(plan, region)
        print("\nDone. Metric filters and alarms are live.")
    else:
        print("\nDry run only — re-run with --apply to create these in AWS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
