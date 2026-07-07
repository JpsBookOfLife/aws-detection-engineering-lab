"""Tests for the Python tooling that don't require AWS.

Exercises the dry-run / planning code paths of the deployer and the scenario registry of the
simulator, so a regression in the tooling is caught in CI.
"""
from __future__ import annotations

import pathlib
import sys

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tooling"))

import deploy_detections  # noqa: E402
import simulate  # noqa: E402
from detections import load_detections  # noqa: E402

DETECTIONS_DIR = REPO_ROOT / "detections"


def test_build_plan_only_includes_enabled():
    dets = load_detections(DETECTIONS_DIR)
    plan = deploy_detections.build_plan(
        dets,
        log_group="/detlab/cloudtrail",
        sns_topic_arn="arn:aws:sns:us-east-1:000000000000:detlab-security-alerts",
    )
    enabled = [d for d in dets if d.enabled]
    assert len(plan) == len(enabled)
    for item in plan:
        assert item["alarm"]["alarmActions"] == [
            "arn:aws:sns:us-east-1:000000000000:detlab-security-alerts"
        ]
        assert item["metric_filter"]["metricNamespace"] == deploy_detections.METRIC_NAMESPACE


def test_deploy_dry_run_exits_zero(capsys):
    rc = deploy_detections.main(
        [
            "--detections-dir",
            str(DETECTIONS_DIR),
            "--dry-run",
            "--log-group",
            "/detlab/cloudtrail",
            "--sns-topic-arn",
            "arn:aws:sns:us-east-1:000000000000:detlab-security-alerts",
            "--region",
            "us-east-1",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "Validated" in out
    assert "Dry run only" in out


def test_emit_navigator_exits_zero(capsys):
    rc = deploy_detections.main(
        ["--detections-dir", str(DETECTIONS_DIR), "--emit-navigator"]
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert '"techniques"' in out


def test_simulator_dry_run_covers_every_scenario(capsys):
    # Every scenario should run in dry-run mode without touching AWS.
    for name in sorted(simulate.SCENARIOS):
        rc = simulate.main(["--scenario", name, "--dry-run"])
        assert rc == 0
    out = capsys.readouterr().out
    assert "dry-run" in out.lower()


def test_simulator_list_exits_zero():
    assert simulate.main(["--list"]) == 0
