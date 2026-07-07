"""Test suite for the detection-as-code content.

These tests are the CI gate: a detection PR cannot merge unless every rule validates against
the schema, ids are unique, ATT&CK mappings are well-formed, and each rule references a
response playbook that actually exists. No AWS credentials required.

Run: pytest -q
"""
from __future__ import annotations

import pathlib
import sys

import pytest

# Make tooling/ importable without installing a package.
REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tooling"))

from detections import (  # noqa: E402
    load_detections,
    load_schema,
    to_navigator_layer,
    validate_detections,
)

DETECTIONS_DIR = REPO_ROOT / "detections"
ALL_DETECTIONS = load_detections(DETECTIONS_DIR)


def test_detections_exist():
    assert ALL_DETECTIONS, "no detections were loaded from detections/"
    assert len(ALL_DETECTIONS) >= 8, "expected at least 8 detections"


def test_schema_is_valid_json_schema():
    # Draft7Validator.check_schema raises if the schema itself is malformed.
    from jsonschema import Draft7Validator

    Draft7Validator.check_schema(load_schema())


def test_all_detections_pass_schema_validation():
    errors = validate_detections(ALL_DETECTIONS)
    assert not errors, "schema validation errors:\n" + "\n".join(errors)


def test_detection_ids_are_unique():
    ids = [d.id for d in ALL_DETECTIONS]
    assert len(ids) == len(set(ids)), f"duplicate detection ids: {ids}"


@pytest.mark.parametrize("det", ALL_DETECTIONS, ids=[d.id for d in ALL_DETECTIONS])
def test_detection_has_wellformed_attack_mapping(det):
    mitre = det.data["mitre"]
    tid = mitre["technique_id"]
    assert tid.startswith("T"), f"{det.id}: technique_id must start with T"
    # sub-technique format Txxxx.yyy or technique Txxxx
    parts = tid[1:].split(".")
    assert parts[0].isdigit() and len(parts[0]) == 4, f"{det.id}: bad technique id {tid}"
    if len(parts) == 2:
        assert parts[1].isdigit() and len(parts[1]) == 3, f"{det.id}: bad sub-technique {tid}"


@pytest.mark.parametrize("det", ALL_DETECTIONS, ids=[d.id for d in ALL_DETECTIONS])
def test_response_playbook_exists(det):
    playbook = det.data["response"]["playbook"]
    path = REPO_ROOT / playbook
    assert path.exists(), f"{det.id}: response playbook not found: {playbook}"


@pytest.mark.parametrize("det", ALL_DETECTIONS, ids=[d.id for d in ALL_DETECTIONS])
def test_enabled_detection_has_false_positives_documented(det):
    # An enabled detection with no documented false positives is usually under-tuned.
    if det.enabled:
        fps = det.data.get("false_positives", [])
        assert fps, f"{det.id}: enabled detection should document at least one false-positive scenario"


@pytest.mark.parametrize("det", ALL_DETECTIONS, ids=[d.id for d in ALL_DETECTIONS])
def test_metric_filter_pattern_is_balanced(det):
    # Cheap sanity check that the CloudWatch filter pattern isn't obviously malformed.
    pattern = det.data["detection"]["metric_filter_pattern"]
    assert pattern.count("{") == pattern.count("}"), f"{det.id}: unbalanced braces in pattern"
    assert pattern.count("(") == pattern.count(")"), f"{det.id}: unbalanced parens in pattern"
    assert pattern.strip().startswith("{"), f"{det.id}: pattern should be a JSON metric filter"


def test_navigator_layer_generates():
    layer = to_navigator_layer(ALL_DETECTIONS)
    assert layer["techniques"], "navigator layer has no techniques"
    assert len(layer["techniques"]) == len(ALL_DETECTIONS)
    for t in layer["techniques"]:
        assert t["techniqueID"].startswith("T")
        assert 0 <= t["score"] <= 100
