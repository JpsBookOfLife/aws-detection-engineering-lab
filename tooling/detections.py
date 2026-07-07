"""Shared detection-loading + validation helpers.

Kept dependency-light (PyYAML + jsonschema) so it can run in CI without AWS credentials.
Used by deploy_detections.py and the test suite.
"""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass, field
from typing import Any

import yaml
from jsonschema import Draft7Validator

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "detections" / "schema" / "detection.schema.json"


@dataclass
class Detection:
    """A single detection loaded from YAML."""

    path: pathlib.Path
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def id(self) -> str:
        return self.data["id"]

    @property
    def name(self) -> str:
        return self.data["name"]

    @property
    def severity(self) -> str:
        return self.data["severity"]

    @property
    def enabled(self) -> bool:
        return bool(self.data.get("enabled", False))

    @property
    def metric_name(self) -> str:
        # CloudWatch metric name derived from the detection id, e.g. Detection-DET-001.
        return f"Detection-{self.id}"

    @property
    def alarm_name(self) -> str:
        return f"{self.id}-{self.data['name'].replace(' ', '-')}"[:255]

    def __str__(self) -> str:
        return f"{self.id} [{self.severity}] {self.name}"


def load_schema() -> dict[str, Any]:
    with SCHEMA_PATH.open() as fh:
        return json.load(fh)


def load_detections(detections_dir: pathlib.Path) -> list[Detection]:
    """Load and parse every *.yml detection under ``detections_dir`` (non-recursive)."""
    detections: list[Detection] = []
    for path in sorted(detections_dir.glob("*.yml")):
        with path.open() as fh:
            data = yaml.safe_load(fh)
        detections.append(Detection(path=path, data=data))
    return detections


def validate_detections(detections: list[Detection]) -> list[str]:
    """Return a list of human-readable validation errors (empty == all valid)."""
    validator = Draft7Validator(load_schema())
    errors: list[str] = []
    seen_ids: dict[str, pathlib.Path] = {}

    for det in detections:
        for err in sorted(validator.iter_errors(det.data), key=str):
            loc = "/".join(str(p) for p in err.path) or "(root)"
            errors.append(f"{det.path.name}: {loc}: {err.message}")

        det_id = det.data.get("id")
        if det_id in seen_ids:
            errors.append(
                f"{det.path.name}: duplicate id {det_id} (also in {seen_ids[det_id].name})"
            )
        elif det_id:
            seen_ids[det_id] = det.path

    return errors


def to_navigator_layer(detections: list[Detection]) -> dict[str, Any]:
    """Render a MITRE ATT&CK Navigator layer JSON from the detections' technique mappings."""
    sev_score = {"informational": 20, "low": 40, "medium": 60, "high": 80, "critical": 100}
    techniques = []
    for det in detections:
        mitre = det.data["mitre"]
        techniques.append(
            {
                "techniqueID": mitre["technique_id"].split(".")[0],
                "score": sev_score.get(det.severity, 50),
                "comment": f"{det.id}: {det.name}",
                "enabled": det.enabled,
            }
        )
    return {
        "name": "AWS Detection Engineering Lab coverage",
        "versions": {"layer": "4.5", "attack": "15", "navigator": "4.9.1"},
        "domain": "enterprise-attack",
        "description": "Auto-generated from detections/*.yml",
        "techniques": techniques,
        "gradient": {"colors": ["#ffe6e6", "#ff3333"], "minValue": 0, "maxValue": 100},
    }
