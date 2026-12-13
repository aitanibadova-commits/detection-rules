from __future__ import annotations

import re
import uuid
from pathlib import Path

import pytest
import yaml
from sigma.collection import SigmaCollection

from sigma_eval import matches

ROOT = Path(__file__).resolve().parent.parent
RULES = sorted((ROOT / "sigma").rglob("*.yml"))
EVENTS = ROOT / "tests" / "events"


def load(path: Path) -> dict:
    return yaml.safe_load(path.read_text())


def test_rules_exist():
    assert len(RULES) >= 10


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_metadata(path):
    rule = load(path)
    for key in ("title", "id", "status", "description", "author", "date", "tags", "logsource", "detection", "falsepositives", "level"):
        assert key in rule, f"{path.name}: missing {key}"
    uuid.UUID(rule["id"])
    assert rule["level"] in ("informational", "low", "medium", "high", "critical")
    assert any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in rule["tags"]), "needs an ATT&CK technique tag"
    # SigmaHQ file naming: <category prefix>_<product>_<what>.yml
    prefix = {"process_creation": "proc_creation"}.get(rule["logsource"]["category"], rule["logsource"]["category"])
    product = {"windows": "win", "linux": "lnx"}[rule["logsource"]["product"]]
    assert path.stem.startswith(f"{prefix}_{product}_")


def test_ids_are_unique():
    ids = [load(p)["id"] for p in RULES]
    assert len(ids) == len(set(ids))


def test_pysigma_parses_every_rule():
    collection = SigmaCollection.load_ruleset([str(p) for p in RULES])
    assert len(collection.rules) == len(RULES)
    for rule in collection.rules:
        assert not rule.errors, f"{rule.title}: {rule.errors}"


@pytest.mark.parametrize("path", RULES, ids=lambda p: p.stem)
def test_events(path):
    rule = load(path)
    cases = EVENTS / f"{path.stem}.yml"
    assert cases.is_file(), f"no test events for {path.name}"
    data = load(cases)
    assert data["match"] and data["no_match"]
    for event in data["match"]:
        assert matches(rule, event), f"should match: {event}"
    for event in data["no_match"]:
        assert not matches(rule, event), f"should not match: {event}"
